//! Pages the agent serves itself for a machine it reaches: `magicpipes add 22 --ssh --web` is a
//! terminal in the browser that logs in over SSH, and `add 5900 --vnc --web` the machine's VNC
//! desktop.
//!
//! Like `--serve` and `--shell`, they run inside the agent: each data stream of such a tunnel is
//! served by hyper, so no local port is opened. To the server the tunnel is a website like any
//! other, so its tags say who opens it, and it can be protected (behind a sign-in) or private
//! (only through `magicpipes up`). Never public: the agent asks for a level that isn't, and
//! starts nothing for a request that doesn't say who is asking.
//!
//! Who is asking comes from the server, which sets `X-MagicPipes-User` and `X-MagicPipes-User-Id`
//! on every request to a protected or private website and strips them from what clients send.
//! The page and its files are the same for everyone and are served without them (the server's
//! checks ask for the page too); a session (`/ws`) needs both. The server also closes a session's
//! connection when its person loses access, so nothing here tracks that.
//!
//! * `ssh` — the terminal: the page, the agent's certificate authority and one session.
//! * `vnc` — the desktop: the page, noVNC's files and one session, which only carries bytes.

pub mod ssh;
pub mod vnc;

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use http::{HeaderMap, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use super::serve::{Body, method_not_allowed, not_found, text};
use super::shell;
use crate::state::WebApp;

/// Sessions open at once, in all of this agent's pages and per person.
const MAX_SESSIONS: usize = 64;
pub const MAX_PER_PERSON: usize = 8;
/// Logins that didn't succeed which one person gets in a minute: a page isn't a way to try account
/// names against sshd quickly. It is no shield for a machine's own lockout (fail2ban and the
/// like), which counts by address, and every terminal of this agent comes from the agent's.
const MAX_REFUSED: u32 = 6;
const REFUSED_WINDOW: Duration = Duration::from_secs(60);
/// People remembered for it at once: the people of one server, who sign in to get here.
const MAX_REMEMBERED: usize = 4096;

/// One tunnel's page.
pub struct App {
    pub app: WebApp,
    /// The tunnel's id, for the log.
    pub tunnel_id: String,
    /// The machine, as the local user gave it.
    pub host: String,
    pub port: u16,
    /// An SSH machine's host key, as it showed it when the tunnel was added.
    pub host_key: Option<String>,
    /// Cancelled when the tunnel is removed or re-added with other settings.
    pub ended: CancellationToken,
}

impl App {
    /// The machine's address, for messages: `host:port`.
    pub fn machine(&self) -> String {
        if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) }
    }
}

/// Who the server says is asking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub id: String,
    /// Their sign-in address, as the server has it: printable, and otherwise unchecked. What a
    /// certificate names, once the terminal has found it fit for one (`sshcert::valid_principal`).
    pub email: String,
}

/// The person a request is from, if the server named one: nobody on a tunnel that isn't protected
/// or private, or for a request that didn't come through the server. Each header exactly once:
/// the server sets one of each, and a second would mean something else wrote one.
pub fn person(h: &HeaderMap) -> Option<Person> {
    let one = |name: &str| {
        let mut all = h.get_all(name).iter();
        let first = all.next()?;
        if all.next().is_some() {
            return None;
        }
        // Not `to_str`, which takes ASCII only: the server takes addresses in other scripts.
        std::str::from_utf8(first.as_bytes()).ok().map(str::to_string)
    };
    let (email, id) = (one("x-magicpipes-user")?, one("x-magicpipes-user-id")?);
    let plain_id = (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let printable = (1..=254).contains(&email.len()) && !email.chars().any(|c| c.is_control() || c.is_whitespace());
    (plain_id && printable).then_some(Person { id, email })
}

/// Open sessions, in all and per person.
#[derive(Default)]
pub struct Limits {
    open: Mutex<(usize, HashMap<String, usize>)>,
}

static SESSIONS: LazyLock<Arc<Limits>> = LazyLock::new(Arc::default);

impl Limits {
    pub fn take(self: &Arc<Self>, user_id: &str) -> Option<Slot> {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.0 >= MAX_SESSIONS || open.1.get(user_id).is_some_and(|n| *n >= MAX_PER_PERSON) {
            return None;
        }
        open.0 += 1;
        *open.1.entry(user_id.to_string()).or_insert(0) += 1;
        Some(Slot { limits: self.clone(), user_id: user_id.to_string() })
    }
}

pub struct Slot {
    limits: Arc<Limits>,
    user_id: String,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.limits.open.lock().unwrap_or_else(|e| e.into_inner());
        open.0 = open.0.saturating_sub(1);
        if let Some(n) = open.1.get_mut(&self.user_id) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.1.remove(&self.user_id);
            }
        }
    }
}

/// A session's place among this agent's, if there is room for one more of this person's.
pub fn slot(user_id: &str) -> Option<Slot> {
    SESSIONS.take(user_id)
}

/// Logins that didn't succeed lately, per person. One is counted when it starts and taken back
/// when it turns out well, so several at once can't each pass a check made before any is counted,
/// and one given up halfway (the machine has seen the certificate by then) stays counted.
#[derive(Default)]
pub struct Refused {
    recent: Mutex<HashMap<String, (Instant, u32)>>,
}

static REFUSED: LazyLock<Refused> = LazyLock::new(Refused::default);

impl Refused {
    /// Counts a login this person starts now, if they may start one: the minute it is counted
    /// in, by when that began.
    pub fn begin(&self, user_id: &str, now: Instant) -> Option<Instant> {
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        recent.retain(|_, (since, _)| now.duration_since(*since) < REFUSED_WINDOW);
        match recent.get_mut(user_id) {
            Some((_, n)) if *n >= MAX_REFUSED => None,
            Some((since, n)) => {
                *n += 1;
                Some(*since)
            }
            // More people than are remembered: not counted, and not held up for it.
            None => {
                if recent.len() < MAX_REMEMBERED {
                    recent.insert(user_id.to_string(), (now, 1));
                }
                Some(now)
            }
        }
    }

    /// The login went well, or failed for a reason that is nobody's guess (the machine is away).
    /// Taken back from the minute it was counted in only: once that is over, what is counted now
    /// are other logins.
    pub fn forgive(&self, user_id: &str, counted: Instant) {
        let mut recent = self.recent.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((since, n)) = recent.get_mut(user_id)
            && *since == counted
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                recent.remove(user_id);
            }
        }
    }
}

/// A login someone started. Dropped as it is, it counts against them.
pub struct Attempt {
    user_id: String,
    counted: Instant,
}

impl Attempt {
    pub fn forgive(self) {
        REFUSED.forgive(&self.user_id, self.counted);
    }
}

/// Counts a login this person starts, unless too many of theirs didn't succeed lately.
pub fn attempt(user_id: &str) -> Option<Attempt> {
    REFUSED.begin(user_id, Instant::now()).map(|counted| Attempt { user_id: user_id.to_string(), counted })
}

/// How sending something to the browser went.
pub enum Sent {
    Yes,
    /// The browser is gone, or took nothing for `BROWSER_TIMEOUT`.
    Gone,
    /// The tunnel was removed or its settings changed meanwhile.
    Ended,
}

/// How long a browser may take nothing: a session whose page stopped reading isn't kept, nor its
/// place among a person's.
const BROWSER_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends the browser one message, for as long as the tunnel is and the browser takes it.
pub async fn to_browser<S>(ws: &mut tokio_tungstenite::WebSocketStream<S>, msg: tokio_tungstenite::tungstenite::Message, app: &App) -> Sent
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use futures_util::SinkExt;
    tokio::select! {
        r = tokio::time::timeout(BROWSER_TIMEOUT, ws.send(msg)) => if matches!(r, Ok(Ok(()))) { Sent::Yes } else { Sent::Gone },
        _ = app.ended.cancelled() => Sent::Ended,
    }
}

/// Serves HTTP/1.1 (with WebSocket upgrades) on one data stream until the peer closes it or the
/// tunnel's settings change: the server keeps connections for later requests, and must not go on
/// reaching the old settings through one.
pub async fn serve<S>(stream: S, app: Arc<App>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ended = app.ended.clone();
    let service = service_fn(move |req| {
        let app = app.clone();
        async move { Ok::<_, Infallible>(handle(app, req)) }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades();
    tokio::select! {
        r = conn => {
            if let Err(e) = r {
                tracing::debug!(error = %e, "web app connection ended");
            }
        }
        _ = ended.cancelled() => {}
    }
}

fn handle(app: Arc<App>, req: Request<Incoming>) -> Response<Body> {
    if req.uri().path() == "/ws" {
        return socket(app, req);
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return method_not_allowed();
    }
    match (app.app, req.uri().path()) {
        (WebApp::Ssh, "/") => ssh::page(&app, person(req.headers()).as_ref()),
        (WebApp::Ssh, _) => shell::terminal_asset(&req).unwrap_or_else(not_found),
        (WebApp::Vnc, "/") => vnc::page(&app),
        // The page's layout is the terminal page's, with its font and nothing else of it.
        (WebApp::Vnc, "/assets/symbols-nerd-font-mono.woff2") => shell::terminal_asset(&req).unwrap_or_else(not_found),
        (WebApp::Vnc, _) => vnc::asset(&req).unwrap_or_else(not_found),
    }
}

/// A session: only for someone the server names, from this tunnel's own page.
fn socket(app: Arc<App>, req: Request<Incoming>) -> Response<Body> {
    let Some(who) = person(req.headers()) else {
        return text(StatusCode::FORBIDDEN, "this page opens only for people the server has signed in\n");
    };
    match app.app {
        WebApp::Ssh => shell::websocket(req, shell::MAX_MESSAGE, move |ws, peer| ssh::run(ws, app, who, peer)),
        WebApp::Vnc => shell::websocket(req, vnc::MAX_MESSAGE, move |ws, peer| vnc::run(ws, app, who, peer)),
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn a_person_is_named_once_and_plainly() {
        let ann = [("x-magicpipes-user", "ann@example.com"), ("x-magicpipes-user-id", "us_k8P4x2m9qa")];
        assert_eq!(person(&headers(&ann)), Some(Person { id: "us_k8P4x2m9qa".into(), email: "ann@example.com".into() }));
        // Nobody: a public tunnel's request, or one that reached the agent some other way.
        assert_eq!(person(&headers(&[])), None);
        assert_eq!(person(&headers(&ann[..1])), None);
        assert_eq!(person(&headers(&ann[1..])), None);
        // Two of one: the server sets exactly one.
        let twice = [ann[0], ann[1], ("x-magicpipes-user", "root@example.com")];
        assert_eq!(person(&headers(&twice)), None);
        let twice = [ann[0], ann[1], ("x-magicpipes-user-id", "us_root")];
        assert_eq!(person(&headers(&twice)), None);
        // An id or an address that isn't one line of printable text.
        for odd in ["", "us a", "us/../x", &"u".repeat(65)] {
            assert_eq!(person(&headers(&[ann[0], ("x-magicpipes-user-id", odd)])), None, "{odd:?}");
        }
        for odd in ["", "ann @example.com", "ann\t@example.com", &format!("{}@example.com", "a".repeat(250))] {
            assert_eq!(person(&headers(&[("x-magicpipes-user", odd), ann[1]])), None, "{odd:?}");
        }
        // An address in another script is a person too (the server takes them), though not bytes
        // that are no text.
        let mut h = headers(&[ann[1]]);
        h.insert("x-magicpipes-user", HeaderValue::from_bytes("josé@example.com".as_bytes()).unwrap());
        assert_eq!(person(&h).map(|p| p.email), Some("josé@example.com".to_string()));
        h.insert("x-magicpipes-user", HeaderValue::from_bytes(b"jos\xe9@example.com").unwrap());
        assert_eq!(person(&h), None);
        // An address the server takes but a certificate can't carry is still its person: a desktop
        // names nobody to the machine, and the terminal says why it can't (`ssh::run`).
        for odd in ["a\"b@example.com", "ann@example.com,root@example.com", "o'neil@example.com", "josé@example.com"] {
            let who = person(&headers(&[("x-magicpipes-user", odd), ann[1]])).expect(odd);
            assert!(!magicpipes_core::sshcert::valid_principal(&who.email), "{odd:?}");
        }
    }

    #[test]
    fn a_person_gets_a_few_refused_logins_a_minute() {
        let (refused, start) = (Refused::default(), Instant::now());
        // Counted as they start: as many at once as there are sessions get no more than the limit.
        for i in 0..MAX_REFUSED {
            assert!(refused.begin("us_a", start).is_some(), "attempt {i}");
        }
        assert!(refused.begin("us_a", start + Duration::from_secs(59)).is_none(), "no more for now");
        assert!(refused.begin("us_b", start).is_some(), "someone else is not held up");
        // One that went well is taken back; one given up halfway is not.
        refused.forgive("us_a", start);
        assert!(refused.begin("us_a", start + Duration::from_secs(59)).is_some());
        assert!(refused.begin("us_a", start + Duration::from_secs(59)).is_none());
        let later = start + REFUSED_WINDOW;
        assert_eq!(refused.begin("us_a", later), Some(later), "and again a minute later");
        // A login counted in the minute before that ends well now: it takes nothing back from
        // this minute's, or each good login would hide a guess made after it.
        refused.forgive("us_a", start);
        assert_eq!(refused.recent.lock().unwrap().get("us_a").map(|(_, n)| *n), Some(1));
        // Logins that all go well leave nothing behind.
        for _ in 0..100 {
            let counted = refused.begin("us_c", start).expect("counted");
            refused.forgive("us_c", counted);
        }
        assert!(!refused.recent.lock().unwrap().contains_key("us_c"));
        // Remembered only for a minute, and never more people than fit; the rest aren't held up.
        assert!(refused.begin("us_b", start + REFUSED_WINDOW * 2).is_some());
        assert_eq!(refused.recent.lock().unwrap().len(), 1);
        for i in 0..MAX_REMEMBERED + 10 {
            assert!(refused.begin(&format!("us_{i}"), start + REFUSED_WINDOW * 2).is_some());
        }
        assert!(refused.recent.lock().unwrap().len() <= MAX_REMEMBERED);
    }

    #[test]
    fn a_person_has_a_few_sessions_and_the_agent_a_few_dozen() {
        let limits = Arc::new(Limits::default());
        let mine: Vec<_> = (0..MAX_PER_PERSON).map(|_| limits.take("us_a").expect("room")).collect();
        assert!(limits.take("us_a").is_none(), "over the per-person limit");
        assert!(limits.take("us_b").is_some(), "others still get one, and give it back");
        drop(mine);
        assert!(limits.take("us_a").is_some(), "given back");
        // In all: each of many people holds a few.
        let all: Vec<_> = (0..MAX_SESSIONS).map(|i| limits.take(&format!("us_{}", i / 4)).expect("room")).collect();
        assert!(limits.take("us_new").is_none(), "the agent is full");
        drop(all);
        assert!(limits.take("us_new").is_some());
        assert_eq!(limits.open.lock().unwrap().1.len(), 0, "nobody is remembered once their sessions end");
    }

    #[test]
    fn a_machine_is_named_as_an_address() {
        let app = |host: &str| App { app: WebApp::Ssh, tunnel_id: "tn".into(), host: host.into(), port: 22, host_key: None, ended: CancellationToken::new() };
        assert_eq!(app("127.0.0.1").machine(), "127.0.0.1:22");
        assert_eq!(app("::1").machine(), "[::1]:22");
    }

    /// The page's handler itself (test plan `agent-served-terminal.md`, B10): a WebSocket handshake
    /// for `/ws` from the page's own origin, good in every other way, starts no session unless it
    /// names exactly one person, by an address a certificate can carry.
    #[tokio::test]
    async fn the_handler_starts_no_session_for_a_request_that_names_nobody() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// The status line the handler answers a handshake carrying these headers with.
        async fn answer(identity: &[(&str, &str)]) -> String {
            let (mut browser, stream) = tokio::io::duplex(64 * 1024);
            // No host key is kept, so a session that did start would reach no machine.
            let app = Arc::new(App { app: WebApp::Ssh, tunnel_id: "tn_1".into(), host: "127.0.0.1".into(), port: 9, host_key: None, ended: CancellationToken::new() });
            let serving = tokio::spawn(serve(stream, app));
            let mut request = String::from(
                "GET /ws HTTP/1.1\r\nHost: box.t.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            );
            // From the tunnel's own page, unless the case says where from.
            if !identity.iter().any(|(name, _)| *name == "Origin") {
                request.push_str("Origin: https://box.t.test\r\n");
            }
            for (name, value) in identity {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
            request.push_str("\r\n");
            browser.write_all(request.as_bytes()).await.unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 1024]);
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                match tokio::time::timeout(Duration::from_secs(10), browser.read(&mut buf)).await.expect("an answer") {
                    Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                    _ => break,
                }
            }
            serving.abort();
            String::from_utf8_lossy(&got).lines().next().unwrap_or_default().to_string()
        }

        let (user, id) = (("X-MagicPipes-User", "ann@example.com"), ("X-MagicPipes-User-Id", "us_k8P4x2m9qa"));
        // The control: named once and plainly, the same handshake is taken.
        assert_eq!(answer(&[user, id]).await, "HTTP/1.1 101 Switching Protocols");
        let nobody: [(&str, &[(&str, &str)]); 8] = [
            ("no identity headers", &[]),
            ("the address alone", &[user]),
            ("the id alone", &[id]),
            ("two addresses", &[user, id, ("X-MagicPipes-User", "root@example.com")]),
            ("the same address twice", &[user, user, id]),
            ("two ids", &[user, id, ("X-MagicPipes-User-Id", "us_root")]),
            ("a space in the address", &[("X-MagicPipes-User", "ann @example.com"), id]),
            ("an empty address", &[("X-MagicPipes-User", ""), id]),
        ];
        for (what, identity) in nobody {
            assert_eq!(answer(identity).await, "HTTP/1.1 403 Forbidden", "{what}");
        }
        // An address the server takes but a certificate can't carry is somebody: the handshake is
        // taken, and the terminal says why it goes no further on the page (`ssh::run`).
        for odd in ["a\"b@example.com", "ann@example.com,root@example.com", "ann"] {
            assert_eq!(answer(&[("X-MagicPipes-User", odd), id]).await, "HTTP/1.1 101 Switching Protocols", "{odd}");
        }
        // And only from this tunnel's own page, whoever is named.
        assert_eq!(answer(&[user, id, ("Origin", "https://elsewhere.example")]).await, "HTTP/1.1 403 Forbidden");
    }

    /// B5 of docs/test-plans/agent-served-vnc.md: the page's handler, asked for `/ws` by a request
    /// the server put no person's name on (neither header, one of the two, or two values for one),
    /// answers 403 and starts no desktop: nothing connects to the VNC server. With one of each, the
    /// same request is a desktop, so it is the names that decide.
    #[tokio::test]
    async fn b5_a_desktop_is_only_for_a_request_that_names_one_person() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The VNC server, which counts who came.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let came = Arc::new(AtomicUsize::new(0));
        let counting = came.clone();
        tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                counting.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let _ = tcp.write_all(b"RFB 003.008\n").await;
                    let mut buf = [0u8; 64];
                    while let Ok(1..) = tcp.read(&mut buf).await {}
                });
            }
        });
        let app = Arc::new(App { app: WebApp::Vnc, tunnel_id: "tn".into(), host: "127.0.0.1".into(), port, host_key: None, ended: CancellationToken::new() });

        // A WebSocket handshake for /ws as the page's own script sends it, with `named` as the
        // server's headers: the answer's head, and the connection.
        let ask = |named: &[(&str, &str)]| {
            let (mut browser, agent) = tokio::io::duplex(1 << 16);
            tokio::spawn(serve(agent, app.clone()));
            let mut request = "GET /ws HTTP/1.1\r\nHost: pi.t.test\r\nOrigin: https://pi.t.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                               Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                .to_string();
            for (name, value) in named {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
            request.push_str("\r\n");
            async move {
                browser.write_all(request.as_bytes()).await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let byte = tokio::time::timeout(Duration::from_secs(10), browser.read_u8()).await.expect("an answer").expect("a whole head");
                    head.push(byte);
                }
                (String::from_utf8(head).unwrap(), browser)
            }
        };

        let (user, id) = (("X-MagicPipes-User", "cy@example.com"), ("X-MagicPipes-User-Id", "us_k8P4x2m9qa"));
        let nobody: [&[(&str, &str)]; 7] = [
            &[],
            &[user],
            &[id],
            &[user, id, ("X-MagicPipes-User", "root@example.com")],
            &[user, id, ("X-MagicPipes-User-Id", "us_root")],
            &[user, user, id],
            &[user, id, id],
        ];
        for named in nobody {
            let (head, mut browser) = ask(named).await;
            assert!(head.starts_with("HTTP/1.1 403 "), "{named:?}: {head}");
            assert!(!head.to_ascii_lowercase().contains("sec-websocket-accept"), "{named:?}: {head}");
            // Not a WebSocket: what follows is the refusal's text, and nothing of a desktop.
            let mut rest = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(10), browser.read(&mut rest)).await.expect("the answer's body").unwrap();
            assert!(!rest[..n].windows(4).any(|w| w == b"RFB "), "{named:?}: {:?}", String::from_utf8_lossy(&rest[..n]));
        }
        // A connection would have been made by now, were one made at all: the same handler makes one
        // for the request below before it answers the next thing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(came.load(Ordering::SeqCst), 0, "no request without one person reached the VNC server");

        // The control: one of each, and the same request is a desktop, which starts with the greeting.
        let (head, browser) = ask(&[user, id]).await;
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(browser, tokio_tungstenite::tungstenite::protocol::Role::Client, None).await;
        let first = tokio::time::timeout(Duration::from_secs(10), futures_util::StreamExt::next(&mut ws)).await.expect("the greeting");
        assert!(matches!(&first, Some(Ok(tokio_tungstenite::tungstenite::Message::Binary(b))) if b.as_ref() == b"RFB 003.008\n"), "{first:?}");
        assert_eq!(came.load(Ordering::SeqCst), 1);
    }
}
