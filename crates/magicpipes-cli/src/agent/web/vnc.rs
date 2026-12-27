//! A machine's VNC desktop in the browser, served by the agent (`add 5900 --vnc --web`).
//!
//! The page is noVNC (`magicpipes_core::vnc`, the same files the server's own desktop page uses),
//! which speaks RFB itself inside the WebSocket. This side only carries bytes between it and the
//! VNC server the agent's user named, as websockify would; it reads the server's greeting first,
//! so the page can say when what answers isn't a VNC server. The VNC server checks its own
//! password, if it has one: who may get this far is the tunnel's business (its level and tags),
//! and a session is started only for someone the server names (`agent::web`).

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::{HeaderValue, Request, Response, header};
use hyper::body::Incoming;
use magicpipes_core::mux::COPY_BUFFER;
use magicpipes_core::terminal;
use magicpipes_core::theme::{GLYPH, STYLE};
use magicpipes_core::vnc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use super::super::serve::{Body, esc, full};
use super::super::shell::{self, Asset};
use super::{App, MAX_PER_PERSON, Person};
use crate::platform;

/// Reaching the VNC server and reading its greeting.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(30);
/// A write the VNC server doesn't take for this long ends the session: it has stopped reading.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest message taken from the page. noVNC sends at most 10 KiB at a time (its send queue,
/// `core/websock.js`), a pasted clipboard included.
pub const MAX_MESSAGE: usize = 64 * 1024;

/// Why a desktop couldn't open: the WebSocket closes with 4000 + an HTTP status, which the page,
/// holding the socket, reads (`page.mjs`; the server's desktop page uses the same codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    TooMany = 429,
    /// The machine didn't answer, or not as a VNC server.
    Unreachable = 502,
}

/// noVNC's files and the page's script, by path under `/assets/vnc/<version>/`, each compressed on
/// first use.
static FILES: LazyLock<Vec<(String, Asset)>> = LazyLock::new(|| {
    let novnc = vnc::FILES.iter().map(|(path, body)| (format!("novnc/{path}"), Asset::new(body.as_bytes())));
    std::iter::once(("page.mjs".to_string(), Asset::new(vnc::PAGE_JS.as_bytes()))).chain(novnc).collect()
});

/// One of the page's scripts, if the request names one of this build's: another version's address
/// would keep these files under it for good.
pub fn asset(req: &Request<Incoming>) -> Option<Response<Body>> {
    let path = req.uri().path().strip_prefix("/assets/vnc/")?.strip_prefix(vnc::version())?.strip_prefix('/')?;
    let (_, file) = FILES.iter().find(|(p, _)| p == path)?;
    let mut resp = shell::asset(req, file, "text/javascript; charset=utf-8");
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=31536000, immutable"));
    Some(resp)
}

/// The desktop page: the same for everyone.
pub fn page(app: &App) -> Response<Body> {
    let mut resp = Response::new(full(render(&app.machine())));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    // Only for people the tunnel is shared with: nothing between them and here keeps a copy.
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(vnc::CSP));
    resp
}

fn render(machine: &str) -> String {
    format!(
        r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><meta name="referrer" content="no-referrer"><title>{machine} · MagicPipes</title>
<style>{STYLE}{term_style}{desk_style}</style></head>
<body data-ws="/ws" data-name="{machine}">
<header class="top"><div class="top-in"><h1 class="brand">{GLYPH}<span class="nm">{machine}</span></h1>
<div class="side"><span class="status" id="st" role="status">Not connected</span><span class="badge rw">VNC</span></div></div></header>
<main class="tm">
<div class="cmd">{toolbar}</div>
<div class="screen desk" id="screen">{screen}<div class="notice" id="nt" hidden><span id="nt-text"></span></div></div>
<noscript><p class="note">The remote desktop needs JavaScript.</p></noscript>
</main>
<script type="module" src="/assets/vnc/{version}/page.mjs"></script>
</body></html>"##,
        machine = esc(machine),
        version = vnc::version(),
        term_style = terminal::style("/assets"),
        desk_style = vnc::STYLE,
        toolbar = vnc::TOOLBAR,
        screen = vnc::SCREEN,
    )
}

/// Whether the VNC server at `host:port` greets as one now: asked when a tunnel is added, so that
/// a wrong port is said then and not to whoever opens the page.
pub async fn greets(host: &str, port: u16) -> bool {
    tokio::time::timeout(CONNECT_TIMEOUT, async {
        let mut tcp = platform::connect_app(host, port).await.ok()?;
        let mut greeting = [0u8; vnc::RFB_GREETING];
        tcp.read_exact(&mut greeting).await.ok()?;
        vnc::greets(&greeting).then_some(())
    })
    .await
    .ok()
    .flatten()
    .is_some()
}

/// Serves one desktop until it ends.
pub async fn run<S>(mut ws: WebSocketStream<S>, app: Arc<App>, who: Person, peer: String)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Some(_slot) = super::slot(&who.id) else {
        tracing::debug!(user = %who.id, "refusing a desktop: {MAX_PER_PERSON} sessions open, or the agent is at its limit");
        return close_with(ws, Refusal::TooMany).await;
    };
    let reached = async {
        let mut tcp = platform::connect_app(&app.host, app.port).await.ok()?;
        let _ = tcp.set_nodelay(true);
        let mut greeting = [0u8; vnc::RFB_GREETING];
        tcp.read_exact(&mut greeting).await.ok()?;
        vnc::greets(&greeting).then_some((tcp, greeting))
    };
    let reached = tokio::select! {
        r = tokio::time::timeout(CONNECT_TIMEOUT, reached) => r.ok().flatten(),
        _ = app.ended.cancelled() => None,
    };
    let Some((tcp, greeting)) = reached else {
        tracing::debug!(tunnel = %app.tunnel_id, machine = %app.machine(), "the machine didn't greet as a VNC server");
        return close_with(ws, Refusal::Unreachable).await;
    };
    if ws.send(Message::Binary(greeting.to_vec().into())).await.is_err() {
        return;
    }
    tracing::info!(user = %who.id, email = %who.email, tunnel = %app.tunnel_id, %peer, "VNC desktop opened");
    pump(&mut ws, tcp, &app).await;
    tracing::info!(user = %who.id, tunnel = %app.tunnel_id, "VNC desktop closed");
    let _ = tokio::time::timeout(Duration::from_secs(5), ws.close(None)).await;
}

/// Carries the page's messages to the machine and back, until either ends or the tunnel's settings
/// change. The server closes the browser's connection when its person may no longer open the page.
///
/// The machine is read while it is written to: a VNC server in the middle of sending a screen
/// reads nothing until that is taken, and a write that waited for it without reading would have
/// the two wait for each other.
async fn pump<S, T>(ws: &mut WebSocketStream<S>, machine: T, app: &App)
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_machine, to_machine) = tokio::io::split(machine);
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    let mut buf = vec![0u8; COPY_BUFFER];
    // The half that writes to the machine: here while nothing is on its way, and in `writing` with
    // the one message that is. The page's next message waits for that one, which is the
    // backpressure on a browser that sends faster than the machine reads.
    let mut idle = Some(to_machine);
    let mut writing = None;
    loop {
        tokio::select! {
            _ = app.ended.cancelled() => return,
            (half, wrote) = async {
                match writing.as_mut() {
                    Some(write) => write.await,
                    None => std::future::pending::<(tokio::io::WriteHalf<T>, bool)>().await,
                }
            }, if writing.is_some() => {
                writing = None;
                // A machine that stopped reading doesn't hold the session open.
                if !wrote {
                    return;
                }
                idle = Some(half);
            }
            msg = ws.next(), if writing.is_none() => match msg {
                Some(Ok(Message::Binary(data))) => {
                    let Some(mut half) = idle.take() else { return };
                    // One message, one write.
                    writing = Some(Box::pin(async move {
                        let wrote = matches!(tokio::time::timeout(WRITE_TIMEOUT, half.write_all(&data)).await, Ok(Ok(())));
                        (half, wrote)
                    }));
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                Some(Ok(_)) => {}
            },
            n = from_machine.read(&mut buf) => match n {
                Ok(n) if n > 0 => {
                    // A browser that stopped reading keeps no desktop open, removed or not.
                    if !matches!(super::to_browser(ws, Message::Binary(buf[..n].to_vec().into()), app).await, super::Sent::Yes) {
                        return;
                    }
                }
                _ => return,
            },
            _ = ping.tick() => {
                if !matches!(super::to_browser(ws, Message::Ping(Default::default()), app).await, super::Sent::Yes) {
                    return;
                }
            }
        }
    }
}

/// Closes the WebSocket with the reason as its code.
async fn close_with<S>(mut ws: WebSocketStream<S>, why: Refusal)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let frame = CloseFrame { code: CloseCode::Library(4000 + why as u16), reason: "".into() };
    let _ = tokio::time::timeout(Duration::from_secs(5), ws.close(Some(frame))).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_escapes_and_loads_its_script_from_here() {
        let html = render("a<b:5900");
        assert!(html.contains("<title>a&lt;b:5900 · MagicPipes</title>") && html.contains(r#"data-name="a&lt;b:5900""#), "{html}");
        let script = format!(r#"<script type="module" src="/assets/vnc/{}/page.mjs"></script>"#, vnc::version());
        assert!(html.contains(r#"<body data-ws="/ws""#) && html.contains(&script), "{html}");
        assert!(vnc::version().len() == 16 && vnc::version().bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(html.contains(r#"id="vnc""#) && html.contains(r#"id="go""#) && html.contains(r#"id="st""#) && html.contains(r#"id="nt-text""#));
        // Nothing inline to run: the policy allows scripts from here only.
        assert!(!html.contains("<script>") && !html.contains("nonce=") && vnc::CSP.contains("script-src 'self';"));
    }

    #[test]
    fn every_script_has_an_address() {
        assert_eq!(FILES.len(), vnc::FILES.len() + 1);
        assert!(FILES.iter().any(|(p, _)| p == "page.mjs") && FILES.iter().any(|(p, _)| p == "novnc/core/rfb.js"));
        // The page's own import resolves to one of them.
        assert!(vnc::PAGE_JS.contains(r#"from "./novnc/core/rfb.js""#));
    }

    #[tokio::test]
    async fn only_a_vnc_server_greets() {
        use tokio::io::AsyncWriteExt;
        let serve = |greeting: &'static [u8]| async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let _ = s.write_all(greeting).await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });
            port
        };
        assert!(greets("127.0.0.1", serve(b"RFB 003.008\n").await).await);
        assert!(!greets("127.0.0.1", serve(b"SSH-2.0-OpenSSH_9.9\r\n").await).await);
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        assert!(!greets("127.0.0.1", free).await);
    }

    /// The pump carries bytes both ways whole, and ends when either side does.
    #[tokio::test]
    async fn bytes_go_both_ways_until_one_side_ends() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (browser_io, agent_io) = tokio::io::duplex(1 << 16);
        let (machine_near, mut machine_far) = tokio::io::duplex(1 << 16);
        let app = App { app: crate::state::WebApp::Vnc, tunnel_id: "tn".into(), host: "h".into(), port: 1, host_key: None, ended: tokio_util::sync::CancellationToken::new() };
        let pumping = tokio::spawn(async move {
            let mut ws = WebSocketStream::from_raw_socket(agent_io, Role::Server, None).await;
            pump(&mut ws, machine_near, &app).await;
        });
        let mut browser = WebSocketStream::from_raw_socket(browser_io, Role::Client, None).await;
        browser.send(Message::Binary(b"from the page".to_vec().into())).await.unwrap();
        let mut got = [0u8; 13];
        machine_far.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"from the page");
        // More than any pipe here holds: written while the page reads.
        let big = vec![7u8; 300_000];
        let (from_machine, mut to_machine) = tokio::io::split(machine_far);
        let (len, writing) = (big.len(), tokio::spawn(async move { to_machine.write_all(&big).await.map(|()| to_machine) }));
        let mut seen = 0;
        while seen < len {
            match tokio::time::timeout(Duration::from_secs(10), browser.next()).await.expect("the machine's bytes") {
                Some(Ok(Message::Binary(b))) => {
                    assert!(b.iter().all(|x| *x == 7));
                    seen += b.len();
                }
                Some(Ok(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(seen, len);
        drop((writing.await.unwrap().unwrap(), from_machine));
        tokio::time::timeout(Duration::from_secs(5), pumping).await.expect("the pump ends with the machine").unwrap();
    }

    /// A machine that answers in step (it reads some, writes as much back, and reads no more
    /// until that is taken, as a VNC server sending a screen does) gets a message larger than the
    /// pipes hold: read while written to, it comes back whole. Written to the end first, the two
    /// would wait for each other until the write is given up.
    #[tokio::test]
    async fn the_machine_is_read_while_it_is_written_to() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (browser_io, agent_io) = tokio::io::duplex(1 << 16);
        let (machine_near, mut machine_far) = tokio::io::duplex(1 << 16);
        let app = App { app: crate::state::WebApp::Vnc, tunnel_id: "tn".into(), host: "h".into(), port: 1, host_key: None, ended: tokio_util::sync::CancellationToken::new() };
        tokio::spawn(async move {
            let mut ws = WebSocketStream::from_raw_socket(agent_io, Role::Server, None).await;
            pump(&mut ws, machine_near, &app).await;
        });
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            while let Ok(n) = machine_far.read(&mut buf).await {
                if n == 0 || machine_far.write_all(&buf[..n]).await.is_err() {
                    return;
                }
            }
        });
        let browser = WebSocketStream::from_raw_socket(browser_io, Role::Client, None).await;
        let sent: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
        let (mut to_page, mut from_page) = browser.split();
        let message = sent.clone();
        let sending = tokio::spawn(async move { to_page.send(Message::Binary(message.into())).await.map(|()| to_page) });
        let mut back = Vec::with_capacity(sent.len());
        while back.len() < sent.len() {
            // Far inside the 30 s after which a write nobody takes is given up.
            match tokio::time::timeout(Duration::from_secs(10), from_page.next()).await.unwrap_or_else(|_| panic!("stalled {} bytes in", back.len())) {
                Some(Ok(Message::Binary(b))) => back.extend_from_slice(&b),
                Some(Ok(_)) => {}
                other => panic!("{other:?} {} bytes in", back.len()),
            }
        }
        assert!(back == sent, "what the machine sent back is what it got, in order");
        drop(sending.await.unwrap().unwrap());
    }

    /// C7 of docs/test-plans/agent-served-vnc.md: text messages, pings and empty binary messages
    /// from the browser. Text is ignored, nothing is written to the VNC server for any of them, and
    /// the desktop stays open: bytes after them still go both ways.
    #[tokio::test]
    async fn c7_text_pings_and_empty_messages_write_nothing_and_end_nothing() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (browser_io, agent_io) = tokio::io::duplex(1 << 16);
        let (machine_near, mut machine_far) = tokio::io::duplex(1 << 16);
        let app = App { app: crate::state::WebApp::Vnc, tunnel_id: "tn".into(), host: "h".into(), port: 1, host_key: None, ended: tokio_util::sync::CancellationToken::new() };
        let pumping = tokio::spawn(async move {
            let mut ws = WebSocketStream::from_raw_socket(agent_io, Role::Server, None).await;
            pump(&mut ws, machine_near, &app).await;
        });
        let mut browser = WebSocketStream::from_raw_socket(browser_io, Role::Client, None).await;

        // Each, then bytes that mark where it ended: the VNC server reads the marks one after the
        // other, so nothing was written for what came between them.
        let between: [(&str, Vec<Message>); 5] = [
            ("text", vec![Message::Text("\u{3}\u{0}\u{0}\u{0}not RFB".into())]),
            ("empty text", vec![Message::Text("".into())]),
            ("a ping", vec![Message::Ping(b"are you there".to_vec().into())]),
            ("an empty binary message", vec![Message::Binary(Vec::new().into())]),
            ("all of them, and a pong", vec![Message::Text("x".into()), Message::Ping(Default::default()), Message::Binary(Vec::new().into()), Message::Pong(b"unasked".to_vec().into()), Message::Text("y".into())]),
        ];
        let mut expected = Vec::new();
        for (n, (what, messages)) in between.into_iter().enumerate() {
            for message in messages {
                browser.send(message).await.unwrap();
            }
            let mark = format!("<mark {n}>").into_bytes();
            browser.send(Message::Binary(mark.clone().into())).await.unwrap();
            expected.extend_from_slice(&mark);
            let mut got = vec![0u8; mark.len()];
            tokio::time::timeout(Duration::from_secs(10), machine_far.read_exact(&mut got)).await.unwrap_or_else(|_| panic!("after {what}: the mark")).unwrap();
            assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(&mark), "after {what}: something else was written to the VNC server");
            assert!(!pumping.is_finished(), "{what} ended the desktop");
        }

        // The desktop is open the other way too, and the browser was told nothing but that. (A pong
        // to its ping is the WebSocket's own business.)
        machine_far.write_all(b"from the machine").await.unwrap();
        let mut back = Vec::new();
        while back.len() < 16 {
            match tokio::time::timeout(Duration::from_secs(10), browser.next()).await.expect("the machine's bytes") {
                Some(Ok(Message::Binary(b))) => back.extend_from_slice(&b),
                Some(Ok(Message::Pong(_) | Message::Ping(_))) => {}
                other => panic!("the browser got {other:?}"),
            }
        }
        assert_eq!(back, b"from the machine");

        // With those alone, and no mark after them, the VNC server is written nothing at all: when
        // the browser then closes, the next thing the VNC server reads is the end.
        browser.send(Message::Text("the last text".into())).await.unwrap();
        browser.send(Message::Binary(Vec::new().into())).await.unwrap();
        browser.send(Message::Ping(Default::default())).await.unwrap();
        browser.close(None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), pumping).await.expect("the pump ends with the browser").unwrap();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), machine_far.read_to_end(&mut rest)).await.expect("the end of the stream").unwrap();
        assert_eq!(String::from_utf8_lossy(&rest), "", "written to the VNC server for text, an empty message and a ping");
    }
}
