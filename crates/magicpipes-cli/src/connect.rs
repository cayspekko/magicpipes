//! `magicpipes connect`: reach a private TCP or UDP tunnel, or a remote desktop, from this computer, as yourself.
//!
//! It listens here and, for each local connection (TCP) or local client (UDP), makes an HTTPS
//! connection to the server's management address and upgrades it with a connect pass
//! (`GET /api/v1/connect/<name>`; `data::connect` on the server). After that the connection is
//! the tunnel's: raw bytes for TCP, and for UDP each datagram behind its `u16` length, as the agent
//! carries them.
//!
//! `magicpipes up` (`crate::up`) serves many tunnels at once through the same [`Link`] and the
//! same loops ([`serve_tcp`], [`serve_udp`]), sharing one budget of open connections, in the
//! agent: the command signs in, and the agent uses the pass it kept.
//!
//! A pass comes from signing in: approved in a browser, on this computer or any other, and kept in
//! `connect.json` until it expires. For scripts, an API token (`MAGICPIPES_API_TOKEN`) is traded for
//! a short pass instead, and again before that one expires. The agent plays no part, so a computer
//! that was never enrolled can connect.

use std::collections::HashMap;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::mux::COPY_BUFFER;
use magicpipes_core::proto::{self, CONNECT_PATH, CONNECT_PROTOCOL, Kind};
use magicpipes_core::unix_now;
use rustls::ClientConfig;
use serde_json::{Value, json};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};
use tokio_util::sync::CancellationToken;

use crate::ipc::ErrorInfo;
use crate::state::{AgentConfig, ConnectPasses, SavedPass};
use crate::{https, platform};

/// Connections and UDP clients at once; the server allows a person as many, in all, so `up` shares
/// one budget between every app it serves.
pub(crate) const MAX_OPEN: usize = 64;
/// How long a UDP client's flow lasts without a datagram either way.
const UDP_IDLE: Duration = Duration::from_secs(60);
/// Datagrams queued for a flow while it connects or is busy; more are dropped.
const FLOW_QUEUE: usize = 64;
/// A pass this close to expiring is renewed (with an API token), or replaced by signing in again
/// before listening.
const RENEW_BEFORE_SECS: i64 = 300;
/// With an API token, a pass held this long is traded for a new one before the next connection: a
/// connection ends with the pass that opened it, so each starts with nearly a whole pass (8 hours
/// from servers after 0.2.0, 15 minutes before).
const REFRESH_AFTER_SECS: i64 = 900;
/// Time for a connection's handshake, which includes the agent reaching its service.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

pub struct Options {
    pub tunnel: String,
    pub local: Option<SocketAddr>,
    pub server: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub no_browser: bool,
    pub api_token: Option<String>,
    pub json: bool,
    pub quiet: bool,
}

/// What a sign-in approved in a browser is for, in the words the CLI shows.
pub struct SignIn<'a> {
    /// Where to ask for a code, and with what.
    pub start: &'a str,
    pub body: Value,
    /// The command to run again when it fails.
    pub command: &'a str,
    /// What to tell the person, before the page's address.
    pub ask: &'a str,
    /// The error when it's denied or expires.
    pub refused: ErrorCode,
}

/// A sign-in approved in a browser, on this computer or any other: asks the server for a code,
/// shows the page to approve it at (and opens it here if `open`), and waits. Returns the server's
/// answer once approved, or `None` if the server predates this kind of sign-in.
pub async fn approve_in_browser(server: &str, tls: &Arc<ClientConfig>, s: SignIn<'_>, open: bool, quiet: bool) -> Result<Option<Value>, ErrorInfo> {
    let (status, resp) = https::post_json(server, s.start, tls, &s.body).await.map_err(|e| crate::unreachable_server(&e))?;
    if matches!(status.as_u16(), 404 | 405) {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(error_from(status, &resp, "the server refused to start a sign-in"));
    }
    let bad = || ErrorInfo::new(ErrorCode::Protocol, "unexpected answer to the sign-in request");
    let device_code = resp["device_code"].as_str().ok_or_else(bad)?.to_string();
    // The URL is built here, from the server address the user typed; only a well-formed code
    // from the server goes into it.
    let user_code = resp["user_code"].as_str().filter(|c| c.len() <= 16 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).ok_or_else(bad)?;
    let expires = Duration::from_secs(resp["expires_in_secs"].as_u64().unwrap_or(600).min(900));
    let interval = Duration::from_secs(resp["interval_secs"].as_u64().unwrap_or(2).clamp(1, 10));
    let url = format!("{server}/cli?code={user_code}");
    if !quiet {
        eprintln!("{}\n\n  {url}\n\nIt should show the code {user_code}. Waiting for approval...", s.ask);
    }
    if open {
        platform::open_url(&url);
    }
    let deadline = std::time::Instant::now() + expires;
    let expired = || ErrorInfo::new(s.refused, format!("the code expired before it was approved; run magicpipes {} again", s.command));
    loop {
        tokio::time::sleep(interval).await;
        if std::time::Instant::now() > deadline {
            return Err(expired());
        }
        // A failed poll (network hiccup) is retried until the deadline.
        let Ok((_, resp)) = https::post_json(server, "/api/v1/device/poll", tls, &json!({ "device_code": device_code })).await else { continue };
        match resp["status"].as_str() {
            Some("approved") => return Ok(Some(resp)),
            Some("denied") => return Err(ErrorInfo::new(s.refused, "it was denied in the browser")),
            Some("expired") => return Err(expired()),
            _ => {}
        }
    }
}

/// The server's error, or what its status means when it sent none (an older server).
pub(crate) fn error_from(status: StatusCode, v: &Value, otherwise: &str) -> ErrorInfo {
    match (v["error"]["code"].as_str(), v["error"]["message"].as_str()) {
        (Some(code), message) => ErrorInfo::wire(code, message.unwrap_or(otherwise).to_string()),
        (None, _) if matches!(status.as_u16(), 404 | 405) => outdated(),
        (None, _) => ErrorInfo::new(ErrorCode::Protocol, format!("{otherwise} (HTTP {status})")),
    }
}

fn outdated() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::ServerOutdated, "this server doesn't offer magicpipes connect; it needs a newer magicpipesd")
}

/// A tunnel's name as typed: its name, or its name under the base domain.
fn tunnel_name(asked: &str) -> Result<String, ErrorInfo> {
    let name = asked.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
        return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("'{asked}' isn't a tunnel's name")));
    }
    Ok(name.to_ascii_lowercase())
}

/// Whether a pass traded for an API token is presented once more, with `left` seconds to go and
/// held for `held`: not when it is about to end, and not once it has been held a while, so that a
/// connection, which ends with its pass, has most of the pass's life ahead of it.
fn token_pass_serves(left: i64, held: i64) -> bool {
    left > RENEW_BEFORE_SECS && held < REFRESH_AFTER_SECS
}

/// How `connect` or `up` reaches the server and signs in.
pub(crate) struct LinkOptions<'a> {
    pub server: Option<&'a str>,
    /// An extra CA certificate to trust (PEM).
    pub ca_pem: Option<String>,
    pub api_token: Option<&'a str>,
    pub no_browser: bool,
    pub quiet: bool,
    /// The command to run again to sign in, in messages: `connect` or `up`.
    pub command: &'static str,
    /// It may sign in, in a browser: a command, which has a terminal. Never the agent, which only
    /// uses the pass a command kept.
    pub interactive: bool,
}

/// What the server says a tunnel is, for someone who may connect to it.
pub(crate) struct Found {
    pub kind: Kind,
    pub online: bool,
}

/// The server, and the pass this computer connects with.
pub(crate) struct Link {
    server: String,
    tls: Arc<ClientConfig>,
    ca_pem: Option<String>,
    api_token: Option<String>,
    no_browser: bool,
    quiet: bool,
    command: &'static str,
    interactive: bool,
    /// The pass in use, when it expires and when this run got it. Held while one is renewed, so
    /// one at a time is.
    pass: tokio::sync::Mutex<Option<(String, i64, i64)>>,
}

impl Link {
    pub(crate) fn new(o: &LinkOptions<'_>) -> Result<Self, ErrorInfo> {
        let config = |e: String| ErrorInfo::new(ErrorCode::ConfigError, e);
        let enrolled = AgentConfig::load().map_err(|e| config(format!("{e:#}")))?;
        let server = match (o.server, &enrolled) {
            (Some(s), _) => s.trim().trim_end_matches('/').to_string(),
            (None, Some(c)) => c.server.clone(),
            (None, None) => {
                return Err(ErrorInfo::new(
                    ErrorCode::NotLoggedIn,
                    "say which server with --server https://<server>, or enroll this machine with `magicpipes login`",
                ));
            }
        };
        https::parse_server(&server).map_err(|e| ErrorInfo::new(ErrorCode::InvalidServer, e.to_string()))?;
        let saved = ConnectPasses::load().passes.remove(&server);
        let ca_pem = match &o.ca_pem {
            Some(pem) => Some(pem.clone()),
            None => saved.as_ref().and_then(|s| s.ca_cert_pem.clone()).or_else(|| enrolled.filter(|c| c.server == server).and_then(|c| c.ca_cert_pem)),
        };
        let tls = https::tls_config(ca_pem.as_deref()).map_err(|e| config(format!("{e:#}")))?;
        let api_token = o.api_token.map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
        // An API token stands for its own person, whoever signed in on this computer.
        let pass = if api_token.is_none() { saved.map(|s| (s.pass, s.expires_at, unix_now())) } else { None };
        let (no_browser, quiet, command, interactive) = (o.no_browser, o.quiet, o.command, o.interactive);
        Ok(Self { server, tls, ca_pem, api_token, no_browser, quiet, command, interactive, pass: tokio::sync::Mutex::new(pass) })
    }

    /// The server's management URL.
    pub(crate) fn server(&self) -> &str {
        &self.server
    }

    /// The extra CA it trusts, and the API token it trades for passes: what a new agent taking
    /// over `up` needs to reach the server as this one does. Never logged.
    #[cfg(unix)]
    pub(crate) fn carried(&self) -> (Option<&str>, Option<&str>) {
        (self.ca_pem.as_deref(), self.api_token.as_deref())
    }

    /// Signs in again after the agent found the pass refused (`up`).
    #[cfg(unix)]
    pub(crate) async fn sign_in_again(&self) -> Result<(), ErrorInfo> {
        self.forget().await;
        self.sign_in().await
    }

    /// The pass to present: the current one while it lasts; with an API token, a new one once
    /// this one has been held a while or is about to end (`token_pass_serves`).
    async fn pass(&self) -> Result<String, ErrorInfo> {
        let mut current = self.pass.lock().await;
        let now = unix_now();
        let (left, held) = current.as_ref().map_or((0, 0), |(_, expires, since)| (expires - now, now - since));
        match (current.as_ref(), &self.api_token) {
            (Some((p, ..)), None) if left > 0 => Ok(p.clone()),
            (Some((p, ..)), Some(_)) if token_pass_serves(left, held) => Ok(p.clone()),
            (_, Some(token)) => {
                let (status, v) =
                    https::call(&self.server, Method::POST, "/api/v1/passes", &self.tls, Some(token), None).await.map_err(|e| crate::unreachable_server(&e))?;
                if !status.is_success() {
                    return Err(error_from(status, &v, "the server refused the API token"));
                }
                let pass = v["pass"].as_str().ok_or_else(|| ErrorInfo::new(ErrorCode::Protocol, "unexpected answer to the API token"))?.to_string();
                *current = Some((pass.clone(), v["expires_at"].as_i64().unwrap_or(0), now));
                Ok(pass)
            }
            (_, None) => Err(signed_out(self.command)),
        }
    }

    /// Signs in in a browser and keeps the pass, for later runs too.
    async fn sign_in(&self) -> Result<(), ErrorInfo> {
        if !self.interactive {
            return Err(signed_out(self.command));
        }
        let s = SignIn {
            start: "/api/v1/passes/device",
            body: json!({ "machine": platform::hostname() }),
            command: self.command,
            ask: "To connect as you, open this page and approve it, in a browser here or on any other device:",
            refused: ErrorCode::Unauthenticated,
        };
        let open = !self.no_browser && std::io::stdin().is_terminal();
        let v = approve_in_browser(&self.server, &self.tls, s, open, self.quiet).await?.ok_or_else(outdated)?;
        let bad = || ErrorInfo::new(ErrorCode::Protocol, "unexpected answer to the sign-in");
        let pass = v["pass"].as_str().ok_or_else(bad)?.to_string();
        let expires_at = v["expires_at"].as_i64().ok_or_else(bad)?;
        let mut saved = ConnectPasses::load();
        saved.passes.retain(|_, p| p.expires_at > unix_now());
        saved.passes.insert(self.server.clone(), SavedPass { pass: pass.clone(), expires_at, ca_cert_pem: self.ca_pem.clone() });
        if let Err(e) = saved.save() {
            eprintln!("Warning: couldn't keep the sign-in for next time: {e:#}");
        }
        *self.pass.lock().await = Some((pass, expires_at, unix_now()));
        Ok(())
    }

    /// Forgets a pass the server no longer takes.
    async fn forget(&self) {
        *self.pass.lock().await = None;
        let mut saved = ConnectPasses::load();
        if saved.passes.remove(&self.server).is_some() {
            let _ = saved.save();
        }
    }

    /// What the tunnel is and whether it's online, signing in first when this computer has no pass
    /// that will last a while.
    pub(crate) async fn find(&self, name: &str) -> Result<Found, ErrorInfo> {
        let mut signed_in = false;
        loop {
            let lasting = self.pass.lock().await.as_ref().is_some_and(|(_, expires, _)| expires - unix_now() > RENEW_BEFORE_SECS);
            if self.api_token.is_none() && !lasting {
                self.sign_in().await?;
                signed_in = true;
            }
            let pass = self.pass().await?;
            let path = format!("{CONNECT_PATH}{name}");
            let (status, v) = https::call(&self.server, Method::GET, &path, &self.tls, Some(&pass), None).await.map_err(|e| crate::unreachable_server(&e))?;
            if status.is_success() {
                // An RDP tunnel is TCP to a Remote Desktop client.
                let kind = serde_json::from_value::<Kind>(v["kind"].clone()).ok().filter(|k| k.has_port() || k.is_desktop());
                let kind = kind.ok_or_else(|| ErrorInfo::new(ErrorCode::Protocol, "unexpected answer about the tunnel"))?;
                return Ok(Found { kind, online: v["online"].as_bool().unwrap_or(true) });
            }
            // Signed out everywhere, or a pass from before the server's key changed.
            if status == StatusCode::UNAUTHORIZED && self.api_token.is_none() && !signed_in {
                self.forget().await;
                continue;
            }
            return Err(error_from(status, &v, "the server refused"));
        }
    }

    /// The apps the person may open, as the server lists them for a pass (protocol 15), read up to
    /// `limit` bytes. A server that doesn't say it can is `server_outdated`, whatever it answered:
    /// an older one refuses the pass, which isn't a reason to sign in again. A refused pass is
    /// signed in again in a command, and read again from `connect.json` in the agent, where a
    /// command may have kept a new one.
    #[cfg(unix)]
    pub(crate) async fn apps(&self, limit: usize) -> Result<Value, ErrorInfo> {
        let mut again = true;
        loop {
            let lasting = self.pass.lock().await.as_ref().is_some_and(|(_, expires, _)| expires - unix_now() > RENEW_BEFORE_SECS);
            if self.api_token.is_none() && !lasting && self.interactive {
                self.sign_in().await?;
                again = false;
            }
            let pass = self.pass().await?;
            let (status, protocol, v) =
                https::exchange(&self.server, Method::GET, proto::APPS_PATH, &self.tls, Some(&pass), None, limit).await.map_err(|e| crate::unreachable_server(&e))?;
            if protocol.is_none_or(|p| p < proto::APPS_PROTOCOL) {
                return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "this server is too old to list your apps for magicpipes up; it needs a newer magicpipesd"));
            }
            if status.is_success() {
                return Ok(v);
            }
            if status == StatusCode::UNAUTHORIZED && self.api_token.is_none() && again {
                again = false;
                if self.interactive {
                    self.forget().await;
                } else if !self.reload().await {
                    return Err(signed_out(self.command));
                }
                continue;
            }
            return Err(error_from(status, &v, "the server refused to list your apps"));
        }
    }

    /// The agent's way to a new sign-in: the pass a command kept in `connect.json`, if it's another
    /// than the one refused. Read off the agent's other threads.
    #[cfg(unix)]
    async fn reload(&self) -> bool {
        let server = self.server.clone();
        let saved = tokio::task::spawn_blocking(move || ConnectPasses::load().passes.remove(&server)).await.ok().flatten();
        let mut current = self.pass.lock().await;
        match saved {
            Some(s) if current.as_ref().is_none_or(|(p, ..)| *p != s.pass) && s.expires_at > unix_now() => {
                *current = Some((s.pass, s.expires_at, unix_now()));
                true
            }
            _ => false,
        }
    }

    /// A connection to the tunnel through the server.
    pub(crate) async fn open(&self, name: &str) -> Result<TokioIo<hyper::upgrade::Upgraded>, ErrorInfo> {
        let pass = self.pass().await?;
        let (host, port) = https::parse_server(&self.server).map_err(|e| ErrorInfo::new(ErrorCode::InvalidServer, e.to_string()))?;
        let attempt = async {
            let stream = https::connect(&host, port, &self.tls, None).await.map_err(|e| crate::unreachable_server(&e))?;
            let req = Request::get(format!("{CONNECT_PATH}{name}"))
                .header(header::HOST, https::host_header(&host, port))
                .header(header::AUTHORIZATION, format!("Bearer {pass}"))
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, CONNECT_PROTOCOL)
                .header(header::USER_AGENT, https::USER_AGENT)
                .body(Full::new(Bytes::new()))
                .map_err(|e| ErrorInfo::new(ErrorCode::Internal, e.to_string()))?;
            let resp = https::send(stream, req).await.map_err(|e| crate::unreachable_server(&e))?;
            if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                let upgraded = hyper::upgrade::on(resp).await.map_err(|e| ErrorInfo::new(ErrorCode::Protocol, format!("the connection didn't switch over: {e}")))?;
                return Ok(TokioIo::new(upgraded));
            }
            let status = resp.status();
            let v = https::read_json(resp).await.unwrap_or(Value::Null);
            Err(error_from(status, &v, "the server refused the connection"))
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, attempt)
            .await
            .map_err(|_| ErrorInfo::new(ErrorCode::ServerUnreachable, format!("the server didn't connect to {name} within {}s", HANDSHAKE_TIMEOUT.as_secs())))?
    }
}

/// The CA certificate at `--ca-cert`, if given.
pub(crate) fn read_ca(path: Option<&std::path::Path>) -> Result<Option<String>, ErrorInfo> {
    path.map(|p| std::fs::read_to_string(p).map_err(|e| ErrorInfo::new(ErrorCode::ConfigError, format!("reading {}: {e}", p.display())))).transpose()
}

pub(crate) fn signed_out(command: &str) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::Unauthenticated, format!("your sign-in has expired or was ended; run magicpipes {command} again to sign in"))
}

/// Whether a connection refused with `e` means no connection to that tunnel can open any more:
/// the sign-in ended, or the tunnel is gone or no longer shared.
pub(crate) fn ends_serving(e: &ErrorInfo) -> bool {
    e.is(ErrorCode::Unauthenticated) || e.is(ErrorCode::Unauthorized) || e.is(ErrorCode::Forbidden) || e.is(ErrorCode::NotFound)
}

/// What one connection or flow that couldn't open means: a line about it, or the end, when no
/// connection can open any more.
fn failed(e: ErrorInfo, what: &str, s: &Serving) {
    if ends_serving(&e) {
        let _ = s.fatal.try_send((s.name.clone(), e));
    } else {
        s.say.line(|| format!("{what}: {}", e.message));
    }
}

/// Where lines about connections that failed go.
#[derive(Clone)]
pub(crate) enum Say {
    /// To this terminal (`connect`), through `shown`; nowhere with `--quiet`.
    Terminal { quiet: bool },
    /// To whatever the agent passes them on to (`up`).
    #[cfg_attr(not(unix), allow(dead_code))]
    To(Arc<dyn Fn(String) + Send + Sync>),
}

impl Say {
    fn line(&self, text: impl FnOnce() -> String) {
        match self {
            Say::Terminal { quiet: true } => {}
            Say::Terminal { quiet: false } => eprintln!("{}", crate::shown(&text())),
            Say::To(to) => to(text()),
        }
    }
}

/// One tunnel's listener, as `connect` and `up` serve it.
pub(crate) struct Serving {
    pub link: Arc<Link>,
    pub name: Arc<str>,
    /// Connections and UDP flows open, shared by every tunnel one command serves ([`MAX_OPEN`]).
    pub open: Arc<Semaphore>,
    /// Where a refusal that may end serving goes, with the tunnel's name ([`ends_serving`]).
    pub fatal: mpsc::Sender<(Arc<str>, ErrorInfo)>,
    /// Named in lines about failed connections when one command serves several tunnels.
    pub named: bool,
    pub say: Say,
    /// Ends the connections open, which otherwise outlive the listener (`up` going down).
    pub ended: CancellationToken,
}

impl Serving {
    /// The start of a line about a connection or flow that failed.
    fn what(&self, failed: &str, peer: SocketAddr) -> String {
        match (self.named, failed) {
            (true, "connection") => format!("A connection from {peer} to {} failed", self.name),
            (false, "connection") => format!("A connection from {peer} failed"),
            (true, _) => format!("Datagrams from {peer} to {} couldn't get through", self.name),
            (false, _) => format!("Datagrams from {peer} couldn't get through"),
        }
    }
}

pub async fn run(o: Options) -> Result<(), ErrorInfo> {
    let name = tunnel_name(&o.tunnel)?;
    let options = LinkOptions {
        server: o.server.as_deref(),
        ca_pem: read_ca(o.ca_cert.as_deref())?,
        api_token: o.api_token.as_deref(),
        no_browser: o.no_browser,
        quiet: o.quiet,
        command: "connect",
        interactive: true,
    };
    let link = Link::new(&options)?;
    let Found { kind, online, .. } = link.find(&name).await?;
    let local = o.local.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
    let cannot_listen = |e: std::io::Error| ErrorInfo::new(ErrorCode::InvalidPort, format!("can't listen on {local}: {e}. Choose another with --local"));
    let (link, name): (Arc<Link>, Arc<str>) = (Arc::new(link), name.into());
    let (fatal, mut ended) = mpsc::channel(1);
    let (open, say) = (Arc::new(Semaphore::new(MAX_OPEN)), Say::Terminal { quiet: o.quiet });
    let serving = Serving { link: link.clone(), name: name.clone(), open, fatal, named: false, say, ended: CancellationToken::new() };
    let (bound, serving) = match kind {
        Kind::Udp => {
            let socket = UdpSocket::bind(local).await.map_err(cannot_listen)?;
            let bound = socket.local_addr().map_err(cannot_listen)?;
            (bound, futures_util::future::Either::Left(serve_udp(serving, socket)))
        }
        _ => {
            let listener = TcpListener::bind(local).await.map_err(cannot_listen)?;
            let bound = listener.local_addr().map_err(cannot_listen)?;
            (bound, futures_util::future::Either::Right(serve_tcp(serving, listener)))
        }
    };
    if o.json {
        // One line, so a script can read it and carry on while this keeps running.
        println!("{}", json!({ "tunnel": &*name, "kind": kind, "local": bound.to_string(), "server": link.server(), "online": online }));
    } else {
        println!("Forwarding {bound} to {name} ({}), as you, through {}.\nPress Ctrl+C to stop.", kind.to_string().to_uppercase(), link.server());
    }
    if !online && !o.quiet {
        eprintln!("Warning: the machine serving {name} is offline right now; connections fail until it's back.");
    }
    tokio::select! {
        _ = serving => Ok(()),
        _ = platform::interrupt() => Ok(()),
        _ = platform::terminate() => Ok(()),
        e = ended.recv() => Err(e.map(|(_, e)| e).unwrap_or_else(|| signed_out("connect"))),
    }
}

/// Serves a TCP listener until dropped: each connection goes through the server on a connection of
/// its own.
pub(crate) async fn serve_tcp(s: Serving, listener: TcpListener) {
    let s = Arc::new(s);
    loop {
        let (mut local, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = s.open.clone().try_acquire_owned() else {
            s.say.line(|| format!("{MAX_OPEN} connections are open already; refused one from {peer}"));
            continue;
        };
        let _ = local.set_nodelay(true);
        let s = s.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let carry = async {
                match s.link.open(&s.name).await {
                    Ok(mut remote) => {
                        let _ = tokio::io::copy_bidirectional_with_sizes(&mut local, &mut remote, COPY_BUFFER, COPY_BUFFER).await;
                    }
                    Err(e) => failed(e, &s.what("connection", peer), &s),
                }
            };
            tokio::select! {
                _ = carry => {}
                _ = s.ended.cancelled() => {}
            }
        });
    }
}

/// Serves a UDP socket until dropped: each local client's datagrams go through the server on a
/// connection of their own, which holds one of the shared places while it lasts.
pub(crate) async fn serve_udp(s: Serving, socket: UdpSocket) {
    let s = Arc::new(s);
    let socket = Arc::new(socket);
    let mut flows: HashMap<SocketAddr, mpsc::Sender<Bytes>> = HashMap::new();
    let mut buf = vec![0u8; proto::MAX_DATAGRAM];
    loop {
        // e.g. an ICMP "port unreachable" from an earlier reply, reported on some systems.
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else { continue };
        let datagram = Bytes::copy_from_slice(&buf[..n]);
        if let Some(tx) = flows.get(&peer)
            && !tx.is_closed()
        {
            // A full queue drops the datagram, as a congested network would.
            let _ = tx.try_send(datagram);
            continue;
        }
        flows.retain(|_, tx| !tx.is_closed());
        if flows.len() >= MAX_OPEN {
            continue;
        }
        let Ok(permit) = s.open.clone().try_acquire_owned() else { continue };
        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
        let _ = tx.try_send(datagram);
        flows.insert(peer, tx);
        let (s, socket) = (s.clone(), socket.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let carry = async {
                match s.link.open(&s.name).await {
                    Ok(remote) => udp_flow(remote, &socket, peer, rx).await,
                    Err(e) => failed(e, &s.what("datagrams", peer), &s),
                }
            };
            tokio::select! {
                _ = carry => {}
                _ = s.ended.cancelled() => {}
            }
        });
    }
}

/// One local UDP client: its datagrams go out on one connection, and replies come back on it.
async fn udp_flow(remote: TokioIo<hyper::upgrade::Upgraded>, socket: &UdpSocket, peer: SocketAddr, mut rx: mpsc::Receiver<Bytes>) {
    let (mut rd, mut wr) = tokio::io::split(remote);
    let quiet_since = std::sync::Mutex::new(tokio::time::Instant::now());
    let touch = || *quiet_since.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
    // Replies run as one future: a frame read must never be cancelled halfway.
    let replies = async {
        let mut buf = Vec::new();
        while let Ok(true) = proto::read_datagram(&mut rd, &mut buf).await {
            touch();
            if socket.send_to(&buf, peer).await.is_err() {
                break;
            }
        }
    };
    let requests = async {
        let mut tick = tokio::time::interval(UDP_IDLE / 4);
        loop {
            tokio::select! {
                d = rx.recv() => match d {
                    Some(d) => {
                        touch();
                        if proto::write_datagram(&mut wr, &d).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    if quiet_since.lock().unwrap_or_else(|e| e.into_inner()).elapsed() >= UDP_IDLE {
                        break;
                    }
                }
            }
        }
    };
    tokio::select! {
        _ = replies => {}
        _ = requests => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_names_as_typed() {
        assert_eq!(tunnel_name("db").unwrap(), "db");
        assert_eq!(tunnel_name(" DB.example.com. ").unwrap(), "db.example.com");
        for bad in ["", "a/b", "a b", "../x", "a?b", "a#b", "%2e"] {
            assert!(tunnel_name(bad).is_err(), "{bad:?}");
        }
    }

    /// SEC-032's 6a: with an 8-hour pass, every connection is opened with one got in the last 15
    /// minutes, so it has at least 7 hours 45 minutes; an older server's 15-minute pass is renewed
    /// with 5 minutes left, as before; and a pass about to end is never presented.
    #[test]
    fn a_tokens_pass_is_traded_again_once_held_a_while_or_about_to_end() {
        let eight_hours = 8 * 3600;
        assert!(token_pass_serves(eight_hours, 0) && token_pass_serves(eight_hours - 899, 899));
        assert!(!token_pass_serves(eight_hours - 900, 900), "held 15 minutes: the next connection gets a new one");
        assert!(token_pass_serves(301, 599) && !token_pass_serves(300, 600), "an older server's 15 minutes");
        assert!(!token_pass_serves(120, 0), "a pass cut short by its token's expiry, with 2 minutes left");
        assert!(!token_pass_serves(0, 0) && !token_pass_serves(-5, 10), "none, or one that has ended");
    }

    #[test]
    fn errors_say_what_the_server_said() {
        let e = error_from(StatusCode::NOT_FOUND, &json!({ "error": { "code": "not_found", "message": "no tunnel named 'x'" } }), "x");
        assert!(e.is(ErrorCode::NotFound) && e.message.contains("no tunnel"));
        assert!(error_from(StatusCode::NOT_FOUND, &Value::Null, "x").is(ErrorCode::ServerOutdated), "an older server's page");
        assert!(error_from(StatusCode::BAD_GATEWAY, &Value::Null, "x").is(ErrorCode::Protocol));
    }
}
