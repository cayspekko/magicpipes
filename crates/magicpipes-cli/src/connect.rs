//! Reaching a private app from this computer, as yourself: the listener loops `magicpipes up`
//! (`crate::up`) serves its apps with, and the [`Link`] to the server they share. (`magicpipes
//! connect`, which served one app with them, is retired.)
//!
//! For each local connection (TCP) or local client (UDP), a listener makes an HTTPS connection to
//! the server's management address and upgrades it with a connect pass (`GET
//! /api/v1/connect/<name>`; `data::connect` on the server). After that the connection is the
//! tunnel's: raw bytes for TCP and SSH, and for UDP each datagram behind its `u16` length, as the
//! agent carries them. Every app shares one budget of open connections.
//!
//! A pass comes from signing in: approved in a browser, on this computer or any other, and kept in
//! `connect.json` until it expires; `up` signs in in the command, and the agent uses the pass it
//! kept. For scripts, an API token (`MAGICPIPES_API_TOKEN`) is traded for a short pass instead, and
//! again before that one expires. The machine's own enrollment plays no part, so a computer that was
//! never enrolled can reach apps.

use std::collections::HashMap;
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::mux::COPY_BUFFER;
use magicpipes_core::proto::{self, CONNECT_PATH, CONNECT_PROTOCOL};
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
/// The server's message is cut to `MAX_MESSAGE` characters: it is said, not quoted at length.
pub(crate) fn error_from(status: StatusCode, v: &Value, otherwise: &str) -> ErrorInfo {
    match (v["error"]["code"].as_str(), v["error"]["message"].as_str()) {
        (Some(code), message) => ErrorInfo::wire(code, message.unwrap_or(otherwise).chars().take(MAX_MESSAGE).collect::<String>()),
        (None, _) if matches!(status.as_u16(), 404 | 405) => outdated(),
        (None, _) => ErrorInfo::new(ErrorCode::Protocol, format!("{otherwise} (HTTP {status})")),
    }
}

/// The longest message from the server that is passed on, in characters.
const MAX_MESSAGE: usize = 300;

fn outdated() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::ServerOutdated, "this server doesn't let people reach private apps from their computers; it needs a newer magicpipesd")
}

/// Whether a pass traded for an API token is presented once more, with `left` seconds to go and
/// held for `held`: not when it is about to end, and not once it has been held a while, so that a
/// connection, which ends with its pass, has most of the pass's life ahead of it.
fn token_pass_serves(left: i64, held: i64) -> bool {
    left > RENEW_BEFORE_SECS && held < REFRESH_AFTER_SECS
}

/// How `up` reaches the server and signs in.
pub(crate) struct LinkOptions<'a> {
    pub server: Option<&'a str>,
    /// An extra CA certificate to trust (PEM).
    pub ca_pem: Option<String>,
    pub api_token: Option<&'a str>,
    pub no_browser: bool,
    pub quiet: bool,
    /// The command to run again to sign in, in messages: `up`.
    pub command: &'static str,
    /// It may sign in, in a browser: a command, which has a terminal. Never the agent, which only
    /// uses the pass a command kept.
    pub interactive: bool,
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
    /// The last signed-in pass the server refused, never presented again: each refusal counts
    /// against this address's failed attempts, so a dead pass is dropped, not retried.
    refused: std::sync::Mutex<Option<String>>,
    /// When the pass in use expires (Unix seconds), 0 with none: what `status` says.
    expires: AtomicI64,
    /// A pass traded for the API token was refused and another traded, not yet seen to work: a
    /// second refusal means the token itself is no good.
    retraded: AtomicBool,
    /// The server refused the API token: it's never presented again by this link.
    token_refused: AtomicBool,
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
        let expires = AtomicI64::new(pass.as_ref().map_or(0, |(_, e, _)| *e));
        let (pass, refused) = (tokio::sync::Mutex::new(pass), std::sync::Mutex::new(None));
        let (retraded, token_refused) = (AtomicBool::new(false), AtomicBool::new(false));
        Ok(Self { server, tls, ca_pem, api_token, no_browser, quiet, command, interactive, pass, refused, expires, retraded, token_refused })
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

    /// What a new agent taking over needs so as not to start again: the pass traded for the API
    /// token (when it expires, when it was got), and whether the server refused the token, which
    /// is then never presented again there either. A pass from signing in isn't carried: it is
    /// kept in connect.json, which the new agent reads. Nothing while a pass is being renewed.
    #[cfg(unix)]
    pub(crate) fn carried_pass(&self) -> (Option<(String, i64, i64)>, bool) {
        let pass = match &self.api_token {
            Some(_) => self.pass.try_lock().ok().and_then(|p| p.clone()),
            None => None,
        };
        (pass, self.token_refused.load(Ordering::SeqCst))
    }

    /// Takes what [`carried_pass`](Self::carried_pass) gave, on a link of the same API token.
    #[cfg(unix)]
    pub(crate) fn adopt_pass(&self, pass: Option<(String, i64, i64)>, token_refused: bool) {
        if self.api_token.is_none() {
            return;
        }
        if token_refused {
            self.token_refused.store(true, Ordering::SeqCst);
        } else if let Some(pass) = pass.filter(|(p, e, _)| !p.is_empty() && *e > unix_now())
            && let Ok(mut current) = self.pass.try_lock()
        {
            self.keep(&mut current, Some(pass));
        }
    }

    /// When the pass in use ends (Unix seconds), if there is one.
    #[cfg(unix)]
    pub(crate) fn pass_ends(&self) -> Option<i64> {
        Some(self.expires.load(Ordering::Relaxed)).filter(|e| *e > 0)
    }

    /// Whether the server refused the API token this link was given.
    #[cfg(unix)]
    pub(crate) fn token_was_refused(&self) -> bool {
        self.token_refused.load(Ordering::SeqCst)
    }

    /// Keeps `pass` (or none) as the one in use.
    fn keep(&self, current: &mut Option<(String, i64, i64)>, pass: Option<(String, i64, i64)>) {
        self.expires.store(pass.as_ref().map_or(0, |(_, e, _)| *e), Ordering::Relaxed);
        *current = pass;
    }

    /// A pass was seen to work: a refusal after this one is a new one's.
    fn worked(&self) {
        self.retraded.store(false, Ordering::SeqCst);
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
        if self.api_token.is_some() && self.token_refused.load(Ordering::SeqCst) {
            return Err(token_refused());
        }
        let mut current = self.pass.lock().await;
        let now = unix_now();
        let (left, held) = current.as_ref().map_or((0, 0), |(_, expires, since)| (expires - now, now - since));
        match (current.as_ref(), &self.api_token) {
            (Some((p, ..)), None) if left > 0 => Ok(p.clone()),
            (Some((p, ..)), Some(_)) if token_pass_serves(left, held) => Ok(p.clone()),
            (_, Some(token)) => {
                let (status, v) =
                    https::call(&self.server, Method::POST, "/api/v1/passes", &self.tls, Some(token), None).await.map_err(|e| crate::unreachable_server(&e))?;
                if status == StatusCode::UNAUTHORIZED {
                    // Never presented again: each refusal counts against this address. The first time,
                    // the server's own reason is said.
                    self.token_refused.store(true, Ordering::SeqCst);
                    self.keep(&mut current, None);
                    return Err(error_from(status, &v, "the server refused the API token"));
                }
                if !status.is_success() {
                    return Err(error_from(status, &v, "the server refused the API token"));
                }
                let pass = v["pass"].as_str().ok_or_else(|| ErrorInfo::new(ErrorCode::Protocol, "unexpected answer to the API token"))?.to_string();
                self.keep(&mut current, Some((pass.clone(), v["expires_at"].as_i64().unwrap_or(0), now)));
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
        let mut current = self.pass.lock().await;
        self.keep(&mut current, Some((pass, expires_at, unix_now())));
        self.worked();
        Ok(())
    }

    /// Drops a pass the server refused, so that no connection presents it again. With an API token,
    /// one new pass is traded for it; if that one is refused too before it worked, the token is
    /// taken as refused. A signed-in pass is also taken out of `connect.json`, if it's still the one
    /// kept there, so neither a later run nor a new agent presents it again.
    async fn drop_refused(&self, pass: &str) {
        let dropped = {
            let mut current = self.pass.lock().await;
            let matches = current.as_ref().is_some_and(|(p, ..)| p == pass);
            if matches {
                self.keep(&mut current, None);
            }
            matches
        };
        if self.api_token.is_some() {
            if dropped && self.retraded.swap(true, Ordering::SeqCst) {
                self.token_refused.store(true, Ordering::SeqCst);
            }
            return;
        }
        *self.refused.lock().unwrap_or_else(|e| e.into_inner()) = Some(pass.to_string());
        let (server, pass) = (self.server.clone(), pass.to_string());
        let _ = tokio::task::spawn_blocking(move || {
            let mut saved = ConnectPasses::load();
            if saved.passes.get(&server).is_some_and(|s| s.pass == pass) {
                saved.passes.remove(&server);
                let _ = saved.save();
            }
        })
        .await;
    }

    /// Forgets a pass the server no longer takes.
    async fn forget(&self) {
        let mut current = self.pass.lock().await;
        self.keep(&mut current, None);
        drop(current);
        let mut saved = ConnectPasses::load();
        if saved.passes.remove(&self.server).is_some() {
            let _ = saved.save();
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
            // The agent, its pass refused: only a new one a command kept is worth presenting.
            if self.api_token.is_none() && !self.interactive && self.pass.lock().await.is_none() && !self.reload().await {
                return Err(signed_out(self.command));
            }
            let pass = self.pass().await?;
            let (status, protocol, v) = https::exchange(&self.server, Method::GET, proto::APPS_PATH, &self.tls, Some(&pass), None, limit).await.map_err(|e| match e.downcast_ref::<https::TooLarge>() {
                Some(big) => ErrorInfo::new(ErrorCode::Protocol, format!("the server's list of apps was refused: {big}")),
                None => crate::unreachable_server(&e),
            })?;
            if protocol.is_none_or(|p| p < proto::APPS_PROTOCOL) {
                return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "this server is too old to list your apps for magicpipes up; it needs a newer magicpipesd"));
            }
            if status.is_success() {
                self.worked();
                return Ok(v);
            }
            if status == StatusCode::UNAUTHORIZED {
                self.drop_refused(&pass).await;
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
    /// than the one in use and the one refused. Read off the agent's other threads.
    #[cfg(unix)]
    async fn reload(&self) -> bool {
        let server = self.server.clone();
        let saved = tokio::task::spawn_blocking(move || ConnectPasses::load().passes.remove(&server)).await.ok().flatten();
        let mut current = self.pass.lock().await;
        let refused = self.refused.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match saved {
            Some(s) if current.as_ref().is_none_or(|(p, ..)| *p != s.pass) && refused.as_deref() != Some(s.pass.as_str()) && s.expires_at > unix_now() => {
                self.keep(&mut current, Some((s.pass, s.expires_at, unix_now())));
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
                self.worked();
                return Ok(TokioIo::new(upgraded));
            }
            let status = resp.status();
            if status == StatusCode::UNAUTHORIZED {
                self.drop_refused(&pass).await;
            }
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

fn token_refused() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::Unauthenticated, "the server refused the API token; run magicpipes up again with a valid one")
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

/// Where lines about connections that failed go: whatever the agent passes them on to (`up`).
#[derive(Clone)]
pub(crate) struct Say(pub Arc<dyn Fn(String) + Send + Sync>);

impl Say {
    fn line(&self, text: impl FnOnce() -> String) {
        (self.0)(text())
    }
}

/// One tunnel's listener, as `up` serves it.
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
