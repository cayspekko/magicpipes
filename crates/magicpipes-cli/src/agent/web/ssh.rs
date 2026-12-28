//! A terminal in the browser that logs in over SSH, served by the agent (`add 22 --ssh --web`).
//!
//! The agent is the SSH client. It connects to the sshd its own user named, and logs in as the
//! account the person names in the page, with a key made for that session and a five-minute
//! certificate from the agent's own authority (`~/.magicpipes/ssh-user-ca`, made at the first
//! `add`). The certificate names the person by the sign-in address the server vouches for, and the
//! machine decides which accounts that address may log in as: a `cert-authority` line in the
//! account's `authorized_keys`, which needs no root, or sshd's `TrustedUserCAKeys`. Nothing that
//! can log in leaves this machine, and nothing outlives the session but the authority.
//!
//! The machine's host key is kept when the tunnel is added, and a machine showing another one is
//! refused until the same `add` is run again: a session typed into the wrong machine is worse than
//! none.
//!
//! The messages are the shared terminal page's (`magicpipes_core::terminal`), as for `--shell`
//! and the server's own SSH terminal.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use http::Response;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::sshcert::{certificate, new_key, valid_login, valid_principal};
use magicpipes_core::terminal;
use magicpipes_core::theme::{GLYPH, STYLE};
use russh::ChannelWriteHalf;
use russh::client::{self, AuthResult, Handle};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{HashAlg, PrivateKey, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, SshId};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use super::super::serve::{Body, esc};
use super::super::shell;
use super::{App, MAX_PER_PERSON, Person, Sent};
use crate::ipc::ErrorInfo;
use crate::platform;

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Reaching the machine, logging in and starting a shell, all of it.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(20);
/// Reading a machine's host key when a tunnel is added.
const HOST_KEY_TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(30);
/// Keystrokes the machine doesn't take for this long end the session: a program there that never
/// reads its terminal would otherwise hold it, deaf to the browser leaving and the tunnel going.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Messages of output russh keeps for a session whose browser is slow to take them (of up to
/// 32 KiB each); past that the machine waits. The agent is small, and holds a few dozen sessions.
const CHANNEL_BUFFER: usize = 8;
/// Telling the machine a session is over, and a size it should know before the first keystroke.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
/// A connection the machine sends nothing on for this long is ended. Keepalives go out every
/// `PING_EVERY` once logged in and their answers count, so this ends only a machine that went
/// quiet: also before logging in, where nothing else would (a port that greets and then stalls).
const QUIET_TIMEOUT: Duration = Duration::from_secs(120);
/// Output is sent to the browser in messages of at most this size.
const MAX_CHUNK: usize = 64 * 1024;
/// The authority's file in the agent's folder, in OpenSSH's format (`ssh-keygen -lf` reads it).
const AUTHORITY_FILE: &str = "ssh-user-ca";

/// The agent's certificate authority: read once, made the first time. Anything wrong with an
/// existing one is an error, never a new one: that would lock everyone out of the machines that
/// trust the old one, without a word.
pub fn authority() -> Result<Arc<PrivateKey>, String> {
    static KEPT: Mutex<Option<Arc<PrivateKey>>> = Mutex::new(None);
    let mut kept = KEPT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(key) = &*kept {
        return Ok(key.clone());
    }
    let home = crate::state::ensure_home().map_err(|e| format!("{e:#}"))?;
    let key = Arc::new(load_authority(&home.join(AUTHORITY_FILE))?);
    *kept = Some(key.clone());
    Ok(key)
}

fn load_authority(path: &Path) -> Result<PrivateKey, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => PrivateKey::from_openssh(text).map_err(|e| format!("reading {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = new_key("magicpipes-agent")?;
            let text = key.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?;
            crate::state::write_private(path, text.as_bytes()).map_err(|e| format!("writing {}: {e}", path.display()))?;
            Ok(key)
        }
        Err(e) => Err(format!("reading {}: {e}", path.display())),
    }
}

/// The authority's public key, as an `authorized_keys` or `TrustedUserCAKeys` line takes it.
pub fn authority_line(ca: &PrivateKey) -> Result<String, String> {
    ca.public_key().to_openssh().map_err(|e| e.to_string())
}

/// What sshd said its host key was.
#[derive(Default)]
struct Seen(Mutex<Option<String>>);

impl Seen {
    fn get(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The SSH client's side of host keys: only the kept one passes (`None`: none does, which is how
/// a key is read without going any further).
struct Machine {
    kept: Option<String>,
    seen: Arc<Seen>,
}

impl client::Handler for Machine {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let fingerprint = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256),
            PublicKeyOrCertificate::Certificate(cert) => cert.public_key().fingerprint(HashAlg::Sha256),
        }
        .to_string();
        let ok = self.kept.as_ref().is_some_and(|k| *k == fingerprint);
        *self.seen.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(fingerprint);
        Ok(ok)
    }
}

fn config() -> Arc<client::Config> {
    Arc::new(client::Config {
        client_id: SshId::Standard("SSH-2.0-magicpipes".into()),
        inactivity_timeout: Some(QUIET_TIMEOUT),
        keepalive_interval: Some(PING_EVERY),
        keepalive_max: 3,
        channel_buffer_size: CHANNEL_BUFFER,
        ..client::Config::default()
    })
}

/// The host key the sshd at `host:port` shows now (a SHA-256 fingerprint, as `ssh-keygen -lf`
/// prints it), to keep with a new tunnel. Goes no further than the key exchange.
pub async fn host_key(host: &str, port: u16) -> Result<String, ErrorInfo> {
    let at = crate::state::address("ssh", host, port);
    let seen = Arc::new(Seen::default());
    let reading = async {
        let tcp = platform::connect_app(host, port).await.ok()?;
        let _ = tcp.set_nodelay(true);
        // Refused by the handler once the key is seen: nothing more is said to the machine.
        let _ = client::connect_stream(config(), tcp, Machine { kept: None, seen: seen.clone() }).await;
        seen.get()
    };
    match tokio::time::timeout(HOST_KEY_TIMEOUT, reading).await {
        Ok(Some(fingerprint)) => Ok(fingerprint),
        Ok(None) => Err(ErrorInfo::new(ErrorCode::LocalUnreachable, format!("{at} did not answer as an SSH server. Is that sshd's port?"))),
        Err(_) => Err(ErrorInfo::new(
            ErrorCode::LocalUnreachable,
            format!("{at} did not show a host key within {} seconds. Is that sshd's port?", HOST_KEY_TIMEOUT.as_secs()),
        )),
    }
}

/// A guess at someone's user name on a machine, for the form's placeholder.
fn guess(email: &str) -> String {
    let local = email.split('@').next().unwrap_or_default();
    let name: String = local.chars().filter(|c| c.is_ascii_alphanumeric() || "._-".contains(*c)).take(32).collect();
    if name.is_empty() { "you".into() } else { name.to_ascii_lowercase() }
}

/// The terminal page. The same for everyone, but for the placeholder's guess at a user name.
pub fn page(app: &App, who: Option<&Person>) -> Response<Body> {
    let nonce = magicpipes_core::secret::random_string(22);
    let mut page = shell::terminal_page(render(&app.machine(), who.map(|p| guess(&p.email)).as_deref().unwrap_or("you"), &nonce), &nonce);
    // It names its reader, and is only for people the tunnel is shared with: nothing between them
    // and here keeps a copy.
    page.headers_mut().insert(http::header::CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
    page
}

fn render(machine: &str, guess: &str, nonce: &str) -> String {
    format!(
        r##"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><meta name="referrer" content="no-referrer"><title>{machine} · MagicPipes</title>
<link rel="stylesheet" href="/assets/xterm.css"><style>{STYLE}{term_style}</style></head>
<body data-access="login">
<header class="top"><div class="top-in"><h1 class="brand">{GLYPH}<span class="nm">{machine}</span></h1>
<div class="side"><span class="status" id="st" role="status">Not connected</span><span class="badge rw" id="mode">SSH</span></div></div></header>
<main class="tm">
<div class="cmd"><form class="login" id="login"><label for="ln">Log in as</label><input id="ln" type="text" name="login" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="32" pattern="[A-Za-z0-9._][A-Za-z0-9._\-]*" placeholder="{guess}" required><button class="btn primary" id="ln-go">Connect</button></form><span class="hint">Your own session · closed when you leave</span></div>
<div class="screen"><div id="t"></div><div class="notice" id="nt" hidden><span id="nt-text"></span><button class="btn" id="nt-btn" type="button"></button></div></div>
<noscript><p class="note">The terminal needs JavaScript.</p></noscript>
</main>
<script type="module" nonce="{nonce}">{script}</script>
</body></html>"##,
        machine = esc(machine),
        guess = esc(guess),
        term_style = terminal::style("/assets"),
        script = terminal::script("/assets"),
    )
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Control {
    Hello { login: String, cols: u16, rows: u16 },
    Resize { cols: u16, rows: u16 },
}

fn size(cols: u16, rows: u16) -> (u32, u32) {
    (u32::from(cols.clamp(2, 500)), u32::from(rows.clamp(2, 300)))
}

/// Why a session couldn't start, for the page.
struct Refusal {
    code: &'static str,
    message: String,
    /// The machine heard the login and said no: what a person gets only a few of in a minute.
    refused: bool,
}

fn refusal(code: ErrorCode, message: impl Into<String>) -> Refusal {
    Refusal { code: code.as_str(), message: message.into(), refused: false }
}

/// Serves one browser terminal until it ends.
pub async fn run<S>(mut ws: WebSocketStream<S>, app: Arc<App>, who: Person, peer: String)
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let hello = match tokio::time::timeout(HELLO_TIMEOUT, ws.next()).await {
        Ok(Some(Ok(Message::Text(t)))) => serde_json::from_str::<Control>(&t).ok(),
        _ => None,
    };
    let Some(Control::Hello { login, cols, rows }) = hello else {
        return finish(ws, json!({ "type": "error", "code": ErrorCode::Protocol.as_str(), "message": "expected a hello message" })).await;
    };
    if !valid_login(&login) {
        let message = "That isn't a user name. Use letters, digits, dots, dashes and underscores, as in doug or deploy-bot.";
        return finish(ws, json!({ "type": "error", "code": ErrorCode::InvalidRequest.as_str(), "message": message })).await;
    }
    // The server takes addresses a certificate can't carry (a quote, a comma, a slash): said here,
    // on the page, since a refused handshake says nothing a browser shows.
    if !valid_principal(&who.email) {
        let message = "Your sign-in address has characters a certificate can't carry (letters, digits and @ . _ + - can be). Ask whoever runs the server for one without them.";
        return finish(ws, json!({ "type": "error", "code": ErrorCode::Forbidden.as_str(), "message": message })).await;
    }
    let Some(_slot) = super::slot(&who.id) else {
        let message = format!("You have {MAX_PER_PERSON} sessions open here already, or this machine's agent is at its limit. Close one first.");
        return finish(ws, json!({ "type": "error", "code": ErrorCode::Busy.as_str(), "message": message })).await;
    };
    let Some(attempt) = super::attempt(&who.id) else {
        let message = "Your last few logins here didn't succeed. Wait a minute before trying again.";
        return finish(ws, json!({ "type": "error", "code": ErrorCode::RateLimited.as_str(), "message": message })).await;
    };
    // Everything the machine is waited for, under one deadline; a browser that goes meanwhile takes
    // its slot with it. The page sends no keystrokes before `ready`, only a resize, kept for later.
    let mut resized = None;
    let started = {
        let starting = tokio::time::timeout(LOGIN_TIMEOUT, log_in(&app, &who, &login, size(cols, rows)));
        tokio::pin!(starting);
        loop {
            tokio::select! {
                r = &mut starting => break r,
                _ = app.ended.cancelled() => return finish(ws, json!({ "type": "ended", "message": "The terminal was removed or its settings changed." })).await,
                msg = ws.next() => match msg {
                    Some(Ok(Message::Text(t))) => {
                        if let Ok(Control::Resize { cols, rows }) = serde_json::from_str(&t) {
                            resized = Some(size(cols, rows));
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return,
                    Some(Ok(_)) => {}
                },
            }
        }
    };
    // Counted against the person unless it went well or failed for a reason that is nobody's
    // guess: also when the machine never said (the deadline below), or the browser left above.
    if started.as_ref().is_ok_and(|r| r.as_ref().map_or_else(|r| !r.refused, |_| true)) {
        attempt.forgive();
    }
    let (handle, channel) = match started {
        Ok(Ok(v)) => v,
        Ok(Err(r)) => return finish(ws, json!({ "type": "error", "code": r.code, "message": r.message })).await,
        Err(_) => {
            let message = format!("{} did not answer. Is its sshd running?", app.machine());
            return finish(ws, json!({ "type": "error", "code": ErrorCode::LocalUnreachable.as_str(), "message": message })).await;
        }
    };
    if let Some((cols, rows)) = resized {
        let _ = tokio::time::timeout(CLOSE_TIMEOUT, channel.window_change(cols, rows, 0, 0)).await;
    }
    tracing::info!(user = %who.id, email = %who.email, tunnel = %app.tunnel_id, %login, %peer, "SSH terminal opened");
    // The channel ends with the pump, before the connection is told to: russh's session may be
    // waiting to hand the channel output, and takes nothing else until that is read or dropped.
    let last = pump(&mut ws, channel, &app).await;
    let _ = tokio::time::timeout(CLOSE_TIMEOUT, handle.disconnect(Disconnect::ByApplication, "", "")).await;
    drop(handle);
    tracing::info!(user = %who.id, tunnel = %app.tunnel_id, %login, "SSH terminal closed");
    if let Some(msg) = last {
        finish(ws, msg).await;
    }
}

/// Reaches the machine and logs in, as far as a shell in a pty. The caller puts it under
/// `LOGIN_TIMEOUT`.
async fn log_in(app: &App, who: &Person, login: &str, (cols, rows): (u32, u32)) -> Result<(Handle<Machine>, russh::Channel<client::Msg>), Refusal> {
    let machine = app.machine();
    let did_not_answer = || refusal(ErrorCode::LocalUnreachable, format!("{machine} did not answer. Is its sshd running?"));
    // Without a key to hold the machine to, nothing is typed into it.
    let Some(kept) = app.host_key.clone() else {
        return Err(refusal(ErrorCode::Forbidden, "No host key is kept for this machine. Run the same magicpipes add again on the machine that published this page."));
    };
    // The authority is a small file read once; the session it is read for waits on the machine anyway.
    let ca = match tokio::task::spawn_blocking(authority).await {
        Ok(Ok(ca)) => ca,
        Ok(Err(e)) => {
            tracing::error!(error = %e, "the agent's SSH certificate authority can't be used");
            return Err(refusal(ErrorCode::Internal, "The agent couldn't use its certificate authority. Its log says why."));
        }
        Err(_) => return Err(refusal(ErrorCode::Internal, "The agent couldn't use its certificate authority.")),
    };
    let tcp = platform::connect_app(&app.host, app.port).await.map_err(|e| {
        tracing::debug!(%machine, error = %e, "SSH terminal: machine unreachable");
        did_not_answer()
    })?;
    let _ = tcp.set_nodelay(true);
    let seen = Arc::new(Seen::default());
    let mut handle = match client::connect_stream(config(), tcp, Machine { kept: Some(kept.clone()), seen: seen.clone() }).await {
        Ok(h) => h,
        Err(e) => {
            if let Some(shown) = seen.get().filter(|shown| *shown != kept) {
                tracing::warn!(tunnel = %app.tunnel_id, %machine, %kept, %shown, "SSH terminal refused a changed host key; if the machine has a new one, run the same magicpipes add again");
                return Err(refusal(
                    ErrorCode::Forbidden,
                    format!(
                        "{machine}'s host key isn't the one it showed when this page was published ({kept}; now {shown}). Someone may be in between. \
                         If the machine was reinstalled, run the same magicpipes add again on the machine that published this page."
                    ),
                ));
            }
            tracing::debug!(tunnel = %app.tunnel_id, error = %e, "SSH terminal: no SSH session");
            return Err(did_not_answer());
        }
    };
    let (key, cert) = certificate(&ca, &who.email, &format!("magicpipes {} {}", who.id, app.tunnel_id)).map_err(|e| {
        tracing::error!(error = %e, "could not make a certificate");
        refusal(ErrorCode::Internal, "The agent couldn't make a certificate. Its log says why.")
    })?;
    match handle.authenticate_openssh_cert(login, Arc::new(key), cert).await {
        Ok(AuthResult::Success) => {}
        Err(e) => {
            tracing::debug!(tunnel = %app.tunnel_id, error = %e, "SSH terminal: the connection ended while logging in");
            return Err(did_not_answer());
        }
        Ok(_) => {
            tracing::info!(user = %who.id, email = %who.email, tunnel = %app.tunnel_id, %login, "SSH terminal: the machine refused the login");
            let email = &who.email;
            // The address passed `valid_principal`, so it can be quoted in the line as it is.
            let line = authority_line(&ca).map(|ca| format!(" Add this line to {login}'s ~/.ssh/authorized_keys there: cert-authority,principals=\"{email}\" {ca}")).unwrap_or_default();
            let message = format!("{machine} didn't let {email} log in as {login}. The account has to trust this page's certificates for that address.{line}");
            return Err(Refusal { refused: true, ..refusal(ErrorCode::Forbidden, message) });
        }
    }
    let failed = |e: russh::Error| {
        tracing::debug!(tunnel = %app.tunnel_id, error = %e, "SSH terminal: no shell");
        refusal(ErrorCode::LocalUnreachable, format!("{machine} let you in but didn't start a shell."))
    };
    let channel = handle.channel_open_session().await.map_err(failed)?;
    channel.request_pty(false, "xterm-256color", cols, rows, 0, 0, &[]).await.map_err(failed)?;
    channel.request_shell(false).await.map_err(failed)?;
    Ok((handle, channel))
}

/// What the page sent for the machine.
enum Input {
    Typed(tokio_tungstenite::tungstenite::Bytes),
    Resized(u32, u32),
}

/// Hands the machine one thing the page sent. False if it didn't take it in time or is gone.
async fn write(input: &ChannelWriteHalf<client::Msg>, what: Input) -> bool {
    let sent = async {
        match what {
            Input::Typed(data) => input.data_bytes(data).await,
            Input::Resized(cols, rows) => input.window_change(cols, rows, 0, 0).await,
        }
    };
    matches!(tokio::time::timeout(WRITE_TIMEOUT, sent).await, Ok(Ok(())))
}

/// Moves keystrokes one way and output the other. Returns the last message for the page, if the
/// browser is still there to get it. The server closes the browser's connection when its person
/// may no longer open the page.
///
/// Output is taken while input is on its way: russh hands both through bounded queues, and its
/// session stops taking input while output waits to be read. A paste that a shell echoes, written
/// to the end before any output is read, would have the two wait for each other.
async fn pump<S>(ws: &mut WebSocketStream<S>, channel: russh::Channel<client::Msg>, app: &App) -> Option<serde_json::Value>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if send(ws, json!({ "type": "ready", "writable": true })).await.is_err() {
        return None;
    }
    let (mut output, input) = channel.split();
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    let (mut code, mut signal): (Option<u32>, Option<String>) = (None, None);
    let ended = |message: &str| Some(json!({ "type": "ended", "message": message }));
    let removed = "The terminal was removed or its settings changed.";
    // One thing on its way to the machine at a time; the page's next message waits for it, which
    // is the backpressure on a browser that sends faster than the machine reads.
    let mut writing = None;
    loop {
        tokio::select! {
            _ = app.ended.cancelled() => return ended(removed),
            wrote = async {
                match writing.as_mut() {
                    Some(write) => write.await,
                    None => std::future::pending::<bool>().await,
                }
            }, if writing.is_some() => {
                writing = None;
                // A program that reads no input never opens its window again: not waited for
                // without an end.
                if !wrote {
                    return ended("The machine stopped taking input, or closed the connection.");
                }
            }
            msg = ws.next(), if writing.is_none() => match msg {
                Some(Ok(Message::Binary(data))) => writing = Some(Box::pin(write(&input, Input::Typed(data)))),
                Some(Ok(Message::Text(t))) => {
                    if let Ok(Control::Resize { cols, rows }) = serde_json::from_str(&t) {
                        let (cols, rows) = size(cols, rows);
                        writing = Some(Box::pin(write(&input, Input::Resized(cols, rows))));
                    }
                }
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => return None,
                Some(Ok(_)) => {}
            },
            msg = output.wait() => match msg {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    for chunk in data.chunks(MAX_CHUNK) {
                        // A browser that stopped reading keeps no terminal open, removed or not.
                        match super::to_browser(ws, Message::Binary(chunk.to_vec().into()), app).await {
                            Sent::Yes => {}
                            Sent::Gone => return None,
                            Sent::Ended => return ended(removed),
                        }
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => code = Some(exit_status),
                Some(ChannelMsg::ExitSignal { signal_name, .. }) => signal = Some(format!("{signal_name:?}")),
                // Without an exit status the shell didn't end: the machine or the way to it did,
                None if code.is_none() && signal.is_none() => return ended("The connection to the machine was lost."),
                // or the machine closed the session itself (one that starts no shell for this
                // account does, without a word).
                Some(ChannelMsg::Close) if code.is_none() && signal.is_none() => return ended("The machine closed the session without starting a shell, or without saying how it ended."),
                Some(ChannelMsg::Close) | None => {
                    return Some(json!({ "type": "exit", "code": code.unwrap_or(if signal.is_some() { 1 } else { 0 }), "signal": signal }));
                }
                Some(_) => {}
            },
            _ = ping.tick() => match super::to_browser(ws, Message::Ping(Default::default()), app).await {
                Sent::Yes => {}
                Sent::Gone => return None,
                Sent::Ended => return ended(removed),
            },
        }
    }
}

async fn send<S>(ws: &mut WebSocketStream<S>, msg: serde_json::Value) -> Result<(), ()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ws.send(Message::Text(msg.to_string().into())).await.map_err(|_| ())
}

/// Sends a last message and closes the WebSocket.
async fn finish<S>(mut ws: WebSocketStream<S>, msg: serde_json::Value)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = send(&mut ws, msg).await;
        let _ = ws.close(None).await;
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_escapes_and_asks_who_to_log_in_as() {
        let html = render("a<b:22", "x\"y", "N1");
        assert!(html.contains("<title>a&lt;b:22 · MagicPipes</title>") && html.contains(r#"<span class="nm">a&lt;b:22</span>"#));
        assert!(html.contains(r#"placeholder="x&quot;y""#) && html.contains(r#"data-access="login""#));
        assert!(html.contains(r#"<script type="module" nonce="N1">"#) && html.contains(r#"from "/assets/xterm.mjs""#));
        // The page says nothing of who may log in, and holds no key.
        assert!(!html.contains("cert-authority") && !html.contains("ssh-ed25519"));
    }

    #[test]
    fn the_name_guess_is_only_a_placeholder() {
        assert_eq!(guess("Ann.Lee@example.com"), "ann.lee");
        assert_eq!(guess("+++@example.com"), "you");
    }

    #[test]
    fn the_authority_is_made_once_kept_private_and_never_replaced() {
        let dir = std::env::temp_dir().join(format!("mp-ssh-ca-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(AUTHORITY_FILE);
        let made = load_authority(&path).unwrap();
        let again = load_authority(&path).unwrap();
        assert_eq!(made.public_key(), again.public_key(), "the same one the next time");
        let line = authority_line(&made).unwrap();
        assert!(line.starts_with("ssh-ed25519 AAAA") && line.ends_with(" magicpipes-agent"), "{line}");
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // One that can't be read is an error, and stays as it is.
        std::fs::write(&path, "not a key").unwrap();
        let e = load_authority(&path).unwrap_err();
        assert!(e.contains("ssh-user-ca"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_port_that_isnt_sshd_shows_no_host_key() {
        // Nothing listens: refused at once.
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let e = host_key("127.0.0.1", free).await.unwrap_err();
        assert!(e.code == ErrorCode::LocalUnreachable.as_str() && e.message.contains(&format!("ssh://127.0.0.1:{free}")), "{e:?}");
        // Something else listens, and says something that isn't SSH.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Ok((mut s, _)) = listener.accept().await {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        let e = host_key("127.0.0.1", port).await.unwrap_err();
        assert!(e.code == ErrorCode::LocalUnreachable.as_str() && e.message.contains("did not answer as an SSH server"), "{e:?}");
    }

    /// Test plan `agent-served-terminal.md`, D3: a tunnel kept with no host key at all, as a
    /// hand-edited `tunnels.json` has it. A session is refused, and nothing connects to whatever
    /// answers at the machine's address.
    #[tokio::test]
    async fn a_tunnel_kept_without_a_host_key_starts_no_session() {
        use futures_util::FutureExt;
        use tokio_tungstenite::tungstenite::protocol::Role;

        let machine = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = machine.local_addr().unwrap().port();
        let text = format!(r#"[{{"id":"tn_1","name":"box","hostname":"box.t.test","public_url":"https://box.t.test","web":"ssh","host":"127.0.0.1","port":{port},"created_at":1}}]"#);
        let kept: Vec<crate::state::LocalTunnel> = serde_json::from_str(&text).unwrap();
        let crate::state::Target::Web { web, host, port, host_key } = kept[0].target.clone() else { panic!("not kept as a page: {:?}", kept[0].target) };
        assert_eq!(host_key, None);
        let app = Arc::new(App { app: web, tunnel_id: kept[0].id.clone(), host, port, host_key, ended: tokio_util::sync::CancellationToken::new() });

        let (page, agent) = tokio::io::duplex(64 * 1024);
        let mut page = WebSocketStream::from_raw_socket(page, Role::Client, None).await;
        let agent = WebSocketStream::from_raw_socket(agent, Role::Server, None).await;
        let who = Person { id: "us_k8P4x2m9qa".into(), email: "ann@example.com".into() };
        let session = tokio::spawn(run(agent, app, who, "198.51.100.7".into()));
        page.send(Message::Text(json!({ "type": "hello", "login": "doug", "cols": 80, "rows": 24 }).to_string().into())).await.unwrap();
        let told = match tokio::time::timeout(Duration::from_secs(10), page.next()).await.expect("an answer") {
            Some(Ok(Message::Text(t))) => serde_json::from_str::<serde_json::Value>(&t).unwrap(),
            other => panic!("{other:?}"),
        };
        assert_eq!((told["type"].as_str(), told["code"].as_str()), (Some("error"), Some(ErrorCode::Forbidden.as_str())), "{told}");
        assert!(told["message"].as_str().unwrap().contains("host key"), "{told}");
        // Nothing follows it, and the machine heard nothing: no connection waits at its port.
        while let Some(Ok(more)) = page.next().await {
            assert!(more.is_close(), "{more:?}");
        }
        session.await.unwrap();
        assert!(machine.accept().now_or_never().is_none(), "something connected to the machine");
    }

    /// Test plan `agent-served-terminal.md`, E1 and E2: the first use makes the file, an OpenSSH
    /// private key; every later use reads that key and leaves the file as it is; and a file that
    /// is no key, whatever it holds, is an error naming it and stays as it is.
    #[test]
    fn the_authority_file_is_written_once_and_only_read_after() {
        let dir = std::env::temp_dir().join(format!("mp-ssh-ca-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(AUTHORITY_FILE);
        let made = load_authority(&path).unwrap();
        let written = std::fs::read(&path).unwrap();
        assert!(written.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n") && written.ends_with(b"-----END OPENSSH PRIVATE KEY-----\n"), "{}", String::from_utf8_lossy(&written));
        let secret = |key: &PrivateKey| key.key_data().ed25519().expect("an Ed25519 key").private.to_bytes();
        assert!(!made.is_encrypted() && authority_line(&made).unwrap().starts_with("ssh-ed25519 AAAA"));
        for _ in 0..3 {
            let again = load_authority(&path).unwrap();
            assert!(again.public_key() == made.public_key() && secret(&again) == secret(&made), "the same key every time");
            assert_eq!(std::fs::read(&path).unwrap(), written, "and the file as it was");
        }
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(left, [std::ffi::OsString::from(AUTHORITY_FILE)], "nothing beside it");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Not a key: nothing, words, a public key, a key cut short, a key with a byte changed.
        let text = String::from_utf8(written.clone()).unwrap();
        let public = authority_line(&made).unwrap();
        let mut changed = text.clone();
        changed.replace_range(60..61, if &text[60..61] == "A" { "B" } else { "A" });
        for bad in ["", "not a key", public.as_str(), &text[..text.len() / 2], changed.as_str(), "-----BEGIN OPENSSH PRIVATE KEY-----\n-----END OPENSSH PRIVATE KEY-----\n"] {
            std::fs::write(&path, bad).unwrap();
            let e = load_authority(&path).expect_err(bad);
            assert!(e.contains(&path.display().to_string()), "the error names the file: {e}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), bad, "and the file stays");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
