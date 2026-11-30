//! Local CLI <-> agent protocol over a Unix domain socket (a named pipe on Windows).
//!
//! One request per connection: the CLI writes a single JSON line ([`IpcRequest`]); the agent
//! answers with zero or more [`IpcEvent::Step`] lines followed by exactly one terminal
//! [`IpcEvent::Ok`] or [`IpcEvent::Error`] line, then closes the connection.

use magicpipes_core::error::ErrorCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub const MAX_LINE: usize = 64 * 1024;

/// The longest answer line the CLI reads from whatever holds the agent's socket (SEC-051): `list`
/// of a few thousand tunnels fits many times over, and an answer that never ends is given up.
pub const MAX_ANSWER: usize = 4 << 20;

/// Bumped when [`AddRequest`] gains fields that an older agent would silently ignore (it parses
/// the request and drops what it doesn't know). Agents report it in `status` as
/// `agent.ipc_version`; one that doesn't is older than 2. 3: `access` became `tags`. 4:
/// `hostname` and `no_verify`, and the step state `skipped`. 5: `keep_list`, `site`,
/// `allow_sensitive_root` and `allow_any`. 6: `unix` and `allow_sensitive_socket`. 7: the kind
/// `ssh`. 8: private TCP and UDP tunnels, which an older agent refuses, or opens a public port for.
/// 9: the kind `rdp`. 10: the kind `vnc`. 11: `local_https`, which an older agent would ignore and
/// send plain HTTP to an app that only speaks HTTPS. 12: `hand_over`, a new agent taking over
/// without a gap; an older agent answers `bad_request`. 13: `allow_cross_site`, which an older agent
/// would ignore and leave the server refusing what the tunnel's owner allowed.
pub const IPC_VERSION: u32 = 13;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Add(Box<AddRequest>),
    Remove { selector: String, force: bool },
    List,
    Status,
    /// Stop the agent. With `if_idle`, only if it serves no tunnels and runs no operations.
    Shutdown { if_idle: bool },
    /// Hand over to the binary at the agent's path: a new agent takes over without a gap.
    HandOver,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddRequest {
    /// Local port; absent when serving a directory or a shell, or forwarding to a Unix socket.
    pub port: Option<u16>,
    /// A Unix socket to forward to (absolute, made so by the CLI).
    #[serde(default)]
    pub unix: Option<std::path::PathBuf>,
    /// With `unix`: publish even a socket that hands over the machine or the user's keys.
    #[serde(default)]
    pub allow_sensitive_socket: bool,
    /// Directory for the built-in file server (absolute, resolved by the CLI).
    #[serde(default)]
    pub serve: Option<std::path::PathBuf>,
    /// With `serve`: list directory contents.
    #[serde(default)]
    pub list: bool,
    /// With `serve`: neither `--list` nor `--no-list` was given, so an existing tunnel keeps its
    /// setting.
    #[serde(default)]
    pub keep_list: bool,
    /// With `serve`: pages may run scripts.
    #[serde(default)]
    pub site: bool,
    /// With `serve`: publish even a folder nobody usually means to, such as a home folder.
    #[serde(default)]
    pub allow_sensitive_root: bool,
    /// Web terminal: the command to run (argv, never empty; the CLI fills in the login shell).
    #[serde(default)]
    pub shell: Option<Vec<String>>,
    /// With `shell`: working directory (absolute, from the CLI).
    #[serde(default)]
    pub cwd: Option<std::path::PathBuf>,
    /// With `shell`: allow typing (needs the secret key from the share URL).
    #[serde(default)]
    pub writable: bool,
    /// With `shell`: concurrent sessions allowed.
    #[serde(default)]
    pub max_clients: Option<u16>,
    /// `tcp` or `udp` for a raw public port instead of an HTTPS hostname.
    #[serde(default)]
    pub kind: magicpipes_core::proto::Kind,
    /// Port tunnels: a specific public port.
    #[serde(default)]
    pub remote_port: Option<u16>,
    /// Port tunnels: client networks allowed to connect. Without any, an existing tunnel keeps
    /// its list and a new one is refused, unless `allow_any`.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Port tunnels: open to the whole internet, on purpose.
    #[serde(default)]
    pub allow_any: bool,
    pub host: Option<String>,
    /// The app at `port` speaks HTTPS: the agent connects with TLS and keeps its certificate.
    #[serde(default)]
    pub local_https: bool,
    pub name: Option<String>,
    pub probe_path: String,
    pub timeout_secs: u64,
    /// `None`: the server's default for this machine (or no change for an existing tunnel).
    #[serde(default)]
    pub visibility: Option<magicpipes_core::proto::Visibility>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// A custom hostname an administrator assigned to this machine.
    #[serde(default)]
    pub hostname: Option<String>,
    /// Register without waiting for the certificate or checking the public address.
    #[serde(default)]
    pub no_verify: bool,
    /// The server doesn't check the tunnel on its own.
    #[serde(default)]
    pub no_check: bool,
    /// Private HTTP tunnels: pages of other origins may send unsafe requests and WebSocket
    /// handshakes with the visitor's sign-in (the server refuses them otherwise, SEC-013).
    #[serde(default)]
    pub allow_cross_site: bool,
}

impl AddRequest {
    /// Does it ask for something an agent before [`IPC_VERSION`] would ignore? Such an agent
    /// would publish a public HTTPS tunnel, or one shared with nobody, without an error.
    pub fn needs_current_agent(&self) -> bool {
        self.serve.is_some()
            || self.unix.is_some()
            || self.shell.is_some()
            || self.kind != magicpipes_core::proto::Kind::Http
            || self.remote_port.is_some()
            || !self.allow.is_empty()
            || self.visibility.is_some()
            || !self.tags.is_empty()
            || self.hostname.is_some()
            || self.no_verify
            || self.local_https
            || self.no_check
            || self.allow_cross_site
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Local,
    Connect,
    Register,
    Tls,
    /// Port tunnels: the server opens a stream to the local service through the agent.
    Check,
    Probe,
}

impl Step {
    pub fn label(self) -> &'static str {
        match self {
            Step::Local => "Checking local service...",
            Step::Connect => "Connecting to server...",
            Step::Register => "Registering tunnel...",
            Step::Tls => "Checking HTTPS certificate...",
            Step::Check => "Checking tunnel...",
            Step::Probe => "Verifying public endpoint...",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Running,
    Done,
    Failed,
    /// Did not pass, but does not fail the operation (e.g. a public port this machine can't reach).
    Warned,
    /// Not run, as asked (`--no-verify`).
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum IpcEvent {
    Step { step: Step, state: StepState },
    Ok { data: Value },
    Error(ErrorInfo),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorInfo {
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<Step>,
}

impl ErrorInfo {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::wire(code.as_str(), message)
    }
    /// A code received from the server or the agent, passed through even if this build does not
    /// know it.
    pub fn wire(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into(), step: None }
    }
    pub fn is(&self, code: ErrorCode) -> bool {
        self.code == code.as_str()
    }
    pub fn at(mut self, step: Step) -> Self {
        self.step = Some(step);
        self
    }
}

impl std::fmt::Display for ErrorInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ErrorInfo {}

pub async fn write_line<T: Serialize>(w: &mut (impl AsyncWriteExt + Unpin), v: &T) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(v)?;
    line.push(b'\n');
    w.write_all(&line).await
}

/// Sends a request and feeds step events to `on_step`; returns the terminal result.
pub async fn call(
    stream: impl AsyncRead + AsyncWrite,
    req: &IpcRequest,
    mut on_step: impl FnMut(Step, StepState),
) -> Result<Value, ErrorInfo> {
    let (r, mut w) = tokio::io::split(stream);
    write_line(&mut w, req).await.map_err(|e| ErrorInfo::new(ErrorCode::AgentUnavailable, format!("talking to agent: {e}")))?;
    let mut reader = BufReader::new(r);
    let mut line = Vec::new();
    loop {
        line.clear();
        match (&mut reader).take(MAX_ANSWER as u64 + 1).read_until(b'\n', &mut line).await {
            Ok(0) => return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, "agent closed the connection unexpectedly")),
            Ok(_) if line.len() > MAX_ANSWER => {
                return Err(ErrorInfo::new(ErrorCode::AgentProtocol, format!("the agent's answer is longer than {} MiB", MAX_ANSWER >> 20)));
            }
            Ok(_) => {}
            Err(e) => return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, format!("reading from agent: {e}"))),
        }
        match serde_json::from_slice::<IpcEvent>(&line) {
            Ok(IpcEvent::Step { step, state }) => on_step(step, state),
            Ok(IpcEvent::Ok { data }) => return Ok(data),
            Ok(IpcEvent::Error(e)) => return Err(e),
            Err(e) => return Err(ErrorInfo::new(ErrorCode::AgentProtocol, format!("invalid agent response: {e}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_an_older_agent_would_drop_need_a_current_one() {
        let base = serde_json::json!({ "port": 3000, "host": null, "name": null, "probe_path": "/", "timeout_secs": 60 });
        let req = |extra: Value| {
            let mut v = base.clone();
            v.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            serde_json::from_value::<AddRequest>(v).unwrap()
        };
        assert!(!req(serde_json::json!({})).needs_current_agent(), "a plain HTTP tunnel works with any agent");
        for extra in [
            serde_json::json!({ "visibility": "private" }),
            serde_json::json!({ "tags": ["dev"] }),
            serde_json::json!({ "kind": "tcp" }),
            serde_json::json!({ "kind": "ssh" }),
            serde_json::json!({ "kind": "rdp" }),
            serde_json::json!({ "kind": "vnc" }),
            serde_json::json!({ "local_https": true }),
            serde_json::json!({ "allow": ["10.0.0.0/8"] }),
            serde_json::json!({ "no_check": true }),
            serde_json::json!({ "allow_cross_site": true }),
        ] {
            assert!(req(extra.clone()).needs_current_agent(), "{extra}");
        }
    }
}
