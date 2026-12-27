//! Local CLI <-> agent protocol over a Unix domain socket (a named pipe on Windows).
//!
//! One request per connection: the CLI writes a single JSON line ([`IpcRequest`]); the agent
//! answers with zero or more [`IpcEvent::Step`] lines followed by exactly one terminal
//! [`IpcEvent::Ok`] or [`IpcEvent::Error`] line, then closes the connection.
//!
//! `Up` is the one request that lasts (`crate::up`): the agent may ask for the helper's socket
//! ([`IpcEvent::Helper`], answered with one byte carrying the descriptor, `SCM_RIGHTS`; on Windows
//! it names a pipe of its own for the helper to connect to, and the byte says it was started), says
//! where the apps are ([`IpcEvent::Up`]), then sends [`IpcEvent::Notice`] lines while the
//! command stays attached, and the terminal event once it has gone down; or [`IpcEvent::Moved`]
//! when a new agent took over, which the command then rejoins. The command closing its side of
//! the connection asks the agent to go down.

use magicpipes_core::error::ErrorCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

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
/// would ignore and leave the server refusing what the tunnel's owner allowed. 14: `up` and
/// `down`, and the `up` part of `list` and `status`; an older agent answers `bad_request`. 15: `up`
/// reaches the server's list (names only narrow it, and `domain` is the one the person approved),
/// keeps it current, and stays up when the sign-in ends (`Notice::sign_in`). 16: private names:
/// `up` takes several approved domains (`domains`), and gives each app the hostname the server
/// says; an older agent would read only `domain`, and leave out every app under another. 17: the
/// words public, protected and private (step 15d-3): `visibility` `client_only` for a website
/// `--private` asks for, and `protected`, which an older agent would ignore and let a private name
/// make a website private that was asked to be protected. 18: `up` with names and usual ports on
/// Windows (the `pipe` of the `helper` event), which an agent before refuses there as unsupported.
/// 19: `visibility` `client_only` for an SSH machine or a desktop under the server's own domain
/// (`--private` on `--ssh`, `--rdp` or `--vnc`), which an older agent would pass on and then keep
/// and show as protected; and `web` (`--web`), which an older agent would ignore, publishing the
/// machine's port as a web app.
pub const IPC_VERSION: u32 = 19;

/// The first [`IPC_VERSION`] whose agent reaches apps as this command asks (`Up`, `Down`).
pub const UP_VERSION: u32 = 16;

/// The first [`IPC_VERSION`] whose agent on Windows gives apps their usual ports and names.
pub const UP_WINDOWS_VERSION: u32 = 18;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Add(Box<AddRequest>),
    Remove { selector: String, force: bool },
    List,
    Status,
    /// Stop the agent. With `if_idle`, only if it serves no tunnels, runs no operations and isn't up.
    Shutdown { if_idle: bool },
    /// Hand over to the binary at the agent's path: a new agent takes over without a gap.
    HandOver,
    /// Reach apps (`magicpipes up`). Lasts while the command is attached, or until `Down` with
    /// `detach`. An attached command asks the agent to go down by closing its side, after a line
    /// `down`, since a Windows pipe can't close one side alone; any other line is `refresh`.
    Up(Box<UpRequest>),
    /// Stop reaching them (`magicpipes down`). With `hold`, no `Up` is taken after the answer
    /// until this connection closes, so the command can clear what a killed helper left.
    Down {
        #[serde(default)]
        hold: bool,
    },
}

/// What `magicpipes up` asks of the agent. The command has signed in already: the agent never
/// prompts, and reads the pass from `connect.json` (or trades `api_token` for one).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct UpRequest {
    /// The apps as typed, which narrow the server's list: `db` or `db.t.example.com`. None: every
    /// app the person may reach.
    #[serde(default)]
    pub names: Vec<String>,
    /// The server's management URL; else the one this machine is enrolled with.
    #[serde(default)]
    pub server: Option<String>,
    /// An extra CA certificate to trust (PEM), read by the command.
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// An API token to trade for passes, instead of the pass in `connect.json`.
    #[serde(default)]
    pub api_token: Option<String>,
    /// The first of `domains`, which is all an agent of IPC 15 reads.
    #[serde(default)]
    pub domain: Option<String>,
    /// The domains names are made under, as the person approved them for the server (at most
    /// 16); given to the helper. An app under any other is
    /// left out, now and at every refresh. Empty from a command of IPC 15: `domain` alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// A helper's socket comes with this request, when the agent asks for it.
    #[serde(default)]
    pub helper: bool,
    /// Addresses and usual ports, but no names.
    #[serde(default)]
    pub no_names: bool,
    /// Stay up after this connection closes, until `Down`.
    #[serde(default)]
    pub detach: bool,
    /// Attach to the `up` a new agent took over, after [`IpcEvent::Moved`]: nothing else is read.
    #[serde(default)]
    pub rejoin: bool,
}

// By hand, so the API token never reaches a log.
impl std::fmt::Debug for UpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpRequest")
            .field("names", &self.names)
            .field("server", &self.server)
            .field("ca_pem", &self.ca_pem.as_ref().map(|_| "…"))
            .field("api_token", &self.api_token.as_ref().map(|_| "…"))
            .field("domain", &self.domain)
            .field("domains", &self.domains)
            .field("helper", &self.helper)
            .field("no_names", &self.no_names)
            .field("detach", &self.detach)
            .field("rejoin", &self.rejoin)
            .finish()
    }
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
    /// Serve a page for the machine at `port` instead of forwarding to it (`--ssh --web`, `--vnc --web`): the
    /// tunnel is a website (`kind` is HTTP), never public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<crate::state::WebApp>,
    /// The app at `port` speaks HTTPS: the agent connects with TLS and keeps its certificate.
    #[serde(default)]
    pub local_https: bool,
    pub name: Option<String>,
    pub probe_path: String,
    pub timeout_secs: u64,
    /// `None`: the server's default for this machine (or no change for an existing tunnel).
    #[serde(default)]
    pub visibility: Option<magicpipes_core::proto::Visibility>,
    /// `--protected` was typed: behind a sign-in, so a website the server keeps reached only
    /// through `magicpipes up` (on a private name) is refused, not made private. `visibility` is
    /// then `private`, as the wire says it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protected: bool,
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
            || self.web.is_some()
            || self.kind != magicpipes_core::proto::Kind::Http
            || self.remote_port.is_some()
            || !self.allow.is_empty()
            || self.visibility.is_some()
            || self.protected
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
    /// `Up`: start the helper, allowed to write names under `domains` (from IPC 16; else under
    /// `domain`, which is also the first of them for a command of IPC 15), and send its socket now,
    /// as one byte with the descriptor. Asked once the server has said what each app is, so a name
    /// it refuses costs no password. On Windows, where no descriptor can be sent: start the helper
    /// to connect to the agent's `pipe`, and send one byte once it is started.
    Helper {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        domains: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pipe: Option<String>,
    },
    /// `Up`: up, and where the apps are (what `up --json` prints).
    Up { data: Value },
    /// `Up`: a line for the person, such as an app closing. Text from the server is in it, so a
    /// terminal shows it through `shown`. With `sign_in` (IPC 15), the sign-in ended: an attached
    /// command signs in again and then sends a line (`refresh`), which has the agent read the new
    /// pass. An older command ignores the field and only shows the line.
    Notice {
        text: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        sign_in: bool,
    },
    /// `Up`: a new agent took over and serves the apps now; rejoin it (`UpRequest::rejoin`).
    Moved,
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
            Ok(IpcEvent::Notice { .. } | IpcEvent::Up { .. }) => {}
            Ok(IpcEvent::Helper { .. } | IpcEvent::Moved) => return Err(ErrorInfo::new(ErrorCode::AgentProtocol, "an answer only `magicpipes up` expects")),
            Err(e) => return Err(ErrorInfo::new(ErrorCode::AgentProtocol, format!("invalid agent response: {e}"))),
        }
    }
}

/// Reads one event line from the agent, at most [`MAX_ANSWER`] bytes; `None` at end of file.
pub async fn read_event(reader: &mut (impl AsyncBufRead + Unpin), line: &mut Vec<u8>) -> Result<Option<IpcEvent>, ErrorInfo> {
    line.clear();
    match (&mut *reader).take(MAX_ANSWER as u64 + 1).read_until(b'\n', line).await {
        Ok(0) => return Ok(None),
        Ok(_) if line.len() > MAX_ANSWER => {
            return Err(ErrorInfo::new(ErrorCode::AgentProtocol, format!("the agent's answer is longer than {} MiB", MAX_ANSWER >> 20)));
        }
        Ok(_) => {}
        Err(e) => return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, format!("reading from agent: {e}"))),
    }
    serde_json::from_slice::<IpcEvent>(line).map(Some).map_err(|e| ErrorInfo::new(ErrorCode::AgentProtocol, format!("invalid agent response: {e}")))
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
            serde_json::json!({ "web": "ssh" }),
        ] {
            assert!(req(extra.clone()).needs_current_agent(), "{extra}");
        }
    }

    /// The requests and answers of `magicpipes up` and `down`, as each side writes them, and what
    /// each version reads of the other's: older requests and answers still parse, a request with
    /// fields a later version adds still parses, and an `up` an older agent can't read is a
    /// `bad_request` there, which the command reports as `agent_outdated`.
    #[test]
    fn old_peers_still_parse_up_and_down() {
        // What this version sends.
        let up = IpcRequest::Up(Box::new(UpRequest { names: vec!["db".into()], api_token: Some("tok_secret".into()), helper: true, ..UpRequest::default() }));
        let text = serde_json::to_string(&up).unwrap();
        assert!(text.starts_with(r#"{"op":"up","names":["db"]"#), "{text}");
        assert!(!format!("{up:?}").contains("tok_secret"), "the token never reaches a log");
        assert_eq!(serde_json::to_string(&IpcRequest::Down { hold: false }).unwrap(), r#"{"op":"down","hold":false}"#);
        // What it reads: the fewest fields, and fields from a later version.
        match serde_json::from_str::<IpcRequest>(r#"{"op":"up"}"#).unwrap() {
            IpcRequest::Up(u) => assert!(u.names.is_empty() && !u.helper && !u.detach && !u.rejoin && u.api_token.is_none()),
            other => panic!("{other:?}"),
        }
        assert!(matches!(serde_json::from_str::<IpcRequest>(r#"{"op":"up","names":["db"],"later":1}"#).unwrap(), IpcRequest::Up(_)));
        assert!(matches!(serde_json::from_str::<IpcRequest>(r#"{"op":"down"}"#).unwrap(), IpcRequest::Down { hold: false }));
        // Every request of an older command still parses.
        for old in [r#"{"op":"list"}"#, r#"{"op":"status"}"#, r#"{"op":"shutdown","if_idle":true}"#, r#"{"op":"hand_over"}"#, r#"{"op":"remove","selector":"db","force":false}"#] {
            serde_json::from_str::<IpcRequest>(old).unwrap_or_else(|e| panic!("{old}: {e}"));
        }
        // An agent before 14 knows no `up`: its request enum, as it was, refuses the line.
        #[derive(Debug, Deserialize)]
        #[serde(tag = "op", rename_all = "snake_case")]
        #[allow(dead_code)]
        enum Before14 {
            List,
            Status,
            Shutdown { if_idle: bool },
            HandOver,
        }
        assert!(serde_json::from_str::<Before14>(&text).is_err() && serde_json::from_str::<Before14>(r#"{"op":"down"}"#).is_err());
        // The events, both ways.
        for (event, line) in [
            (IpcEvent::Helper { domain: None, domains: vec![], pipe: None }, r#"{"event":"helper"}"#),
            (IpcEvent::Helper { domain: Some("t.example.com".into()), domains: vec![], pipe: None }, r#"{"event":"helper","domain":"t.example.com"}"#),
            (
                IpcEvent::Helper { domain: Some("t.example.com".into()), domains: vec!["t.example.com".into(), "home.example".into()], pipe: None },
                r#"{"event":"helper","domain":"t.example.com","domains":["t.example.com","home.example"]}"#,
            ),
            (
                IpcEvent::Helper { domain: None, domains: vec![], pipe: Some(r"\\.\pipe\magicpipes-up-x".into()) },
                r#"{"event":"helper","pipe":"\\\\.\\pipe\\magicpipes-up-x"}"#,
            ),
            (IpcEvent::Moved, r#"{"event":"moved"}"#),
            (IpcEvent::Notice { text: "db: closed".into(), sign_in: false }, r#"{"event":"notice","text":"db: closed"}"#),
            (IpcEvent::Notice { text: "signed out".into(), sign_in: true }, r#"{"event":"notice","text":"signed out","sign_in":true}"#),
            (IpcEvent::Up { data: serde_json::json!({ "apps": [] }) }, r#"{"event":"up","data":{"apps":[]}}"#),
        ] {
            assert_eq!(serde_json::to_string(&event).unwrap(), line);
            serde_json::from_str::<IpcEvent>(line).unwrap();
        }
        // An agent at 14 sends notices without `sign_in`, and a command at 14 reads one with it as
        // a notice (unknown fields are ignored).
        assert!(matches!(serde_json::from_str::<IpcEvent>(r#"{"event":"notice","text":"x"}"#).unwrap(), IpcEvent::Notice { sign_in: false, .. }));
        // An older agent's answers still parse.
        assert!(matches!(serde_json::from_str::<IpcEvent>(r#"{"event":"ok","data":{"agent_running":true,"tunnels":[]}}"#).unwrap(), IpcEvent::Ok { .. }));
    }

    /// Test plan `agent-served-terminal.md`, F2: what the command sends for `add 22 --ssh --web`,
    /// and what an agent from 0.5.0 (IPC 18), whose requests have no `web`, would make of it: a web
    /// app at sshd's port. So the request says it needs a current agent, which 18 isn't
    /// (`client::check_agent_understands` then answers `agent_outdated`; `tests/web_apps.rs` runs
    /// the command against an agent of IPC 18).
    #[test]
    fn a_page_for_a_machine_needs_an_agent_that_knows_of_it() {
        let asked = serde_json::json!({ "port": 22, "host": null, "name": "box", "probe_path": "/", "timeout_secs": 60, "web": "ssh" });
        let req: AddRequest = serde_json::from_value(asked).unwrap();
        assert_eq!(req.web, Some(crate::state::WebApp::Ssh));
        let sent = serde_json::to_value(IpcRequest::Add(Box::new(req.clone()))).unwrap();
        assert_eq!((sent["op"].as_str(), sent["web"].as_str(), sent["kind"].as_str(), sent["port"].as_u64()), (Some("add"), Some("ssh"), Some("http"), Some(22)), "{sent}");
        // As 0.5.0's agent reads it: all it knows of, without the field it doesn't.
        #[derive(Deserialize)]
        struct Before {
            port: Option<u16>,
            #[serde(default)]
            kind: magicpipes_core::proto::Kind,
            #[serde(default)]
            visibility: Option<magicpipes_core::proto::Visibility>,
        }
        let before: Before = serde_json::from_value(sent).unwrap();
        assert_eq!((before.port, before.kind, before.visibility), (Some(22), magicpipes_core::proto::Kind::Http, None), "to it, a web app at sshd's port, as open as the server's default");
        assert!(req.needs_current_agent(), "so the command asks how old the agent is first");
        const { assert!(IPC_VERSION > 18, "and 0.5.0's agent, at 18, must not pass for a current one") };
        // Without `--web` the request is what it was: nothing an older agent hasn't seen.
        let plain = serde_json::to_value(AddRequest { web: None, ..req }).unwrap();
        assert!(plain.get("web").is_none(), "{plain}");
    }
}
