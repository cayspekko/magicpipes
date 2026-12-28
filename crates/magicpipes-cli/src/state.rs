//! Local files under `$MAGICPIPES_HOME` (default `~/.magicpipes`, or `%USERPROFILE%\.magicpipes`
//! on Windows; mode 0700 on Unix):
//!
//! | file          | contents                                         |
//! |---------------|--------------------------------------------------|
//! | `config.json` | server URL, agent credentials, extra CA (0600; `MAGICPIPES_CONFIG` names another file, such as a Kubernetes Secret) |
//! | `tunnels.json`| tunnels this agent serves (0600)                 |
//! | `agent.sock`  | IPC socket on Unix (0600, peer uid checked; `MAGICPIPES_SOCKET` overrides; a named pipe on Windows) |
//! | `agent.lock`  | exclusive lock held by the running agent         |
//! | `agent-start.lock` | shared locks held by commands waiting for an agent to start |
//! | `agent.pid`   | pid of the running agent                         |
//! | `agent.log`   | background agent log                             |
//! | `connect.json`| `magicpipes up`'s connect passes, one per server (0600) |
//! | `addresses.json` | `magicpipes up`'s address and port for each app, and the domain approved for names, per server; whether a redirect table may be left (0600) |

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Context;
use magicpipes_core::proto::Kind;
use serde::{Deserialize, Serialize};

static SYSTEM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static SHELL_ALLOWED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this process is the system agent or a command for it (`--system`): its home is the
/// system's, it is started only as the system starts it, and it runs no terminal it wasn't
/// installed to run.
pub fn system() -> bool {
    SYSTEM.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether the system agent was installed to run terminals (`agent run --allow-shell`, which is in
/// its task's command line).
pub fn shell_allowed() -> bool {
    SHELL_ALLOWED.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn allow_shell() {
    SHELL_ALLOWED.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(windows)]
static SYSTEM_TEST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From here on this process is about the system agent; with `test`, a test's stand-in for it
/// (`--system-home`, debug builds).
#[cfg(windows)]
pub fn enter_system(test: bool) {
    SYSTEM.store(true, std::sync::atomic::Ordering::Relaxed);
    SYSTEM_TEST.store(test, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(windows)]
pub fn system_test() -> bool {
    SYSTEM_TEST.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("MAGICPIPES_HOME") {
        return PathBuf::from(h);
    }
    let base = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".magicpipes")
}

pub fn ensure_home() -> anyhow::Result<PathBuf> {
    let h = home();
    crate::platform::create_private_dir(&h).with_context(|| format!("creating {}", h.display()))?;
    Ok(h)
}

/// IPC socket path. `MAGICPIPES_SOCKET` overrides it, e.g. when `MAGICPIPES_HOME` is so deep
/// that the path exceeds the ~104-byte Unix socket limit. (Windows uses a named pipe instead.)
#[cfg(unix)]
pub fn socket_path() -> PathBuf {
    match std::env::var_os("MAGICPIPES_SOCKET") {
        Some(p) => PathBuf::from(p),
        None => home().join("agent.sock"),
    }
}
pub fn lock_path() -> PathBuf {
    home().join("agent.lock")
}
pub fn start_lock_path() -> PathBuf {
    home().join("agent-start.lock")
}
pub fn pid_path() -> PathBuf {
    home().join("agent.pid")
}
pub fn log_path() -> PathBuf {
    home().join("agent.log")
}
fn config_path() -> PathBuf {
    match std::env::var_os("MAGICPIPES_CONFIG") {
        Some(p) => PathBuf::from(p),
        None => home().join("config.json"),
    }
}
pub fn tunnels_path() -> PathBuf {
    home().join("tunnels.json")
}
fn connect_path() -> PathBuf {
    home().join("connect.json")
}
pub fn addresses_path() -> PathBuf {
    home().join("addresses.json")
}

/// A connect pass from signing in, kept until it expires.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedPass {
    pub pass: String,
    pub expires_at: i64,
    /// The extra CA the server's certificate needed, if any, so `--ca-cert` is needed once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
}

/// `connect.json`: passes by server URL.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ConnectPasses {
    #[serde(default)]
    pub passes: std::collections::BTreeMap<String, SavedPass>,
}

impl ConnectPasses {
    /// The saved passes; none if the file is missing or can't be read, which only means signing in again.
    pub fn load() -> Self {
        std::fs::read_to_string(connect_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> anyhow::Result<()> {
        ensure_home()?;
        write_private(&connect_path(), serde_json::to_string_pretty(self)?.as_bytes())?;
        Ok(())
    }
}

/// Atomically writes a file readable only by the current user (mode 0600 on Unix).
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    // A fresh file (O_EXCL, which also refuses a symlink), so a leftover temp file can't lend
    // its permissions.
    let _ = std::fs::remove_file(&tmp);
    let mut f = crate::platform::private_options().write(true).create_new(true).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Management URL, e.g. `https://example.com:8443`.
    pub server: String,
    pub agent_id: String,
    pub agent_token: String,
    pub base_domain: String,
    /// Additional trusted root (PEM), e.g. a development CA. Public CAs are always trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    /// Connections to hold to the server (1 to 8; `MAGICPIPES_CONNECTIONS` overrides it). Absent:
    /// the default, 4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<u8>,
    /// The server may ask this agent to upgrade itself to the latest signed release
    /// (`magicpipes --upgrade --allow-remote`). Off unless its user turned it on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_remote_upgrade: bool,
    /// The port of the server's tunnels' public addresses, as it said when this machine enrolled
    /// or, for one enrolled before servers said it, at the first connection that did (protocol
    /// 14). The check after `add` connects at no other port, whatever the server says later
    /// (SEC-049). Absent: not told yet. If the server's port really changed, delete this line and
    /// restart the agent, or `magicpipes login` again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
}

impl AgentConfig {
    pub fn load() -> anyhow::Result<Option<Self>> {
        match std::fs::read_to_string(config_path()) {
            Ok(text) => Ok(Some(serde_json::from_str(&text).map_err(|e| json_error("config.json", &e))?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).context("reading config.json"),
        }
    }

    pub fn save(&self) -> anyhow::Result<()> {
        ensure_home()?;
        write_private(&config_path(), serde_json::to_string_pretty(self)?.as_bytes())?;
        Ok(())
    }

    /// Writes down the port of public addresses the server said at a connection, if the file is
    /// still this agent's and has none. Read again first: the file may have changed since the
    /// agent started (`--upgrade --allow-remote`, another `login`).
    pub fn keep_public_port(agent_id: &str, port: u16) -> anyhow::Result<()> {
        match Self::load()? {
            Some(mut cfg) if cfg.agent_id == agent_id && cfg.public_port.is_none() => {
                cfg.public_port = Some(port);
                cfg.save()
            }
            _ => Ok(()),
        }
    }
}

/// A tunnel served by this machine's agent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalTunnel {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub public_url: String,
    #[serde(flatten)]
    pub target: Target,
    pub created_at: i64,
    /// How the tunnel is reached publicly (absent in files from before port tunnels: `http`).
    #[serde(default, skip_serializing_if = "Kind::is_http")]
    pub kind: Kind,
    /// Port tunnels: the public port the server assigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
    /// Port tunnels: client networks allowed to connect (canonical CIDRs); empty = anyone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// What the server confirmed; absent in files from before private tunnels, or when the
    /// server predates them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<magicpipes_core::proto::Visibility>,
    /// The tunnel's tags as the server confirmed them, the owner's personal tag included.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Those of `tags` that granted access when it was registered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<String>,
    /// Served at a custom hostname (`hostname`) rather than `<name>.<base_domain>`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub custom_hostname: bool,
    /// The owner's personal tag (absent on a service agent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_tag: Option<String>,
    /// Other runs of this machine may serve it too (replicas), so a request through it may reach
    /// one of them instead of this agent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replicas: bool,
    /// Reached only through `magicpipes up` (a website the server keeps `client_only`, under the
    /// base domain or on a private name; from protocol 18 an SSH machine or a desktop it keeps so
    /// under the base domain), as the server confirmed. `visibility` stays `private`
    /// beside it, which an older release reads as it always did and which this narrows. Absent in
    /// files from before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub up_only: bool,
}

impl LocalTunnel {
    /// The local target as shown to users, e.g. `http://127.0.0.1:8080` or `tcp://127.0.0.1:5432`.
    pub fn describe(&self) -> String {
        self.target.describe(self.kind)
    }

    /// Its level in the words people are told (public, protected, private); `None` when the server
    /// predates private tunnels (then it is public). Anything but a website at a hostname of its own
    /// is on a private name, which only `magicpipes up` reaches.
    pub fn level(&self) -> Option<magicpipes_core::level::Level> {
        let up_only = self.up_only || (self.custom_hostname && !self.kind.is_http());
        self.visibility.map(|v| magicpipes_core::level::Level::of(self.kind, v, up_only))
    }

    /// What the server stores and shows its administrators (see [`Target::server_description`]).
    pub fn server_description(&self) -> String {
        self.target.server_description(self.kind)
    }

    /// The URL to share (see [`Target::share_url`]).
    pub fn share_url(&self) -> String {
        self.target.share_url(&self.public_url)
    }
}

/// A page the agent serves itself for a machine it reaches (`add <port> --ssh --web`, or
/// `--vnc --web`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WebApp {
    /// A terminal in the browser that logs in to the machine's sshd.
    Ssh,
    /// The machine's VNC desktop in the browser.
    Vnc,
}

impl WebApp {
    /// The machine's own protocol, as an address's scheme.
    pub fn scheme(self) -> &'static str {
        match self {
            WebApp::Ssh => "ssh",
            WebApp::Vnc => "vnc",
        }
    }

    /// What the page is, in a word: the first part of how the tunnel's target is described.
    pub fn page(self) -> &'static str {
        match self {
            WebApp::Ssh => "terminal",
            WebApp::Vnc => "desktop",
        }
    }
}

/// Where a tunnel's data streams go.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Target {
    /// A page the agent serves itself for the machine at `host:port` (`--ssh --web`); `web` says
    /// which. An SSH terminal keeps the machine's host key as it showed it when the tunnel was
    /// added (`host_key`, a SHA-256 fingerprint) and reaches only a machine that still shows it.
    /// First here: variants are tried in order, and this one has a `host` and a `port` too. (An
    /// agent from before reads it as a web app at that port, which answers nobody anything.)
    Web {
        web: WebApp,
        host: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_key: Option<String>,
    },
    /// A local port; `host` is `127.0.0.1`, `::1` or the `--host` given. TCP, except for a UDP
    /// tunnel, whose datagrams go to this UDP port. `https`: the app speaks HTTPS
    /// (`--local-https`), and this is the fingerprint of the certificate it showed when added,
    /// which it must go on showing (`agent::local_tls`). Absent in files from before.
    Port {
        host: String,
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        https: Option<String>,
    },
    /// A directory served by the agent's built-in file server (`--serve`); `serve` is canonical.
    /// `site`: its pages may run scripts. A file from before `--site` existed keeps working the
    /// way it did, so an upgrade doesn't break a site that's being served.
    Static {
        serve: PathBuf,
        list: bool,
        #[serde(default = "pages_ran_scripts_before_site_existed")]
        site: bool,
    },
    /// A web terminal (`--shell`): each browser session runs `shell` (argv) in a new pty in `cwd`.
    /// Read-only unless `writable`, which requires `key` (it travels in the URL fragment).
    Shell {
        shell: Vec<String>,
        cwd: PathBuf,
        writable: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
        max_clients: u16,
    },
    /// A Unix socket (`--unix`). The path is absolute, with links as given: a deploy can point a
    /// link at a new release.
    Unix { unix: PathBuf },
}

fn pages_ran_scripts_before_site_existed() -> bool {
    true
}

impl Target {
    /// Shown to the local user; `kind` picks the scheme of a port.
    pub fn describe(&self, kind: Kind) -> String {
        match self {
            Target::Web { web, host, port, .. } => format!("{}:{}", web.page(), address(web.scheme(), host, *port)),
            Target::Port { host, port, https: Some(_) } if kind.is_http() => address("https", host, *port),
            Target::Port { host, port, .. } if kind.is_http() => target_url(host, *port),
            Target::Port { host, port, .. } => address(kind.as_str(), host, *port),
            Target::Static { serve, .. } => format!("static:{}", display_path(serve)),
            Target::Shell { shell, writable, .. } => {
                format!("shell:{} ({})", command_line(shell), if *writable { "read-write" } else { "read-only" })
            }
            Target::Unix { unix } => format!("unix:{}", display_path(unix)),
        }
    }

    /// The URL to share: the public URL, plus the write key in the fragment for a writable shell.
    /// Like [`Target::describe`], minus local details the server operator has no need for: a
    /// shell's arguments (which may hold secrets) and the full path of a folder or socket (which can
    /// name the local user).
    pub fn server_description(&self, kind: Kind) -> String {
        match self {
            Target::Static { serve, .. } => {
                format!("static:{}", serve.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| display_path(serve)))
            }
            Target::Shell { shell, writable, .. } => {
                format!("shell:{} ({})", program_name(shell), if *writable { "read-write" } else { "read-only" })
            }
            Target::Unix { unix } => {
                format!("unix:{}", unix.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| display_path(unix)))
            }
            Target::Port { .. } | Target::Web { .. } => self.describe(kind),
        }
    }

    pub fn share_url(&self, public_url: &str) -> String {
        match self {
            Target::Shell { key: Some(key), writable: true, .. } => format!("{}/#k={key}", public_url.trim_end_matches('/')),
            _ => public_url.to_string(),
        }
    }

    /// Whether both point at the same place (a static tunnel's listing flag, or a shell's access
    /// settings, may differ).
    pub fn same_destination(&self, other: &Target) -> bool {
        match (self, other) {
            (Target::Port { host: h1, port: p1, .. }, Target::Port { host: h2, port: p2, .. }) => h1 == h2 && p1 == p2,
            (Target::Static { serve: a, .. }, Target::Static { serve: b, .. }) => a == b,
            (Target::Shell { shell: a, cwd: ca, .. }, Target::Shell { shell: b, cwd: cb, .. }) => a == b && ca == cb,
            (Target::Unix { unix: a }, Target::Unix { unix: b }) => a == b,
            (Target::Web { web: w1, host: h1, port: p1, .. }, Target::Web { web: w2, host: h2, port: p2, .. }) => w1 == w2 && h1 == h2 && p1 == p2,
            _ => false,
        }
    }
}

/// A command as one line, quoting words that contain spaces or quotes.
pub fn command_line(argv: &[String]) -> String {
    let word = |w: &String| {
        if !w.is_empty() && !w.contains([' ', '\t', '"', '\'']) { w.clone() } else { format!("'{}'", w.replace('\'', "'\\''")) }
    };
    argv.iter().map(word).collect::<Vec<_>>().join(" ")
}

/// A command's program, without its directory: `zsh` for `/bin/zsh -l`.
pub fn program_name(argv: &[String]) -> String {
    let first = argv.first().map(String::as_str).unwrap_or("shell");
    first.rsplit(['/', '\\']).next().filter(|s| !s.is_empty()).unwrap_or(first).to_string()
}

/// A path without the `\\?\` prefix that canonicalization adds on Windows.
pub fn display_path(p: &Path) -> String {
    let s = p.display().to_string();
    s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
}

pub fn target_url(host: &str, port: u16) -> String {
    address("http", host, port)
}

/// `scheme://host:port`, with IPv6 hosts in brackets.
pub fn address(scheme: &str, host: &str, port: u16) -> String {
    if host.contains(':') { format!("{scheme}://[{host}]:{port}") } else { format!("{scheme}://{host}:{port}") }
}

pub fn load_tunnels() -> anyhow::Result<Vec<LocalTunnel>> {
    match std::fs::read_to_string(tunnels_path()) {
        Ok(text) => Ok(serde_json::from_str(&text).map_err(|e| json_error("tunnels.json", &e))?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).context("reading tunnels.json"),
    }
}

/// What is wrong with one of the agent's JSON files: where, and what kind of fault, with nothing
/// from the file but the name of a setting it lacks. A parser's message quotes the value it choked
/// on, in whatever form (`invalid type: integer \`83920174\``), which may be a token written where
/// it doesn't belong, and the message goes to a terminal, `--json` output or a log (SEC-085).
fn json_error(file: &str, e: &serde_json::Error) -> anyhow::Error {
    use serde_json::error::Category;
    let message = e.to_string();
    let what = match e.classify() {
        Category::Syntax => "is not valid JSON",
        Category::Eof => "ends too early",
        Category::Io => "could not be read",
        Category::Data => match message.strip_prefix("missing field `").and_then(|rest| rest.split_once('`')) {
            Some((field, _)) => return anyhow::anyhow!("parsing {file}: the setting `{field}` is missing (line {}, column {})", e.line(), e.column()),
            None => "has a value of the wrong type, or one that isn't allowed,",
        },
    };
    anyhow::anyhow!("parsing {file}: it {what} at line {}, column {}", e.line(), e.column())
}

pub fn save_tunnels(tunnels: &[LocalTunnel]) -> anyhow::Result<()> {
    ensure_home()?;
    write_private(&tunnels_path(), serde_json::to_string_pretty(tunnels)?.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    /// SEC-085: an error about one of the agent's files says where and what kind of fault, never a
    /// value from the file, however the parser would have quoted it.
    #[test]
    fn a_json_files_error_quotes_nothing_from_it() {
        let error = |text: &str| super::json_error("config.json", &serde_json::from_str::<super::AgentConfig>(text).unwrap_err()).to_string();
        for (text, says) in [
            (r#"{"server":"https://x","agent_id":"a","agent_token":83920174,"base_domain":"t"}"#, "wrong type"),
            (r#"{"server":"https://x","agent_id":"a","agent_token":"tok_83920174","base_domain":"t","connections":"tok_secret2"}"#, "wrong type"),
            (r#"{"server":"https://x","agent_id":"a","agent_token":["83920174"],"base_domain":"t"}"#, "wrong type"),
            (r#"{"server":"https://x","agent_id":"a","agent_token":tok_83920174}"#, "not valid JSON"),
            (r#"{"server":"https://x","agent_id":"a","agent_token":"83920174"#, "ends too early"),
        ] {
            let e = error(text);
            assert!(e.contains(says) && e.contains("config.json") && e.contains("line 1"), "{e}");
            assert!(!e.contains("83920174") && !e.contains("secret2"), "{e}");
        }
        let missing = error(r#"{"server":"https://x","agent_id":"a","base_domain":"t"}"#);
        assert!(missing.contains("`agent_token` is missing"), "{missing}");
    }

    use super::*;

    #[test]
    fn tunnels_json_round_trips_and_reads_older_files() {
        let old = r#"[{"id":"tn_1","name":"a","hostname":"a.t.test","public_url":"https://a.t.test","host":"127.0.0.1","port":8080,"created_at":1}]"#;
        let list: Vec<LocalTunnel> = serde_json::from_str(old).unwrap();
        assert_eq!(list[0].target, Target::Port { host: "127.0.0.1".into(), port: 8080, https: None });
        assert_eq!((list[0].kind, list[0].describe()), (Kind::Http, "http://127.0.0.1:8080".to_string()));
        // Files from the builds that had labels still load.
        let labelled = r#"[{"id":"tn_1","name":"a","hostname":"a.t.test","public_url":"https://a.t.test","host":"127.0.0.1","port":8080,"created_at":1,"visibility":"private","labels":["env:dev"]}]"#;
        let labelled: Vec<LocalTunnel> = serde_json::from_str(labelled).unwrap();
        assert_eq!(labelled[0].visibility, Some(magicpipes_core::proto::Visibility::Private));
        assert!(!labelled[0].up_only && !list[0].up_only, "a file from before says nothing of it");
        // A website reached only through `up` keeps `private`, which every release reads, and says
        // the level beside it.
        let up_only = LocalTunnel { visibility: Some(magicpipes_core::proto::Visibility::Private), up_only: true, ..list[0].clone() };
        let json = serde_json::to_value(&up_only).unwrap();
        assert_eq!((json["visibility"].as_str(), json["up_only"].as_bool()), (Some("private"), Some(true)));
        assert_eq!(serde_json::from_value::<LocalTunnel>(json.clone()).unwrap(), up_only);
        assert!(serde_json::to_value(&list[0]).unwrap().get("up_only").is_none(), "left out when not");
        // As an older release reads it: a struct without the field ignores it.
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct Before {
            id: String,
            visibility: Option<magicpipes_core::proto::Visibility>,
        }
        let before: Before = serde_json::from_value(json).unwrap();
        assert_eq!(before.visibility, Some(magicpipes_core::proto::Visibility::Private));

        let t = LocalTunnel { target: Target::Static { serve: "/srv/site".into(), list: false, site: false }, ..list[0].clone() };
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!((json["serve"].as_str(), json["list"].as_bool(), json.get("port")), (Some("/srv/site"), Some(false), None));
        assert_eq!(serde_json::from_value::<LocalTunnel>(json).unwrap(), t);
        assert_eq!(t.describe(), "static:/srv/site");

        let shell = Target::Shell { shell: vec!["htop".into()], cwd: "/home/u".into(), writable: true, key: Some("k1".into()), max_clients: 5 };
        let t = LocalTunnel { target: shell, ..list[0].clone() };
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!(json["shell"][0], "htop");
        assert_eq!(serde_json::from_value::<LocalTunnel>(json).unwrap(), t);
        assert_eq!(t.describe(), "shell:htop (read-write)");
        let secret = Target::Shell { shell: vec!["/usr/bin/psql".into(), "postgres://u:pw@db".into()], cwd: "/".into(), writable: false, key: None, max_clients: 1 };
        assert_eq!(secret.server_description(Kind::Http), "shell:psql (read-only)");
        let site = Target::Static { serve: "/home/alice/site".into(), list: true, site: false };
        assert_eq!(site.server_description(Kind::Http), "static:site");
        assert_eq!(t.target.share_url("https://a.t.test"), "https://a.t.test/#k=k1");

        let udp = LocalTunnel {
            target: Target::Port { host: "::1".into(), port: 53, https: None },
            kind: Kind::Udp,
            public_port: Some(65501),
            allow: vec!["10.0.0.0/8".into()],
            ..list[0].clone()
        };
        let json = serde_json::to_value(&udp).unwrap();
        assert_eq!((json["kind"].as_str(), json["public_port"].as_u64()), (Some("udp"), Some(65501)));
        assert_eq!(serde_json::from_value::<LocalTunnel>(json).unwrap(), udp);
        assert_eq!(udp.describe(), "udp://[::1]:53");
        assert!(serde_json::to_value(&list[0]).unwrap().get("kind").is_none(), "HTTP tunnels keep the old file format");
        assert!(serde_json::to_value(&list[0]).unwrap().get("https").is_none(), "and plain ones say nothing of HTTPS");

        // An app that speaks HTTPS, with the certificate it showed.
        let https = LocalTunnel { target: Target::Port { host: "127.0.0.1".into(), port: 8006, https: Some("AB:CD".into()) }, ..list[0].clone() };
        let json = serde_json::to_value(&https).unwrap();
        assert_eq!((json["port"].as_u64(), json["https"].as_str()), (Some(8006), Some("AB:CD")));
        assert_eq!(serde_json::from_value::<LocalTunnel>(json).unwrap(), https);
        assert_eq!((https.describe(), https.server_description()), ("https://127.0.0.1:8006".to_string(), "https://127.0.0.1:8006".to_string()));
        assert!(https.target.same_destination(&Target::Port { host: "127.0.0.1".into(), port: 8006, https: None }), "adding it again changes how, not where");
    }

    /// A file from before `--site`: its tunnel goes on working the way it did. New ones say.
    #[test]
    fn a_socket_target_is_kept_and_described() {
        let t = Target::Unix { unix: "/home/alice/app/run.sock".into() };
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, r#"{"unix":"/home/alice/app/run.sock"}"#);
        assert_eq!(serde_json::from_str::<Target>(&json).unwrap(), t);
        assert_eq!(t.describe(Kind::Http), "unix:/home/alice/app/run.sock");
        assert_eq!(t.describe(Kind::Tcp), "unix:/home/alice/app/run.sock");
        assert_eq!(t.server_description(Kind::Http), "unix:run.sock", "the server has no need for the path, which names the user");
        assert_eq!(t.share_url("https://a.t.test"), "https://a.t.test");
        assert!(t.same_destination(&Target::Unix { unix: "/home/alice/app/run.sock".into() }));
        assert!(!t.same_destination(&Target::Unix { unix: "/home/alice/other.sock".into() }));
        assert!(!t.same_destination(&Target::Port { host: "127.0.0.1".into(), port: 80, https: None }));

        // A whole tunnel, as tunnels.json holds it, next to ones of other kinds.
        let text = r#"[{"id":"tn_1","name":"a","hostname":"a.t.test","public_url":"https://a.t.test","unix":"/run/a.sock","created_at":1},
                       {"id":"tn_2","name":"b","hostname":"b.t.test","public_url":"https://b.t.test","host":"127.0.0.1","port":8080,"created_at":1}]"#;
        let list: Vec<LocalTunnel> = serde_json::from_str(text).unwrap();
        assert_eq!(list[0].target, Target::Unix { unix: "/run/a.sock".into() });
        assert_eq!(list[1].target, Target::Port { host: "127.0.0.1".into(), port: 8080, https: None });
        let again: Vec<LocalTunnel> = serde_json::from_str(&serde_json::to_string(&list).unwrap()).unwrap();
        assert_eq!(again[0].target, list[0].target);
    }

    /// A page the agent serves for a machine (`--ssh --web`): kept with the machine's host key, and
    /// never read as the plain port it also names.
    #[test]
    fn a_page_for_a_machine_is_kept_with_its_host_key() {
        let t = Target::Web { web: WebApp::Ssh, host: "127.0.0.1".into(), port: 22, host_key: Some("SHA256:abc".into()) };
        let json = serde_json::to_string(&t).unwrap();
        assert_eq!(json, r#"{"web":"ssh","host":"127.0.0.1","port":22,"host_key":"SHA256:abc"}"#);
        assert_eq!(serde_json::from_str::<Target>(&json).unwrap(), t);
        assert_eq!(t.describe(Kind::Http), "terminal:ssh://127.0.0.1:22");
        assert_eq!(t.server_description(Kind::Http), "terminal:ssh://127.0.0.1:22");
        assert_eq!(t.share_url("https://box.t.test"), "https://box.t.test");
        let v6 = Target::Web { web: WebApp::Ssh, host: "::1".into(), port: 2222, host_key: None };
        assert_eq!(v6.describe(Kind::Http), "terminal:ssh://[::1]:2222");
        assert_eq!(serde_json::to_string(&v6).unwrap(), r#"{"web":"ssh","host":"::1","port":2222}"#);
        // The same machine with another key is the same destination (a re-add keeps the tunnel);
        // the machine's port as a plain web app is not.
        assert!(t.same_destination(&Target::Web { web: WebApp::Ssh, host: "127.0.0.1".into(), port: 22, host_key: None }));
        assert!(!t.same_destination(&Target::Web { web: WebApp::Ssh, host: "127.0.0.1".into(), port: 2222, host_key: None }));
        assert!(!t.same_destination(&Target::Port { host: "127.0.0.1".into(), port: 22, https: None }));
        // A plain port, as every older file has it, is still a plain port. A page this build doesn't
        // know reads as one too (the format's fallback, and what an older agent makes of this one):
        // a web app at a port that speaks no HTTP, which answers nobody anything.
        assert_eq!(serde_json::from_str::<Target>(r#"{"host":"127.0.0.1","port":22}"#).unwrap(), Target::Port { host: "127.0.0.1".into(), port: 22, https: None });
        let unknown = serde_json::from_str::<Target>(r#"{"web":"telnet","host":"127.0.0.1","port":23}"#);
        assert!(matches!(unknown, Ok(Target::Port { .. })), "{unknown:?}");

        // A whole tunnel, as tunnels.json holds it.
        let text = r#"[{"id":"tn_1","name":"box","hostname":"box.t.test","public_url":"https://box.t.test","web":"ssh","host":"127.0.0.1","port":22,"host_key":"SHA256:abc","created_at":1}]"#;
        let list: Vec<LocalTunnel> = serde_json::from_str(text).unwrap();
        assert_eq!((list[0].target.clone(), list[0].kind), (t, Kind::Http));
        let again: Vec<LocalTunnel> = serde_json::from_str(&serde_json::to_string(&list).unwrap()).unwrap();
        assert_eq!(again, list);
    }

    #[test]
    fn older_sites_keep_their_scripts() {
        let old: Target = serde_json::from_str(r#"{"serve":"/srv/site","list":true}"#).unwrap();
        assert_eq!(old, Target::Static { serve: "/srv/site".into(), list: true, site: true });
        let new = Target::Static { serve: "/srv/site".into(), list: true, site: false };
        assert_eq!(serde_json::from_str::<Target>(&serde_json::to_string(&new).unwrap()).unwrap(), new);
    }

    #[test]
    fn command_lines_quote_where_needed() {
        let argv: Vec<String> = ["tail", "-f", "my log.txt", "it's"].map(String::from).to_vec();
        assert_eq!(command_line(&argv), r"tail -f 'my log.txt' 'it'\''s'");
    }

    /// D3 of docs/test-plans/private-machines.md: `tunnels.json` as 0.5.0 wrote it for a protected
    /// SSH machine and protected desktops, with no `up_only` in it. It loads, each is still
    /// protected, and it is written back as it was read: nothing marks them private.
    #[test]
    fn d3_machines_in_a_file_from_before_are_still_protected() {
        use magicpipes_core::level::Level;
        use magicpipes_core::proto::Visibility;
        let before = r#"[
  {"id":"tn_s","name":"box","hostname":"box.t.test","public_url":"ssh -J gw.t.test:2222 box","host":"127.0.0.1","port":22,"created_at":1767225600,"kind":"ssh","visibility":"private","tags":["team:a","u:alice"],"access":["team:a","u:alice"],"owner_tag":"u:alice"},
  {"id":"tn_r","name":"pc","hostname":"pc.t.test","public_url":"https://mp.t.test/desktop/pc","host":"127.0.0.1","port":3389,"created_at":1767225601,"kind":"rdp","visibility":"private","tags":["u:alice"],"access":["u:alice"],"owner_tag":"u:alice"},
  {"id":"tn_v","name":"pi","hostname":"pi.t.test","public_url":"https://mp.t.test/desktop/pi","host":"192.168.1.20","port":5900,"created_at":1767225602,"kind":"vnc","visibility":"private","tags":["u:alice"],"access":["u:alice"],"owner_tag":"u:alice"}
]"#;
        let list: Vec<LocalTunnel> = serde_json::from_str(before).unwrap();
        assert_eq!(list.iter().map(|t| (t.name.as_str(), t.kind)).collect::<Vec<_>>(), [("box", Kind::Ssh), ("pc", Kind::Rdp), ("pi", Kind::Vnc)]);
        for t in &list {
            assert_eq!((t.visibility, t.up_only, t.custom_hostname), (Some(Visibility::Private), false, false), "{}", t.name);
            assert_eq!(t.level(), Some(Level::Protected), "{} is still protected", t.name);
            let json = serde_json::to_value(t).unwrap();
            assert_eq!((json["visibility"].as_str(), json.get("up_only")), (Some("private"), None), "{}: written back unmarked", t.name);
        }
        assert_eq!(list[0].target, Target::Port { host: "127.0.0.1".into(), port: 22, https: None });
        assert_eq!(serde_json::to_value(&list).unwrap(), serde_json::from_str::<serde_json::Value>(before).unwrap(), "the file is written back as it was read");
        // What tells a private one from these is the mark alone, which that file never has.
        for t in &list {
            let marked = LocalTunnel { up_only: true, ..t.clone() };
            assert_eq!((marked.level(), marked.visibility), (Some(Level::Private), Some(Visibility::Private)), "{}", t.name);
            assert_eq!(serde_json::to_value(&marked).unwrap()["up_only"], true);
        }
    }

    /// Test plan `agent-served-terminal.md`, F1 (and the file D3 starts from): a `tunnels.json`
    /// with a terminal page among tunnels of every older shape. Each loads as it was written, and
    /// the file written back says the same; the page keeps its host key, and one whose host key
    /// was taken out by hand is still a page, with none.
    #[test]
    fn a_file_with_a_terminal_page_loads_as_written_beside_older_tunnels() {
        let text = r#"[
            {"id":"tn_1","name":"a","hostname":"a.t.test","public_url":"https://a.t.test","host":"127.0.0.1","port":8080,"created_at":1},
            {"id":"tn_2","name":"box","hostname":"box.t.test","public_url":"https://box.t.test","web":"ssh","host":"127.0.0.1","port":22,"host_key":"SHA256:abc","created_at":2,"visibility":"private","tags":["team:dev"]},
            {"id":"tn_3","name":"sshd","hostname":"sshd.t.test","public_url":"ssh -J gw sshd","host":"127.0.0.1","port":22,"created_at":3,"kind":"ssh","visibility":"private"},
            {"id":"tn_4","name":"files","hostname":"files.t.test","public_url":"https://files.t.test","serve":"/srv/site","list":true,"created_at":4},
            {"id":"tn_5","name":"top","hostname":"top.t.test","public_url":"https://top.t.test","shell":["htop"],"cwd":"/home/u","writable":false,"max_clients":5,"created_at":5},
            {"id":"tn_6","name":"db","hostname":"db.t.test","public_url":"tcp://db.t.test:20001","host":"127.0.0.1","port":5432,"created_at":6,"kind":"tcp","public_port":20001},
            {"id":"tn_7","name":"vault","hostname":"vault.t.test","public_url":"https://vault.t.test","web":"ssh","host":"10.0.0.5","port":2222,"created_at":7,"visibility":"private","up_only":true}
        ]"#;
        let list: Vec<LocalTunnel> = serde_json::from_str(text).unwrap();
        let targets: Vec<(Kind, String)> = list.iter().map(|t| (t.kind, t.describe())).collect();
        let want = [
            (Kind::Http, "http://127.0.0.1:8080"),
            (Kind::Http, "terminal:ssh://127.0.0.1:22"),
            (Kind::Ssh, "ssh://127.0.0.1:22"),
            (Kind::Http, "static:/srv/site"),
            (Kind::Http, "shell:htop (read-only)"),
            (Kind::Tcp, "tcp://127.0.0.1:5432"),
            (Kind::Http, "terminal:ssh://10.0.0.5:2222"),
        ];
        assert_eq!(targets, want.map(|(kind, target)| (kind, target.to_string())));
        assert_eq!(list[1].target, Target::Web { web: WebApp::Ssh, host: "127.0.0.1".into(), port: 22, host_key: Some("SHA256:abc".into()) });
        // The same machine's port without `web` is its plain SSH tunnel, as before.
        assert_eq!(list[2].target, Target::Port { host: "127.0.0.1".into(), port: 22, https: None });
        // No host key in the file: a page still, never the plain port, and with none to hold the
        // machine to (which a session refuses: `agent::web::ssh`).
        assert_eq!(list[6].target, Target::Web { web: WebApp::Ssh, host: "10.0.0.5".into(), port: 2222, host_key: None });
        assert!(list[6].up_only && !list[1].up_only);
        // Written back, the pages and the ports beside them are as they were, value for value (a
        // site gains the setting it had no word for), and it loads as the same list.
        let (written, was) = (serde_json::to_value(&list).unwrap(), serde_json::from_str::<serde_json::Value>(text).unwrap());
        for same in [0, 1, 2, 5, 6] {
            assert_eq!(written[same], was[same]);
        }
        assert_eq!(serde_json::from_value::<Vec<LocalTunnel>>(written).unwrap(), list);
    }

    /// E1 of docs/test-plans/agent-served-vnc.md: `tunnels.json` with a desktop page in it
    /// (`add 5900 --vnc --web`). It loads as written and is written back the same; it says it is a
    /// desktop for `vnc://host:port`; adding it again for the same machine is the same destination;
    /// the same port as a plain web app, or as an SSH terminal page, is not.
    #[test]
    fn e1_a_desktop_page_is_kept_as_written_and_is_no_other_page_at_that_port() {
        let text = r#"[{"id":"tn_1","name":"pi","hostname":"pi.t.test","public_url":"https://pi.t.test","web":"vnc","host":"192.168.1.20","port":5900,"created_at":1,"visibility":"private","tags":["u:alice"],"access":["u:alice"],"owner_tag":"u:alice"}]"#;
        let list: Vec<LocalTunnel> = serde_json::from_str(text).unwrap();
        let desk = Target::Web { web: WebApp::Vnc, host: "192.168.1.20".into(), port: 5900, host_key: None };
        assert_eq!((list[0].target.clone(), list[0].kind), (desk.clone(), Kind::Http), "a desktop page, which is a website");
        assert_eq!((list[0].visibility, list[0].up_only), (Some(magicpipes_core::proto::Visibility::Private), false));
        assert_eq!(list[0].level(), Some(magicpipes_core::level::Level::Protected));
        // Written back as it was read, and read again as the same tunnel.
        assert_eq!(serde_json::to_value(&list).unwrap(), serde_json::from_str::<serde_json::Value>(text).unwrap());
        let again: Vec<LocalTunnel> = serde_json::from_str(&serde_json::to_string(&list).unwrap()).unwrap();
        assert_eq!(again, list);
        // The target alone, and what it says it is. No host key: a VNC server has none.
        assert_eq!(serde_json::to_string(&desk).unwrap(), r#"{"web":"vnc","host":"192.168.1.20","port":5900}"#);
        assert_eq!(serde_json::from_str::<Target>(r#"{"web":"vnc","host":"192.168.1.20","port":5900}"#).unwrap(), desk);
        assert_eq!(list[0].describe(), "desktop:vnc://192.168.1.20:5900");
        assert_eq!(desk.describe(Kind::Http), "desktop:vnc://192.168.1.20:5900");
        assert_eq!(desk.server_description(Kind::Http), "desktop:vnc://192.168.1.20:5900");
        let v6 = Target::Web { web: WebApp::Vnc, host: "::1".into(), port: 5901, host_key: None };
        assert_eq!(v6.describe(Kind::Http), "desktop:vnc://[::1]:5901");
        assert_eq!(desk.share_url("https://pi.t.test"), "https://pi.t.test");

        // Added again for the same machine: the same destination, so the tunnel is kept.
        assert!(desk.same_destination(&Target::Web { web: WebApp::Vnc, host: "192.168.1.20".into(), port: 5900, host_key: None }));
        assert!(desk.same_destination(&list[0].target) && list[0].target.same_destination(&desk));
        // Another machine or another port is another destination.
        assert!(!desk.same_destination(&Target::Web { web: WebApp::Vnc, host: "192.168.1.21".into(), port: 5900, host_key: None }));
        assert!(!desk.same_destination(&Target::Web { web: WebApp::Vnc, host: "192.168.1.20".into(), port: 5901, host_key: None }));
        // The same port as a plain web app, or as an SSH terminal page, is not the same, either way
        // round and whatever else they carry.
        let others = [
            Target::Port { host: "192.168.1.20".into(), port: 5900, https: None },
            Target::Port { host: "192.168.1.20".into(), port: 5900, https: Some("AB:CD".into()) },
            Target::Web { web: WebApp::Ssh, host: "192.168.1.20".into(), port: 5900, host_key: None },
            Target::Web { web: WebApp::Ssh, host: "192.168.1.20".into(), port: 5900, host_key: Some("SHA256:abc".into()) },
        ];
        for other in &others {
            assert!(!desk.same_destination(other) && !other.same_destination(&desk), "{other:?}");
            assert_ne!(&desk, other);
        }
        // And each of them, in the file, is read as what it is: never as this page, nor this page as one.
        let plain: Target = serde_json::from_str(r#"{"host":"192.168.1.20","port":5900}"#).unwrap();
        let terminal: Target = serde_json::from_str(r#"{"web":"ssh","host":"192.168.1.20","port":5900}"#).unwrap();
        assert_eq!((plain, terminal), (others[0].clone(), others[2].clone()));
        // A plain `--vnc` tunnel to the same VNC server is a tunnel of another kind at a plain port.
        let server_page = r#"{"id":"tn_v","name":"pi","hostname":"pi.t.test","public_url":"https://mp.t.test/desktop/pi","host":"192.168.1.20","port":5900,"created_at":1,"kind":"vnc"}"#;
        let server_page: LocalTunnel = serde_json::from_str(server_page).unwrap();
        assert_eq!((server_page.kind, server_page.target.clone()), (Kind::Vnc, others[0].clone()));
        assert!(!server_page.target.same_destination(&desk));
    }
}
