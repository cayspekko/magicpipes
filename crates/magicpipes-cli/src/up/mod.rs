//! `magicpipes up` and `magicpipes down`: the apps you may open on this computer, at addresses and
//! names of their own, through the server, as yourself (docs/PRIVATE-CLIENT.md, phases 15a to 15c).
//!
//! What there is to reach is the server's to say: its Apps list, read with the person's connect
//! pass ([`list`]), gives each app's name, kind and usual port and the domain the names are under.
//! Names typed on the command line only narrow it. Each app gets an address of its own in
//! `127.77.0.0/16`, kept between runs ([`book`]), and a listener there served as every private app
//! is (`connect::serve_tcp`, `connect::serve_udp`): a connection through the server per local
//! connection, all apps sharing the 64 the server allows a person. With administrator rights,
//! which only the [`helper`] holds, an app is also at its usual port (22, 3389, 5432) and has a name
//! under the domain, in a marked block of the hosts file ([`hosts`]). Without them (`--no-admin`),
//! each app is at a port of its own above 1024, on its address where the system allows that
//! (Linux) and on `127.0.0.1` where it doesn't (macOS).
//!
//! Names lead to this server only under a domain the person approved for it: the first `up` that
//! makes names shows the server's domain and asks (or takes `--domain` as a script's answer), the
//! answer is kept per server, and a server that later says another is refused until approved again.
//!
//! The agent does the reaching ([`reach`]), as one of its two roles, and keeps the list current:
//! the command makes sure an agent runs (on a machine not enrolled too), signs in, asks about the
//! domain, starts the helper through `sudo` when the agent asks for it and hands the agent its
//! socket, then stays attached, printing what changes and signing in again when the sign-in ends,
//! until stopped. The agent goes down when the command's connection closes, however it ends.

mod book;
mod helper;
mod hosts;
mod list;
mod reach;
mod rules;

pub use reach::{FD_PREFIX, MAX_CARRIED, Reach};

use std::io::{BufRead, IsTerminal, Read};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::time::Duration;

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::Kind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};

use self::book::{Book, Spot};
use self::helper::Helper;
use self::rules::{Protocol, Redirect};
use crate::connect::{self, Link, LinkOptions};
use crate::ipc::{self, ErrorInfo, IpcEvent, IpcRequest, UpRequest};
use crate::platform::{self, access};
use crate::{client, shown, state};

/// How long the command waits for the agent to go down once asked, before it stops waiting.
const DOWN_WAIT: Duration = Duration::from_secs(60);
/// How long the command tries to attach again to a new agent that took over.
const REJOIN_WAIT: Duration = Duration::from_secs(8);
/// The most of an answer to the domain question that is read.
const MAX_ANSWER: u64 = 256;

pub struct Options {
    pub names: Vec<String>,
    pub server: Option<String>,
    pub ca_cert: Option<PathBuf>,
    pub no_browser: bool,
    pub api_token: Option<String>,
    pub json: bool,
    pub quiet: bool,
    pub domain: Option<String>,
    pub no_admin: bool,
    pub no_names: bool,
    pub detach: bool,
}

enum Listener {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl Listener {
    async fn bind(addr: SocketAddrV4, protocol: Protocol) -> std::io::Result<Self> {
        Ok(match protocol {
            Protocol::Tcp => Listener::Tcp(TcpListener::bind(addr).await?),
            Protocol::Udp => Listener::Udp(UdpSocket::bind(addr).await?),
        })
    }

    /// From a socket the helper opened, or the agent before this one handed on.
    fn from_fd(fd: std::os::fd::OwnedFd, protocol: Protocol) -> std::io::Result<Self> {
        Ok(match protocol {
            Protocol::Tcp => Listener::Tcp(access::tcp_listener_from(fd)?),
            Protocol::Udp => Listener::Udp(access::udp_socket_from(fd)?),
        })
    }

    /// Another descriptor for it, to hand to a new agent taking over.
    fn handed(&self) -> std::io::Result<std::os::fd::OwnedFd> {
        match self {
            Listener::Tcp(l) => l.as_fd().try_clone_to_owned(),
            Listener::Udp(u) => u.as_fd().try_clone_to_owned(),
        }
    }
}

/// One app, as reached.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct App {
    label: String,
    /// Its title in Apps, when it has one other than its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    kind: Kind,
    online: bool,
    protocol: Protocol,
    spot: Spot,
    /// Where it's reached now.
    address: Ipv4Addr,
    port: u16,
    /// The port the server says a client gives it (none for a Unix socket).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    usual: Option<u16>,
    /// Its name, once written to the hosts file.
    hostname: Option<String>,
    /// Its redirect, on Linux with administrator rights.
    redirect: Option<Redirect>,
    /// Whether the helper added its address (macOS).
    added: bool,
    /// Whether it's at its address and usual port as planned, so a name may lead there.
    nameable: bool,
}

impl App {
    fn json(&self) -> Value {
        let mut v = json!({ "name": self.label, "kind": self.kind, "address": self.address.to_string(), "port": self.port, "online": self.online });
        if let Some(h) = &self.hostname {
            v["hostname"] = json!(h);
        }
        if let Some(t) = &self.title {
            v["title"] = json!(t);
        }
        v
    }

    /// Where to point a client: its name, or its address, and its port.
    fn at(&self) -> String {
        format!("{}:{}", self.hostname.as_deref().map_or_else(|| self.address.to_string(), str::to_string), self.port)
    }
}

fn config(e: impl std::fmt::Display) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::ConfigError, e.to_string())
}

/// Whether `port` is free for TCP and UDP on `127.0.0.1` now.
fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
}

/// Why `up` ended before the apps were up, which may be tried again once, or after.
enum Failed {
    Before(ErrorInfo),
    After(ErrorInfo),
}

pub async fn run(o: Options) -> Result<(), ErrorInfo> {
    let typed = list::typed(&o.names)?;
    let flag = o.domain.as_deref().map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
    if let Some(d) = flag.as_deref().filter(|d| !rules::valid_domain(d)) {
        return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("--domain {} isn't a domain names can be made under", shown(d))));
    }
    if o.detach && !o.no_admin {
        return Err(ErrorInfo::new(
            ErrorCode::InvalidRequest,
            "--detach works only with --no-admin for now: use --no-admin, or leave out --detach and press Ctrl+C to disconnect",
        ));
    }
    // 1. An agent, as `add` starts one, on a machine not enrolled too; one that can reach apps.
    client::ensure_agent_for(false).await?;
    client::require_agent(ipc::UP_VERSION, "reach apps").await?;
    // 2. Signing in happens here, where there is a terminal and a browser: the agent never asks,
    //    and uses the pass kept in connect.json.
    let ca_pem = connect::read_ca(o.ca_cert.as_deref())?;
    let options = LinkOptions {
        server: o.server.as_deref(),
        ca_pem: ca_pem.clone(),
        api_token: o.api_token.as_deref(),
        no_browser: o.no_browser,
        quiet: o.quiet,
        command: "up",
        interactive: true,
    };
    let link = Link::new(&options)?;
    // What there is to reach, and under which domain: an older server, a name it doesn't list or
    // a domain not approved ends it here, before anyone is asked for a password.
    let listed = list::parse(&link.apps(list::MAX_LIST_BYTES).await?, link.server())?;
    list::narrow(&listed, &typed, true)?;
    if let Some(f) = flag.as_deref().filter(|f| *f != listed.domain) {
        return Err(ErrorInfo::new(ErrorCode::DomainNotApproved, format!("the server says its apps' names are under {}, not {f}; nothing was changed", listed.domain)));
    }
    let domain = match !o.no_admin && !o.no_names {
        true => Some(approve(link.server(), &listed.domain, flag.is_some()).await?),
        false => None,
    };
    let request = UpRequest {
        names: o.names.clone(),
        server: Some(link.server().to_string()),
        ca_pem,
        api_token: o.api_token.clone(),
        domain,
        helper: !o.no_admin,
        no_names: o.no_names,
        detach: o.detach,
        rejoin: false,
    };
    let mut again = true;
    loop {
        // An agent with nothing to do may have stopped while this signed in (on a machine not
        // enrolled, it does after a few seconds).
        client::ensure_agent_for(false).await?;
        match go_up(&o, &request, &link).await {
            Ok(()) => return Ok(()),
            // The server no longer takes the pass the agent read: once more, signed in again.
            Err(Failed::Before(e)) if again && e.is(ErrorCode::Unauthenticated) && o.api_token.is_none() => {
                again = false;
                link.sign_in_again().await?;
            }
            // It stopped just as this connected.
            Err(Failed::Before(e)) if again && e.is(ErrorCode::AgentUnavailable) => again = false,
            Err(Failed::Before(e) | Failed::After(e)) => return Err(e),
        }
    }
}

/// The domain the person approves for the server's names: `--domain` (`given`, already compared),
/// the one approved before, or the answer to a question asked here. Kept by the agent once up.
async fn approve(server: &str, domain: &str, given: bool) -> Result<String, ErrorInfo> {
    let server = server.to_string();
    let kept = match given {
        true => None,
        false => tokio::task::spawn_blocking(move || Book::load().servers.remove(&server).and_then(|s| s.domain)).await.ok().flatten(),
    };
    let ask = match approval(domain, given, kept.as_deref(), std::io::stdin().is_terminal()) {
        Approval::Approved => return Ok(domain.to_string()),
        Approval::Refused(e) => return Err(e),
        Approval::Ask(question) => question,
    };
    eprint!("{}", shown(&ask));
    let answer = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        let _ = std::io::stdin().lock().take(MAX_ANSWER).read_line(&mut line);
        line
    })
    .await
    .unwrap_or_default();
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(domain.to_string()),
        _ => Err(not_approved(domain, kept.as_deref())),
    }
}

/// What approving the server's `domain` comes to, before anyone is asked.
#[derive(Debug)]
enum Approval {
    Approved,
    /// The question to ask at the terminal.
    Ask(String),
    Refused(ErrorInfo),
}

/// `--domain` naming the server's domain (`given`) is the person's approval, the only one that
/// changes what's kept; the domain kept for the server is approved already; anything else is asked
/// at a terminal and refused without one.
fn approval(domain: &str, given: bool, kept: Option<&str>, terminal: bool) -> Approval {
    if given || kept == Some(domain) {
        return Approval::Approved;
    }
    if !terminal {
        return Approval::Refused(not_approved(domain, kept));
    }
    let before = kept.map(|k| format!("This server's names were under {k}; it now says {domain}. ")).unwrap_or_default();
    Approval::Ask(format!("{before}Names under {domain} will lead to this server's apps on this computer. Continue? [y/N] "))
}

fn not_approved(domain: &str, kept: Option<&str>) -> ErrorInfo {
    let before = kept.map(|k| format!("This server's names were under {k}; it now says {domain}. ")).unwrap_or_default();
    ErrorInfo::new(
        ErrorCode::DomainNotApproved,
        format!("{before}Names under {domain} weren't approved for this computer. To approve them, run magicpipes up --domain {domain}; to go without names, --no-names."),
    )
}

fn notice(o: &Options, text: &str) {
    if !o.quiet {
        eprintln!("{}", shown(text));
    }
}

fn unavailable(e: impl std::fmt::Display) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::AgentUnavailable, format!("talking to the agent: {e}"))
}

fn odd() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::AgentProtocol, "the agent answered `up` in a way this command doesn't know")
}

/// 3 and 4: asks the agent to go up, starting the helper when it asks; then 5: prints where the
/// apps are and stays attached until stopped.
async fn go_up(o: &Options, request: &UpRequest, link: &Link) -> Result<(), Failed> {
    let stream = client::connect().await.ok_or_else(|| Failed::Before(ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent stopped")))?;
    let (r, mut w) = stream.into_split();
    ipc::write_line(&mut w, &IpcRequest::Up(Box::new(request.clone()))).await.map_err(|e| Failed::Before(unavailable(e)))?;
    let mut reader = BufReader::new(r);
    let mut sudo = None;
    let result = async {
        let mut line = Vec::new();
        let data = loop {
            match ipc::read_event(&mut reader, &mut line).await.map_err(Failed::Before)? {
                Some(IpcEvent::Helper { domain }) => {
                    if !request.helper || sudo.is_some() || domain.as_deref().is_some_and(|d| !rules::valid_domain(d)) {
                        return Err(Failed::Before(odd()));
                    }
                    let h = Helper::start(if request.no_names { None } else { domain.as_deref() }).await.map_err(Failed::Before)?;
                    let fd = h.socket().map_err(|e| Failed::Before(unavailable(e)))?;
                    send_fd(&w, fd).await.map_err(|e| Failed::Before(unavailable(e)))?;
                    // Its own copy closed: from now on the agent's is the only one.
                    sudo = Some(h.into_child());
                }
                Some(IpcEvent::Notice { text, .. }) => notice(o, &text),
                Some(IpcEvent::Up { data }) => break data,
                Some(IpcEvent::Error(e)) => return Err(Failed::Before(e)),
                Some(_) => return Err(Failed::Before(odd())),
                None => return Err(Failed::Before(ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent closed the connection before the apps were up"))),
            }
        };
        print_list(o, &data);
        if request.detach {
            // Up until `magicpipes down`: the agent says so, and this returns.
            loop {
                match ipc::read_event(&mut reader, &mut line).await.map_err(Failed::After)? {
                    Some(IpcEvent::Notice { text, .. }) => notice(o, &text),
                    Some(IpcEvent::Ok { .. }) => return Ok(()),
                    Some(IpcEvent::Error(e)) => return Err(Failed::After(e)),
                    _ => return Err(Failed::After(odd())),
                }
            }
        }
        attached(o, link, reader, w).await.map_err(Failed::After)
    }
    .await;
    helper::wait_for(sudo.flatten()).await;
    result
}

/// Sends the helper's socket: one byte, with the descriptor alongside it (`SCM_RIGHTS`).
async fn send_fd(w: &tokio::net::unix::OwnedWriteHalf, fd: std::os::fd::OwnedFd) -> std::io::Result<()> {
    let stream: &tokio::net::UnixStream = w.as_ref();
    loop {
        stream.writable().await?;
        match stream.try_io(tokio::io::Interest::WRITABLE, || access::send_fd_on(stream.as_fd(), b"h", fd.as_fd())) {
            Ok(1) => return Ok(()),
            Ok(_) => return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "the socket took nothing")),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
}

fn print_list(o: &Options, data: &Value) {
    if o.json {
        // One line, so a script can read it and carry on while this keeps running.
        println!("{data}");
        return;
    }
    let apps = data["apps"].as_array().cloned().unwrap_or_default();
    let count = if apps.len() == 1 { "1 app".to_string() } else { format!("{} apps", apps.len()) };
    let whom = data["as"].as_str().map_or_else(|| "you".to_string(), |a| shown(a).into_owned());
    println!("Connected to {}, as {whom}. {count}:\n", shown(data["server"].as_str().unwrap_or_default()));
    for line in crate::app_lines(&apps) {
        println!("{line}");
    }
    if o.detach {
        println!("\nRun magicpipes down to disconnect.");
    } else {
        println!("\nPress Ctrl+C to disconnect.");
    }
}

/// Signing in again, while attached.
type SigningIn<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ErrorInfo>> + 'a>>;

/// Attached: prints what the agent says until stopped, or until the agent goes down. A new agent
/// taking over is attached to again. When the sign-in ends, signs in again here, where there is a
/// terminal and a browser, and tells the agent, which reads the new pass.
async fn attached(o: &Options, link: &Link, mut reader: BufReader<tokio::net::unix::OwnedReadHalf>, mut w: tokio::net::unix::OwnedWriteHalf) -> Result<(), ErrorInfo> {
    // Watched once for the whole run, so no signal falls between two turns of the loop.
    let stop = async {
        tokio::select! {
            _ = platform::interrupt() => {}
            _ = platform::terminate() => {}
            _ = access::hangup() => {}
        }
    };
    tokio::pin!(stop);
    let mut line = Vec::new();
    let mut signing: Option<SigningIn<'_>> = None;
    loop {
        let event = tokio::select! {
            _ = &mut stop => return going_down(reader, w).await,
            event = ipc::read_event(&mut reader, &mut line) => event?,
            signed = async { match signing.as_mut() { Some(f) => f.await, None => std::future::pending().await } } => {
                signing = None;
                match signed {
                    Ok(()) => {
                        notice(o, "Signed in again.");
                        let _ = w.write_all(b"refresh\n").await;
                    }
                    Err(e) => notice(o, &format!("Signing in again didn't work ({}); the apps stay, and connections are refused until you sign in.", e.message)),
                }
                continue;
            }
        };
        match event {
            Some(IpcEvent::Notice { text, sign_in }) => {
                notice(o, &text);
                if sign_in && signing.is_none() && o.api_token.is_none() {
                    signing = Some(Box::pin(link.sign_in_again()));
                }
            }
            Some(IpcEvent::Moved) => (reader, w) = rejoin().await?,
            // `magicpipes down`, from elsewhere.
            Some(IpcEvent::Ok { .. }) => return Ok(()),
            Some(IpcEvent::Error(e)) => {
                // Ctrl+C reaches the helper too, and the agent may hear of it first.
                if tokio::time::timeout(Duration::from_millis(300), &mut stop).await.is_ok() {
                    return Ok(());
                }
                return Err(e);
            }
            Some(_) => return Err(odd()),
            // No last line: a new agent may hold the `up`, waiting for this command.
            None => match rejoin_after_eof().await {
                Some(attached) => (reader, w) = attached,
                None => return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent stopped, so the apps are disconnected")),
            },
        }
    }
}

/// How long the command keeps asking an agent that answers but holds no `up` for it yet (one
/// taking over, still setting up) after its agent's connection ended without a word.
const EOF_REJOIN: Duration = Duration::from_secs(2);

/// After the agent's connection ended without a last line: attaches to a new agent that took the
/// `up` over, if one did. With no agent there (it was killed, nothing took over), gives up at once.
async fn rejoin_after_eof() -> Option<(BufReader<tokio::net::unix::OwnedReadHalf>, tokio::net::unix::OwnedWriteHalf)> {
    let deadline = tokio::time::Instant::now() + EOF_REJOIN;
    loop {
        match tokio::time::timeout_at(deadline, rejoin_once()).await {
            Ok(Ok(attached)) => return Some(attached),
            Ok(Err(e)) if e.is(ErrorCode::NotFound) && tokio::time::Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(100)).await,
            _ => return None,
        }
    }
}

/// Stopped: closing this side asks the agent to go down; it says when it has. A helper ended by
/// the same Ctrl+C makes that an error, which is no news here.
async fn going_down(mut reader: BufReader<tokio::net::unix::OwnedReadHalf>, mut w: tokio::net::unix::OwnedWriteHalf) -> Result<(), ErrorInfo> {
    let _ = w.shutdown().await;
    let mut line = Vec::new();
    let answered = tokio::time::timeout(DOWN_WAIT, async {
        while let Ok(Some(event)) = ipc::read_event(&mut reader, &mut line).await {
            if matches!(event, IpcEvent::Ok { .. } | IpcEvent::Error(_)) {
                return;
            }
        }
    })
    .await;
    match answered {
        Ok(()) => Ok(()),
        Err(_) => Err(ErrorInfo::new(
            ErrorCode::AgentUnavailable,
            format!("the agent didn't confirm within {} s that the apps are gone; run magicpipes down", DOWN_WAIT.as_secs()),
        )),
    }
}

/// One attempt at attaching to an agent that took over and waits for this command.
async fn rejoin_once() -> Result<(BufReader<tokio::net::unix::OwnedReadHalf>, tokio::net::unix::OwnedWriteHalf), ErrorInfo> {
    let stream = client::connect().await.ok_or_else(|| ErrorInfo::new(ErrorCode::AgentUnavailable, "no agent took over"))?;
    let (r, mut w) = stream.into_split();
    let request = UpRequest { rejoin: true, ..UpRequest::default() };
    ipc::write_line(&mut w, &IpcRequest::Up(Box::new(request))).await.map_err(unavailable)?;
    let mut reader = BufReader::new(r);
    let mut line = Vec::new();
    loop {
        match ipc::read_event(&mut reader, &mut line).await? {
            Some(IpcEvent::Up { .. }) => return Ok((reader, w)),
            Some(IpcEvent::Notice { .. }) => {}
            Some(IpcEvent::Error(e)) => return Err(e),
            Some(_) => return Err(odd()),
            None => return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, "the new agent closed the connection")),
        }
    }
}

/// Attaches to the new agent that took over, which waits a few seconds for this.
async fn rejoin() -> Result<(BufReader<tokio::net::unix::OwnedReadHalf>, tokio::net::unix::OwnedWriteHalf), ErrorInfo> {
    let deadline = tokio::time::Instant::now() + REJOIN_WAIT;
    loop {
        match rejoin_once().await {
            Ok(attached) => return Ok(attached),
            Err(e) if tokio::time::Instant::now() < deadline && (e.is(ErrorCode::NotFound) || e.is(ErrorCode::AgentUnavailable)) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// What a killed agent may have left: its helper's block in the hosts file, loopback addresses in
/// the range (macOS), or, on Linux, its redirect table, which only root can list, so it's assumed
/// left when the agent that made one didn't go down (`Book::table`).
fn leftovers(table: bool) -> bool {
    let block = access::read_regular(std::path::Path::new(access::HOSTS), hosts::MAX_HOSTS).is_ok_and(|t| hosts::has_block(&t));
    let addresses = access::loopback_addresses().unwrap_or_default().into_iter().any(rules::is_app_address);
    block || addresses || (table && access::nft_path().is_some())
}

/// `magicpipes down`: asks the agent to stop reaching apps, then clears what a killed agent left,
/// holding the agent (or, with none running, its lock) meanwhile so no `up` starts.
pub async fn down(json: bool) -> Result<(), ErrorInfo> {
    state::ensure_home().map_err(config)?;
    let mut stopped = None;
    let mut held = None;
    let mut lock = None;
    match client::request(&IpcRequest::Status, |_, _| {}).await {
        Ok(status) if status["agent"]["ipc_version"].as_u64().unwrap_or(0) >= u64::from(ipc::UP_VERSION) => {
            let stream = client::connect().await.ok_or_else(|| ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent stopped"))?;
            let (r, mut w) = stream.into_split();
            ipc::write_line(&mut w, &IpcRequest::Down { hold: true }).await.map_err(unavailable)?;
            let mut reader = BufReader::new(r);
            let mut line = Vec::new();
            loop {
                match ipc::read_event(&mut reader, &mut line).await? {
                    Some(IpcEvent::Ok { data }) => {
                        stopped = data["stopped"].as_bool().unwrap_or(false).then(|| data["pid"].clone());
                        break;
                    }
                    Some(IpcEvent::Error(e)) => return Err(e),
                    Some(IpcEvent::Step { .. } | IpcEvent::Notice { .. }) => {}
                    Some(_) => return Err(odd()),
                    None => return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent closed the connection")),
                }
            }
            // Open until this is done: the agent takes no `up` meanwhile.
            held = Some((reader, w));
        }
        // An older agent reaches nothing.
        Ok(_) => {}
        Err(e) if e.is(ErrorCode::AgentNotRunning) => {
            // No agent: its lock keeps one from starting, and an `up` with it, while this clears.
            let file = platform::open_lock(&state::lock_path()).map_err(config)?;
            if file.try_lock().is_err() {
                // An agent is starting, perhaps with an `up`: clearing now could take its names.
                return Err(ErrorInfo::new(ErrorCode::Busy, "an agent is starting; nothing was cleared. Run magicpipes down again in a moment"));
            }
            lock = Some(file);
        }
        Err(e) => return Err(e),
    }
    let table = tokio::task::spawn_blocking(|| Book::load().table).await.unwrap_or(true);
    let cleared = if tokio::task::spawn_blocking(move || leftovers(table)).await.unwrap_or(false) {
        Helper::start(None).await?.finish().await;
        let _ = tokio::task::spawn_blocking(|| {
            let mut book = Book::load();
            book.table = false;
            book.save()
        })
        .await;
        true
    } else {
        false
    };
    drop(held);
    drop(lock);
    said(json, stopped, cleared)
}

fn said(json: bool, stopped: Option<Value>, cleared: bool) -> Result<(), ErrorInfo> {
    if json {
        // `pid` is the agent's, which reached the apps.
        println!("{}", json!({ "stopped": stopped.is_some(), "pid": stopped, "cleared": cleared }));
        return Ok(());
    }
    match (stopped.is_some(), cleared) {
        (true, false) => println!("Disconnected: the apps magicpipes up reached are gone, with their names and addresses."),
        (true, true) => println!("Disconnected: the apps magicpipes up reached are gone, and what an earlier one left is cleared."),
        (false, true) => println!("Cleared the names and addresses an earlier magicpipes up left."),
        (false, false) => println!("magicpipes up isn't running, and nothing was left behind."),
    }
    Ok(())
}

/// How long `list` waits for the server's list of apps before showing what it has without it.
const LIST_WAIT: Duration = Duration::from_secs(2);

/// For `list` while not up: what the person may open, as the server lists it for the pass this
/// computer keeps (the enrolled server's, or the only one kept), each app at the name `up` gives it.
/// `None` without a pass that still holds, or a server that can't list apps.
pub async fn may_open() -> Option<Value> {
    let server = tokio::task::spawn_blocking(|| {
        let enrolled = state::AgentConfig::load().ok().flatten().map(|c| c.server);
        let passes = state::ConnectPasses::load().passes;
        enrolled.or_else(|| (passes.len() == 1).then(|| passes.into_keys().next()).flatten())
    })
    .await
    .ok()
    .flatten()?;
    let options = LinkOptions { server: Some(&server), ca_pem: None, api_token: None, no_browser: true, quiet: true, command: "up", interactive: false };
    let link = Link::new(&options).ok()?;
    let v = tokio::time::timeout(LIST_WAIT, link.apps(list::MAX_LIST_BYTES)).await.ok()?.ok()?;
    let listed = list::parse(&v, link.server()).ok()?;
    let apps: Vec<Value> = listed
        .apps
        .iter()
        .map(|a| {
            let mut v = json!({ "name": a.name, "kind": a.kind, "hostname": format!("{}.{}", a.name, listed.domain), "online": a.online });
            if let Some(p) = a.port {
                v["port"] = json!(p);
            }
            if let Some(t) = &a.title {
                v["title"] = json!(t);
            }
            v
        })
        .collect();
    let mut out = json!({ "server": link.server(), "domain": listed.domain, "apps": apps });
    if let Some(a) = &listed.as_whom {
        out["as"] = json!(a);
    }
    Some(out)
}

/// `magicpipes up-helper`, the hidden command `up` runs through `sudo`.
pub fn helper_main(domain: Option<String>) -> std::process::ExitCode {
    helper::main(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The control the names rest on: nothing the server says becomes a name without the person's
    /// yes. Approved only by `--domain` naming the server's domain or by what's kept for it; asked
    /// at a terminal, refused without one; a domain that changed says what it was.
    #[test]
    fn a_domain_is_approved_only_by_the_person() {
        assert!(matches!(approval("t.test", false, Some("t.test"), false), Approval::Approved), "kept for the server");
        assert!(matches!(approval("evil.example", true, Some("t.test"), false), Approval::Approved), "--domain naming it: the person's approval");
        match approval("t.test", false, None, false) {
            Approval::Refused(e) => assert!(e.is(ErrorCode::DomainNotApproved) && e.message.contains("--domain t.test"), "{e:?}"),
            other => panic!("nothing kept, no terminal: {other:?}"),
        }
        match approval("evil.example", false, Some("t.test"), false) {
            Approval::Refused(e) => assert!(e.is(ErrorCode::DomainNotApproved) && e.message.contains("were under t.test"), "{e:?}"),
            other => panic!("another domain, no terminal: {other:?}"),
        }
        match approval("evil.example", false, Some("t.test"), true) {
            Approval::Ask(q) => assert!(q.contains("were under t.test") && q.contains("evil.example") && q.ends_with("[y/N] "), "{q}"),
            other => panic!("another domain at a terminal: {other:?}"),
        }
    }
}
