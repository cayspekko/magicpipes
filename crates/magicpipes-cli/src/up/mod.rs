//! `magicpipes up <names…>` and `magicpipes down`: private apps on this computer at addresses and
//! names of their own, through the server, as yourself (docs/PRIVATE-CLIENT.md, phases 15a and 15b).
//!
//! Each app gets an address of its own in `127.77.0.0/16`, kept between runs ([`book`]), and a
//! listener there served exactly as `magicpipes connect` serves its one (`connect::serve_tcp`,
//! `connect::serve_udp`): a connection through the server per local connection, all apps sharing
//! the 64 the server allows a person. With administrator rights, which only the [`helper`] holds,
//! an app is also at its usual port (22, 3389, 5432) and has a name under the domain the person
//! typed, in a marked block of the hosts file ([`hosts`]). Without them (`--no-admin`), each app is
//! at a port of its own above 1024, on its address where the system allows that (Linux) and on
//! `127.0.0.1` where it doesn't (macOS).
//!
//! The agent does the reaching ([`reach`]), as one of its two roles: the command makes sure an
//! agent runs (on a machine not enrolled too), signs in, starts the helper through `sudo` when the
//! agent asks for it and hands the agent its socket, then stays attached, printing what changes,
//! until stopped. The agent goes down when the command's connection closes, however it ends.
//!
//! Against today's servers the names are given: a server that can list a person's apps comes in a
//! later phase. The domain is only ever what the person typed, so nothing the server says can add a
//! name.

mod book;
mod helper;
mod hosts;
mod reach;
mod rules;

pub use reach::{FD_PREFIX, MAX_CARRIED, Reach};

use std::collections::HashSet;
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

/// An app as typed: `db`, `db:5432`, `db.t.example.com` or `db.t.example.com:5432`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    /// The tunnel's name.
    label: String,
    /// The domain, when typed in full.
    domain: Option<String>,
    /// The port it's to be at, when given.
    port: Option<u16>,
}

impl Asked {
    /// What the server is asked about: the name as typed, so that a name typed in full under
    /// another domain than the server's isn't found.
    fn query(&self) -> String {
        match &self.domain {
            Some(d) => format!("{}.{d}", self.label),
            None => self.label.clone(),
        }
    }
}

fn parse_app(typed: &str) -> Result<Asked, String> {
    let bad = || format!("'{typed}' isn't an app's name, with :PORT after it if you like");
    let (name, port) = match typed.trim().rsplit_once(':') {
        Some((name, port)) => (name, Some(port.parse::<u16>().ok().filter(|p| *p > 0).ok_or_else(bad)?)),
        None => (typed.trim(), None),
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let (label, domain) = match name.split_once('.') {
        Some((label, domain)) if rules::valid_domain(domain) => (label.to_string(), Some(domain.to_string())),
        Some(_) => return Err(bad()),
        None => (name, None),
    };
    match magicpipes_core::names::validate(&label) {
        Ok(normal) if normal == label => Ok(Asked { label, domain, port }),
        _ => Err(bad()),
    }
}

/// The one domain this run's names are under, from `--domain` and the names typed in full.
fn typed_domain(asked: &[Asked], flag: Option<&str>) -> Result<Option<String>, String> {
    let mut domains: Vec<&str> = flag.into_iter().chain(asked.iter().filter_map(|a| a.domain.as_deref())).collect();
    domains.dedup();
    match domains.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one.to_string())),
        [first, second, ..] => Err(format!("all the names of one run are under one domain, not both {first} and {second}")),
    }
}

/// The apps asked for, and the domain typed, checked: by the command before anything happens, and
/// again by the agent, which takes nothing on trust.
fn checked(names: &[String], domain: Option<&str>) -> Result<(Vec<Asked>, Option<String>, bool), ErrorInfo> {
    if names.is_empty() {
        return Err(ErrorInfo::new(
            ErrorCode::InvalidRequest,
            "name the apps to connect to, such as: magicpipes up db:5432 office-pc. (Connecting to every app you may open needs a newer server.)",
        ));
    }
    if names.len() > rules::MAX_APPS {
        return Err(ErrorInfo::new(ErrorCode::LimitReached, format!("at most {} apps at once", rules::MAX_APPS)));
    }
    let asked: Vec<Asked> = names.iter().map(|n| parse_app(n)).collect::<Result<_, _>>().map_err(|e| ErrorInfo::new(ErrorCode::InvalidName, e))?;
    let mut labels = HashSet::new();
    if let Some(twice) = asked.iter().find(|a| !labels.insert(a.label.clone())) {
        return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("{} is named twice", twice.label)));
    }
    let flag = domain.map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
    if let Some(d) = flag.as_deref().filter(|d| !rules::valid_domain(d)) {
        return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("--domain {d} isn't a domain names can be made under")));
    }
    let typed = typed_domain(&asked, flag.as_deref()).map_err(|e| ErrorInfo::new(ErrorCode::InvalidName, e))?;
    Ok((asked, typed, flag.is_some()))
}

/// The port an app is at with administrator rights: the one given, or a desktop's usual one. A
/// TCP or UDP app without one is at its own port, since today's servers don't say its usual one.
fn usual_port(kind: Kind, given: Option<u16>) -> Option<u16> {
    given.or(match kind {
        Kind::Rdp => Some(3389),
        Kind::Vnc => Some(5900),
        _ => None,
    })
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
    kind: Kind,
    online: bool,
    protocol: Protocol,
    spot: Spot,
    /// Where it's reached now.
    address: Ipv4Addr,
    port: u16,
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
        v
    }
}

fn shown_at(app: &Value) -> String {
    let at = app["hostname"].as_str().or(app["address"].as_str()).unwrap_or("?");
    format!("{}:{}", shown(at), app["port"])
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
    checked(&o.names, o.domain.as_deref())?;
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
    link.sign_in_if_needed().await?;
    let request = UpRequest {
        names: o.names.clone(),
        server: Some(link.server().to_string()),
        ca_pem,
        api_token: o.api_token.clone(),
        domain: o.domain.clone(),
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
        match go_up(&o, &request).await {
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
async fn go_up(o: &Options, request: &UpRequest) -> Result<(), Failed> {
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
                Some(IpcEvent::Notice { text }) => notice(o, &text),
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
                    Some(IpcEvent::Notice { text }) => notice(o, &text),
                    Some(IpcEvent::Ok { .. }) => return Ok(()),
                    Some(IpcEvent::Error(e)) => return Err(Failed::After(e)),
                    _ => return Err(Failed::After(odd())),
                }
            }
        }
        attached(o, reader, w).await.map_err(Failed::After)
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
    println!("Connected to {}, as you. {count}:\n", shown(data["server"].as_str().unwrap_or_default()));
    let width = apps.iter().map(|a| shown_at(a).chars().count()).max().unwrap_or(0);
    for app in &apps {
        let state = if app["online"] == false { "offline" } else { "" };
        let kind = shown(app["kind"].as_str().unwrap_or_default()).to_uppercase();
        let line = format!("  {:<width$}  {kind:<4}  {state}", shown_at(app));
        println!("{}", line.trim_end());
    }
    if o.detach {
        println!("\nRun magicpipes down to disconnect.");
    } else {
        println!("\nPress Ctrl+C to disconnect.");
    }
}

/// Attached: prints what the agent says until stopped, or until the agent goes down. A new agent
/// taking over is attached to again.
async fn attached(o: &Options, mut reader: BufReader<tokio::net::unix::OwnedReadHalf>, mut w: tokio::net::unix::OwnedWriteHalf) -> Result<(), ErrorInfo> {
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
    loop {
        let event = tokio::select! {
            _ = &mut stop => return going_down(reader, w).await,
            event = ipc::read_event(&mut reader, &mut line) => event?,
        };
        match event {
            Some(IpcEvent::Notice { text }) => notice(o, &text),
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
            None => return Err(ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent stopped, so the apps are disconnected")),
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

/// Attaches to the new agent that took over, which waits a few seconds for this.
async fn rejoin() -> Result<(BufReader<tokio::net::unix::OwnedReadHalf>, tokio::net::unix::OwnedWriteHalf), ErrorInfo> {
    let deadline = tokio::time::Instant::now() + REJOIN_WAIT;
    loop {
        let attempt = async {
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
        };
        match attempt.await {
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

/// `magicpipes up-helper`, the hidden command `up` runs through `sudo`.
pub fn helper_main(domain: Option<String>) -> std::process::ExitCode {
    helper::main(domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apps_as_typed() {
        let a = |label: &str, domain: Option<&str>, port: Option<u16>| Asked { label: label.into(), domain: domain.map(str::to_string), port };
        assert_eq!(parse_app("db"), Ok(a("db", None, None)));
        assert_eq!(parse_app("db:5432"), Ok(a("db", None, Some(5432))));
        assert_eq!(parse_app(" DB.T.Example.com.:22 "), Ok(a("db", Some("t.example.com"), Some(22))));
        assert_eq!(parse_app("office-pc.t.example.com").unwrap().query(), "office-pc.t.example.com");
        assert_eq!(parse_app("db:5432").unwrap().query(), "db");
        for bad in ["", ":22", "db:", "db:0", "db:65536", "db:x", "db:22:23", "a b", "db.com", "db.t.example.com.:", "db/x", "-db", "www", "db.1.2.3", "db\n.t.example.com", "a.b..c"] {
            assert!(parse_app(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn one_domain_per_run() {
        let parse = |names: &[&str]| names.iter().map(|n| parse_app(n).unwrap()).collect::<Vec<_>>();
        assert_eq!(typed_domain(&parse(&["db", "pc"]), None), Ok(None));
        assert_eq!(typed_domain(&parse(&["db.t.example.com", "pc"]), None), Ok(Some("t.example.com".into())));
        assert_eq!(typed_domain(&parse(&["db.t.example.com", "pc.t.example.com"]), Some("t.example.com")), Ok(Some("t.example.com".into())));
        assert_eq!(typed_domain(&parse(&["db"]), Some("t.example.com")), Ok(Some("t.example.com".into())));
        assert!(typed_domain(&parse(&["db.t.example.com", "pc.u.example.com"]), None).is_err());
        assert!(typed_domain(&parse(&["db.t.example.com"]), Some("u.example.com")).is_err());
    }

    #[test]
    fn usual_ports() {
        assert_eq!(usual_port(Kind::Rdp, None), Some(3389));
        assert_eq!(usual_port(Kind::Vnc, None), Some(5900));
        assert_eq!(usual_port(Kind::Rdp, Some(13389)), Some(13389));
        assert_eq!(usual_port(Kind::Tcp, None), None, "today's server doesn't say a TCP tunnel's port");
        assert_eq!(usual_port(Kind::Udp, Some(53)), Some(53));
    }
}
