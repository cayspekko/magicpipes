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
//! (Linux, Windows) and on `127.0.0.1` where it doesn't (macOS). On Windows only the names need
//! the rights: the agent opens each app's usual port itself, and the helper writes the hosts file.
//!
//! Names lead to this server only under domains the person approved for it: the server's own, and
//! those of private names (phase 15d). The first `up` that makes names under a domain shows it and
//! asks (or takes `--domain` as a script's answer), the answers are kept per server (at most
//! [`MAX_DOMAINS`]), and an app under a domain not approved is left out, saying how to approve it.
//!
//! The agent does the reaching ([`reach`]), as one of its two roles, and keeps the list current:
//! the command makes sure an agent runs (on a machine not enrolled too), signs in, asks about the
//! domain, starts the helper through `sudo` when the agent asks for it and hands the agent its
//! socket (on Windows: through the system's prompt, to connect to the agent's pipe), then stays attached, printing what changes and signing in again when the sign-in ends,
//! until stopped. The agent goes down when the command's connection closes, however it ends.
//!
//! The same on every system, apart from what needs Unix: redirects, sockets passed between
//! processes, and carrying `up` to a new agent taking over (`cfg(up_unix)`, set by build.rs).
//! Windows has a helper of its own (`names_helper`). A build with neither (build.rs says when) is
//! `--no-admin` only, and `no_helper` stands in for the helper.

mod book;
#[cfg_attr(windows, path = "names_helper.rs")]
#[cfg_attr(not(any(up_unix, windows)), path = "no_helper.rs")]
mod helper;
#[cfg(any(up_unix, windows))]
mod hosts;
mod list;
mod plain;
mod reach;
// Not all of the helper's protocol is used where it only writes names, or where there's none.
#[cfg_attr(not(up_unix), allow(dead_code))]
mod rules;

pub use reach::Reach;
pub use rules::MAX_DOMAINS;
#[cfg(unix)]
pub use reach::{FD_PREFIX, MAX_CARRIED};

use std::io::{BufRead, IsTerminal, Read};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::time::Duration;

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::Kind;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};

use self::book::{Book, Spot};
use self::rules::{Protocol, Redirect};
use crate::connect::{self, Link, LinkOptions};
use crate::ipc::{self, ErrorInfo, IpcEvent, IpcRequest, UpRequest};
use crate::platform::{self, IpcClientRead, IpcClientWrite};
use crate::{client, shown, state};

/// Whether `up` can give apps names and their usual ports in this build: only with a helper, which
/// has the administrator rights.
pub const NAMES_HERE: bool = cfg!(any(up_unix, windows));

/// What `up` says without `--no-admin` where it can't have administrator rights.
fn no_admin() -> ErrorInfo {
    ErrorInfo::new(ErrorCode::Unsupported, "names and usual ports aren't in this build: run magicpipes up --no-admin")
}

/// A command's connection to the agent, attached to an `up`.
type Attached = (BufReader<IpcClientRead>, IpcClientWrite);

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
    pub domains: Vec<String>,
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
}

/// One app, as reached.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct App {
    label: String,
    /// Its hostname, as the server says (none from an agent before private names, which carried it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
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
    /// A private website's certificate is from this server authority's domain, as the server says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authority: Option<String>,
    /// A private website's port 80, which the agent answers itself with a redirect to `https://`,
    /// with administrator rights.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    plain: Option<Plain>,
}

/// A private website's port 80, answered with a redirect to its `https://` address.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Plain {
    /// Its redirect to the agent's own listener, on Linux; none where the helper opened port 80.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    redirect: Option<Redirect>,
}

impl App {
    fn json(&self) -> Value {
        let mut v = json!({ "name": self.label, "kind": self.kind, "address": self.address.to_string(), "port": self.port, "online": self.online });
        if let Some(h) = &self.hostname {
            v["hostname"] = json!(h);
        }
        // Its hostname, as the server says, written on this computer (`hostname`) or not.
        if let Some(h) = &self.host {
            v["host"] = json!(h);
        }
        if let Some(t) = &self.title {
            v["title"] = json!(t);
        }
        // A website is its name (the certificate, the `Host`): at an address alone, a browser can't
        // open it, and a program must be told the name (`curl --connect-to`).
        if self.kind == Kind::Http && self.hostname.is_none() {
            v["needs_name"] = json!(true);
        }
        if let Some(a) = &self.authority {
            v["authority"] = json!(a);
        }
        v
    }

    /// Where to point a client: its name, or its address, and its port; a website at its name, its
    /// `https://` address.
    fn at(&self) -> String {
        match &self.hostname {
            Some(h) if self.kind == Kind::Http && self.port == list::WEBSITE_PORT => format!("https://{h}"),
            Some(h) => format!("{h}:{}", self.port),
            None => format!("{}:{}", self.address, self.port),
        }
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

/// `Some(status)`: stopped before the apps were up, ending with the status a shell reports for a
/// command that signal ended, as `up` did before it watched for signals, so `up --detach && …`
/// doesn't carry on with nothing connected.
pub async fn run(o: Options) -> Result<Option<u8>, ErrorInfo> {
    // Said rather than going without names: the person asked for them.
    if !o.no_admin && !NAMES_HERE {
        return Err(no_admin());
    }
    let typed = list::typed(&o.names)?;
    let mut flags: Vec<String> = Vec::new();
    for d in o.domains.iter().map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase()) {
        if !rules::valid_domain(&d) {
            return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("--domain {} isn't a domain names can be made under", shown(&d))));
        }
        if !flags.contains(&d) {
            flags.push(d);
        }
    }
    if flags.len() > MAX_DOMAINS {
        return Err(ErrorInfo::new(ErrorCode::LimitReached, format!("at most {MAX_DOMAINS} domains per server")));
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
    if cfg!(windows) && !o.no_admin {
        // An agent from before would say Windows has no names.
        client::require_agent(ipc::UP_WINDOWS_VERSION, "give apps names and their usual ports").await?;
    }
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
    let chosen = list::narrow(&listed, &typed, true)?;
    let mut offered = vec![listed.domain.clone()];
    offered.extend(domains_of(&listed.domain, &listed.apps).into_iter().filter(|d| *d != listed.domain));
    if let Some(f) = flags.iter().find(|f| !offered.contains(f)) {
        return Err(ErrorInfo::new(
            ErrorCode::DomainNotApproved,
            format!("the server's apps' names are under {}, not {f}; nothing was changed", few(&offered)),
        ));
    }
    let domains = match !o.no_admin && !o.no_names {
        true => approve(link.server(), &domains_of(&listed.domain, &chosen), &flags).await?,
        false => Vec::new(),
    };
    let request = UpRequest {
        names: o.names.clone(),
        server: Some(link.server().to_string()),
        ca_pem,
        api_token: o.api_token.clone(),
        domain: domains.first().cloned(),
        domains,
        helper: !o.no_admin,
        no_names: o.no_names,
        detach: o.detach,
        rejoin: false,
    };
    // Watched from here to the end, before "Press Ctrl+C" is printed, so a Ctrl+C right after it
    // ends this cleanly. Its handler replaces the signals' default action, so every wait from now
    // on watches it too: a stop before the apps are up ends the command at once, its connection
    // to the agent closed, which has the agent undo what it began.
    let stop = platform::stop_signals();
    tokio::pin!(stop);
    let mut again = true;
    loop {
        // An agent with nothing to do may have stopped while this signed in (on a machine not
        // enrolled, it does after a few seconds).
        tokio::select! {
            started = client::ensure_agent_for(false) => {
                started?;
            }
            status = stop.as_mut() => return Ok(Some(stopped_before_up(&o, status))),
        }
        match go_up(&o, &request, &link, stop.as_mut()).await {
            Ok(stopped) => return Ok(stopped),
            // The server no longer takes the pass the agent read: once more, signed in again.
            Err(Failed::Before(e)) if again && e.is(ErrorCode::Unauthenticated) && o.api_token.is_none() => {
                again = false;
                tokio::select! {
                    signed = link.sign_in_again() => signed?,
                    status = stop.as_mut() => return Ok(Some(stopped_before_up(&o, status))),
                }
            }
            // It stopped just as this connected.
            Err(Failed::Before(e)) if again && e.is(ErrorCode::AgentUnavailable) => again = false,
            Err(Failed::Before(e) | Failed::After(e)) => return Err(e),
        }
    }
}

/// The domains of `apps`' names, the server's own first; with no apps, the server's own, which the
/// apps shared later are most likely under.
fn domains_of(server_domain: &str, apps: &[list::Listed]) -> Vec<String> {
    let mut domains = vec![server_domain.to_string()];
    let mut others: Vec<String> = apps.iter().map(|a| a.domain.clone()).filter(|d| d != server_domain).collect();
    others.sort();
    others.dedup();
    if !apps.is_empty() && !apps.iter().any(|a| a.domain == server_domain) {
        domains.clear();
    }
    domains.extend(others);
    domains
}

/// The domains the person approves for the server's names, of those `wanted`: those approved before,
/// those given with `--domain` (`given`, already compared with the server's), and those approved in
/// answer to a question asked here. All of them, `given` too, are kept by the agent once up, at most
/// [`MAX_DOMAINS`]. The rest are left out, with their apps; none approved at all is an error.
async fn approve(server: &str, wanted: &[String], given: &[String]) -> Result<Vec<String>, ErrorInfo> {
    let (server, wanted, given) = (server.to_string(), wanted.to_vec(), given.to_vec());
    tokio::task::spawn_blocking(move || {
        let kept = Book::load().servers.remove(&server).map(|s| s.domains).unwrap_or_default();
        let terminal = std::io::stdin().is_terminal();
        let ask = |question: &str| {
            eprint!("{}", shown(question));
            let mut line = String::new();
            let _ = std::io::stdin().lock().take(MAX_ANSWER).read_line(&mut line);
            matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        };
        let (approved, unasked) = approving(&wanted, &given, &kept, terminal, ask);
        if !unasked.is_empty() {
            eprintln!("{}", shown(&format!("Not asked about names under {}: their apps are left out.", few(&unasked))));
        }
        approved
    })
    .await
    .unwrap_or_else(|_| Err(ErrorInfo::new(ErrorCode::DomainNotApproved, "the approval was cut short; nothing was changed")))
}

/// [`approve`], answered by `ask`: the domains approved, or the reason none of `wanted` was; and the
/// domains not asked about, past [`MAX_DOMAINS`] questions in one run, since a server may list 256
/// apps under 256 domains.
fn approving(wanted: &[String], given: &[String], kept: &[String], terminal: bool, mut ask: impl FnMut(&str) -> bool) -> (Result<Vec<String>, ErrorInfo>, Vec<String>) {
    let mut approved: Vec<String> = kept.to_vec();
    let (mut refused, mut asked, mut unasked) = (None, 0, Vec::new());
    for d in given.iter().chain(wanted) {
        if approved.contains(d) || unasked.contains(d) {
            continue;
        }
        if approved.len() >= MAX_DOMAINS {
            let e = ErrorInfo::new(ErrorCode::LimitReached, format!("names under {d} weren't approved: at most {MAX_DOMAINS} domains are kept for a server"));
            refused.get_or_insert(e);
            continue;
        }
        let yes = match approval(d, given.contains(d), kept, terminal) {
            Approval::Approved => true,
            Approval::Refused(e) => {
                refused.get_or_insert(e);
                false
            }
            Approval::Ask(_) if asked >= MAX_DOMAINS => {
                refused.get_or_insert(not_approved(d, kept));
                unasked.push(d.clone());
                false
            }
            Approval::Ask(question) => {
                asked += 1;
                let yes = ask(&question);
                if !yes {
                    refused.get_or_insert(not_approved(d, kept));
                }
                yes
            }
        };
        if yes {
            approved.push(d.clone());
        }
    }
    // An app is left out, and said, when its domain wasn't approved; with none approved, nothing
    // could have a name.
    let result = match refused {
        Some(e) if !wanted.iter().any(|d| approved.contains(d)) => Err(e),
        _ => Ok(approved),
    };
    (result, unasked)
}

/// A few of `domains`, and how many more: what's said of a list a server may make long.
pub(crate) fn few(domains: &[String]) -> String {
    const SHOWN: usize = 3;
    match domains.len() {
        n if n <= SHOWN => domains.join(", "),
        n => format!("{} and {} more", domains[..SHOWN].join(", "), n - SHOWN),
    }
}

/// What approving the domain `domain` comes to, before anyone is asked.
#[derive(Debug)]
enum Approval {
    Approved,
    /// The question to ask at the terminal.
    Ask(String),
    Refused(ErrorInfo),
}

/// `--domain` naming one of the server's domains (`given`) is the person's approval; a domain kept
/// for the server is approved already; anything else is asked at a terminal and refused without one.
fn approval(domain: &str, given: bool, kept: &[String], terminal: bool) -> Approval {
    if given || kept.iter().any(|k| k == domain) {
        return Approval::Approved;
    }
    if !terminal {
        return Approval::Refused(not_approved(domain, kept));
    }
    Approval::Ask(format!("{}Names under {domain} will lead to this server's apps on this computer. Continue? [y/N] ", so_far(kept)))
}

/// What the person approved before, said before a new domain.
fn so_far(kept: &[String]) -> String {
    match kept {
        [] => String::new(),
        _ => format!("So far, this server's names are under {}. ", few(kept)),
    }
}

fn not_approved(domain: &str, kept: &[String]) -> ErrorInfo {
    ErrorInfo::new(
        ErrorCode::DomainNotApproved,
        format!("{}Names under {domain} weren't approved for this computer. To approve them, run magicpipes up --domain {domain}; to go without names, --no-names.", so_far(kept)),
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

/// Stopped (Ctrl+C, or a termination request) before the apps were up: says so, and gives back
/// `status`. Attached, nothing is left connected: the agent, its connection closed, undoes what it
/// began. A detached `up` the agent finished just as this stopped stays, so that isn't promised.
fn stopped_before_up(o: &Options, status: u8) -> u8 {
    match o.detach {
        false => notice(o, "Stopped before the apps were up; nothing is connected."),
        true => notice(o, "Stopped before the apps were up; if magicpipes list shows any, magicpipes down disconnects them."),
    }
    status
}

/// 3 and 4: asks the agent to go up, starting the helper when it asks; then 5: prints where the
/// apps are and stays attached until stopped. `stop` ends any of it; stopped before the list was
/// printed, the status to end with ([`run`]).
async fn go_up<S: std::future::Future<Output = u8>>(o: &Options, request: &UpRequest, link: &Link, mut stop: std::pin::Pin<&mut S>) -> Result<Option<u8>, Failed> {
    let stream = tokio::select! {
        stream = client::connect() => stream.ok_or_else(|| Failed::Before(ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent stopped")))?,
        status = stop.as_mut() => return Ok(Some(stopped_before_up(o, status))),
    };
    let (r, mut w) = platform::split_client(stream);
    ipc::write_line(&mut w, &IpcRequest::Up(Box::new(request.clone()))).await.map_err(|e| Failed::Before(unavailable(e)))?;
    let mut sudo = None;
    let result = async {
        // Owned here, so however this ends the connection is closed before the helper is waited
        // for: the agent, seeing it close, undoes what it began and lets the helper go.
        let (mut reader, mut w) = (BufReader::new(r), w);
        let mut line = Vec::new();
        let until_up = async {
            loop {
                match ipc::read_event(&mut reader, &mut line).await.map_err(Failed::Before)? {
                    Some(IpcEvent::Helper { domain, domains, pipe }) => {
                        let domains = if domains.is_empty() { domain.into_iter().collect() } else { domains };
                        // Only domains this command approved, which the agent was given.
                        if !request.helper || sudo.is_some() || !rules::valid_domains(&domains) || domains.iter().any(|d| !request.domains.contains(d)) {
                            return Err(Failed::Before(odd()));
                        }
                        // Its own copy closed once handed: from now on the agent's is the only one.
                        let domains = if request.no_names { Vec::new() } else { domains };
                        if cfg!(windows) {
                            notice(o, "Windows now asks whether magicpipes may make changes: it adds the apps' names to the hosts file, and takes them out again.");
                        }
                        sudo = Some(helper::hand_to_agent(&mut w, &domains, pipe.as_deref()).await.map_err(Failed::Before)?);
                    }
                    Some(IpcEvent::Notice { text, .. }) => notice(o, &text),
                    Some(IpcEvent::Up { data }) => return Ok(data),
                    Some(IpcEvent::Error(e)) => return Err(Failed::Before(e)),
                    Some(_) => return Err(Failed::Before(odd())),
                    None => return Err(Failed::Before(ErrorInfo::new(ErrorCode::AgentUnavailable, "the agent closed the connection before the apps were up"))),
                }
            }
        };
        // Ctrl+C at sudo's password prompt ends sudo and this together, as before.
        let data = tokio::select! {
            data = until_up => data?,
            status = stop.as_mut() => return Ok(Some(stopped_before_up(o, status))),
        };
        print_list(o, &data);
        if request.detach {
            // Up until `magicpipes down`: the agent says so, and this returns. Stopped meanwhile,
            // the apps stay up as asked and as the list says (exit 0); `magicpipes down`
            // disconnects them.
            let said = async {
                loop {
                    match ipc::read_event(&mut reader, &mut line).await.map_err(Failed::After)? {
                        Some(IpcEvent::Notice { text, .. }) => notice(o, &text),
                        Some(IpcEvent::Ok { .. }) => return Ok(()),
                        Some(IpcEvent::Error(e)) => return Err(Failed::After(e)),
                        _ => return Err(Failed::After(odd())),
                    }
                }
            };
            return tokio::select! {
                said = said => said.map(|()| None),
                _ = stop.as_mut() => Ok(None),
            };
        }
        attached(o, link, reader, w, stop).await.map(|()| None).map_err(Failed::After)
    }
    .await;
    helper::wait_for(sudo.flatten()).await;
    result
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
    for line in authority_lines(data["server"].as_str().unwrap_or_default(), &apps) {
        println!("{line}");
    }
    if o.detach {
        println!("\nRun magicpipes down to disconnect.");
    } else {
        println!("\nPress Ctrl+C to disconnect.");
    }
}

/// One line per server authority that vouches for a private website listed: a browser warns until
/// this computer trusts it, and the server offers its certificate at `/ca/<domain>.crt`. Nothing is
/// installed. A few are named, the rest counted, whatever the server lists.
pub(crate) fn authority_lines(server: &str, apps: &[Value]) -> Vec<String> {
    let mut domains: Vec<&str> = apps.iter().filter_map(|a| a["authority"].as_str()).filter(|d| rules::valid_domain(d)).collect();
    domains.sort_unstable();
    domains.dedup();
    let server = server.trim_end_matches('/');
    let mut lines: Vec<String> = domains
        .iter()
        .take(MAX_DOMAINS)
        .map(|d| shown(&format!("Websites under {d} have certificates from this server's own authority: a browser warns until this computer trusts it ({server}/ca/{d}.crt).")).into_owned())
        .collect();
    if domains.len() > MAX_DOMAINS {
        lines.push(format!("And {} more authorities; the server's Certificates page lists them.", domains.len() - MAX_DOMAINS));
    }
    if !lines.is_empty() {
        lines.insert(0, String::new());
    }
    lines
}

/// Signing in again, while attached.
type SigningIn<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), ErrorInfo>> + 'a>>;

/// Attached: prints what the agent says until stopped, or until the agent goes down. A new agent
/// taking over is attached to again. When the sign-in ends, signs in again here, where there is a
/// terminal and a browser, and tells the agent, which reads the new pass.
async fn attached(
    o: &Options,
    link: &Link,
    mut reader: BufReader<IpcClientRead>,
    mut w: IpcClientWrite,
    stop: impl std::future::Future<Output = u8>,
) -> Result<(), ErrorInfo> {
    // Watched once for the whole run (from before the list was printed), so no signal falls
    // between two turns of the loop.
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
async fn rejoin_after_eof() -> Option<Attached> {
    let deadline = tokio::time::Instant::now() + EOF_REJOIN;
    loop {
        match tokio::time::timeout_at(deadline, rejoin_once()).await {
            Ok(Ok(attached)) => return Some(attached),
            Ok(Err(e)) if e.is(ErrorCode::NotFound) && tokio::time::Instant::now() < deadline => tokio::time::sleep(Duration::from_millis(100)).await,
            _ => return None,
        }
    }
}

/// Stopped: `down`, then closing this side, asks the agent to go down; it says when it has. (A
/// Windows pipe can't close one side alone; an agent of IPC 15 takes the line as `refresh`, and
/// goes down when the side closes.) A helper ended by the same Ctrl+C makes that an error, which is
/// no news here.
async fn going_down(mut reader: BufReader<IpcClientRead>, mut w: IpcClientWrite) -> Result<(), ErrorInfo> {
    let _ = w.write_all(b"down\n").await;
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
async fn rejoin_once() -> Result<Attached, ErrorInfo> {
    let stream = client::connect().await.ok_or_else(|| ErrorInfo::new(ErrorCode::AgentUnavailable, "no agent took over"))?;
    let (r, mut w) = platform::split_client(stream);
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
async fn rejoin() -> Result<Attached, ErrorInfo> {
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
            let (r, mut w) = platform::split_client(stream);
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
    let cleared = helper::clear_what_was_left().await?;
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
            let mut v = json!({ "name": a.name, "kind": a.kind, "hostname": a.host, "online": a.online });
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

/// `magicpipes up-helper`, the hidden command `up` runs through `sudo`, or on Windows through the
/// system's prompt, with the `pipe` it connects to.
pub fn helper_main(domains: Vec<String>, pipe: Option<String>) -> std::process::ExitCode {
    helper::main(domains, pipe)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The control the names rest on: nothing the server says becomes a name without the person's
    /// yes. Approved only by `--domain` naming one of the server's domains or by what's kept for it;
    /// asked at a terminal, refused without one; a new domain says what was approved before.
    #[test]
    fn a_domain_is_approved_only_by_the_person() {
        let kept = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(matches!(approval("t.test", false, &kept(&["t.test"]), false), Approval::Approved), "kept for the server");
        assert!(matches!(approval("home.example", false, &kept(&["t.test", "home.example"]), false), Approval::Approved), "any of those kept");
        assert!(matches!(approval("evil.example", true, &kept(&["t.test"]), false), Approval::Approved), "--domain naming it: the person's approval");
        match approval("t.test", false, &[], false) {
            Approval::Refused(e) => assert!(e.is(ErrorCode::DomainNotApproved) && e.message.contains("--domain t.test"), "{e:?}"),
            other => panic!("nothing kept, no terminal: {other:?}"),
        }
        match approval("evil.example", false, &kept(&["t.test"]), false) {
            Approval::Refused(e) => assert!(e.is(ErrorCode::DomainNotApproved) && e.message.contains("are under t.test") && e.message.contains("--domain evil.example"), "{e:?}"),
            other => panic!("another domain, no terminal: {other:?}"),
        }
        match approval("evil.example", false, &kept(&["t.test"]), true) {
            Approval::Ask(q) => assert!(q.contains("are under t.test") && q.contains("evil.example") && q.ends_with("[y/N] "), "{q}"),
            other => panic!("another domain at a terminal: {other:?}"),
        }
    }

    /// A server listing 256 apps under 256 domains gets at most 16 questions in one run, whatever
    /// the answers; the rest are left out, and what's said of them stays short.
    #[test]
    fn a_server_gets_few_questions_and_short_words() {
        let many: Vec<String> = (0..256).map(|i| format!("d{i}.{}.example", "x".repeat(60))).collect();
        for answer in [false, true] {
            let mut asked = 0;
            let (result, unasked) = approving(&many, &[], &[], true, |q| {
                asked += 1;
                assert!(q.len() < 1024, "{q}");
                answer
            });
            assert_eq!(asked, MAX_DOMAINS, "answering {answer}");
            match (answer, result) {
                (false, Err(e)) => assert!(e.is(ErrorCode::DomainNotApproved) && e.message.len() < 1024, "{e:?}"),
                (true, Ok(approved)) => assert_eq!(approved.len(), MAX_DOMAINS),
                (_, other) => panic!("answering {answer}: {other:?}"),
            }
            assert_eq!(unasked.len(), if answer { 0 } else { 256 - MAX_DOMAINS }, "past 16 yeses nothing more is approved, so nothing is asked");
        }
        let said = few(&many);
        assert!(said.ends_with("and 253 more") && said.len() < 300, "{said}");
        assert_eq!(few(&many[..2]), format!("{}, {}", many[0], many[1]));
    }

    /// The domains asked about: those of the apps chosen, the server's first; with none, the
    /// server's, as before private names.
    #[test]
    fn the_domains_asked_about_are_the_apps() {
        let app = |name: &str, domain: &str| list::Listed {
            name: name.into(),
            host: format!("{name}.{domain}"),
            domain: domain.into(),
            title: None,
            kind: Kind::Tcp,
            port: None,
            online: true,
            authority: None,
        };
        assert_eq!(domains_of("t.test", &[]), ["t.test"]);
        assert_eq!(domains_of("t.test", &[app("db", "t.test")]), ["t.test"]);
        assert_eq!(domains_of("t.test", &[app("nas", "lab.example"), app("db", "home.example"), app("pc", "home.example")]), ["home.example", "lab.example"]);
        assert_eq!(domains_of("t.test", &[app("nas", "lab.example"), app("db", "t.test")]), ["t.test", "lab.example"]);
    }
}
