//! `magicpipes up <names…>` and `magicpipes down`: private apps on this computer at addresses and
//! names of their own, through the server, as yourself (docs/PRIVATE-CLIENT.md, phase 15a).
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
//! Against today's servers the names are given: a server that can list a person's apps comes in a
//! later phase. The domain is only ever what the person typed, so nothing the server says can add a
//! name.

mod book;
mod helper;
mod hosts;
mod rules;

use std::collections::HashSet;
use std::fs::File;
use std::future::Future;
use std::io::{Seek, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::Kind;
use serde_json::{Value, json};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, mpsc};

use self::book::{Book, Spot};
use self::helper::Helper;
use self::rules::{Mode, NameEntry, Protocol, Redirect, RedirectEntry, Request};
use crate::connect::{self, Link, LinkOptions, Serving};
use crate::ipc::ErrorInfo;
use crate::platform::{self, access};
use crate::{shown, state};

/// The open-file limit `up` asks for: a listener per app, plus its connections.
const OPEN_FILES: u64 = 4096;
/// How long `down` waits for a running `up` to finish.
const STOP_TIMEOUT: Duration = Duration::from_secs(20);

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

    fn from_helper(fd: std::os::fd::OwnedFd, protocol: Protocol) -> std::io::Result<Self> {
        Ok(match protocol {
            Protocol::Tcp => Listener::Tcp(access::tcp_listener_from(fd)?),
            Protocol::Udp => Listener::Udp(access::udp_socket_from(fd)?),
        })
    }
}

/// One app of this run.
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

    fn shown_at(&self) -> String {
        format!("{}:{}", self.hostname.clone().unwrap_or_else(|| self.address.to_string()), self.port)
    }
}

/// The record in `up.lock`: who holds it, and what `down` may have to clear if it was killed.
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Record {
    #[serde(default)]
    pid: Option<u32>,
    /// It ran with the helper.
    #[serde(default)]
    admin: bool,
    /// Its helper kept a redirect table (Linux), which only root can see.
    #[serde(default)]
    redirect: bool,
}

fn write_record(lock: &File, r: &Record) {
    let mut f = lock;
    let text = serde_json::to_vec(r).unwrap_or_default();
    let _ = f.set_len(0).and_then(|_| f.rewind()).and_then(|_| f.write_all(&text));
}

fn read_record() -> Record {
    std::fs::read_to_string(state::up_lock_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

fn config(e: impl std::fmt::Display) -> ErrorInfo {
    ErrorInfo::new(ErrorCode::ConfigError, e.to_string())
}

/// Whether `port` is free for TCP and UDP on `127.0.0.1` now.
fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() && std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok()
}

pub async fn run(o: Options) -> Result<(), ErrorInfo> {
    if o.names.is_empty() {
        return Err(ErrorInfo::new(
            ErrorCode::InvalidRequest,
            "name the apps to connect to, such as: magicpipes up db:5432 office-pc. (Connecting to every app you may open needs a newer server.)",
        ));
    }
    if o.names.len() > rules::MAX_APPS {
        return Err(ErrorInfo::new(ErrorCode::LimitReached, format!("at most {} apps at once", rules::MAX_APPS)));
    }
    let asked: Vec<Asked> = o.names.iter().map(|n| parse_app(n)).collect::<Result<_, _>>().map_err(|e| ErrorInfo::new(ErrorCode::InvalidName, e))?;
    let mut labels = HashSet::new();
    if let Some(twice) = asked.iter().find(|a| !labels.insert(a.label.clone())) {
        return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("{} is named twice", twice.label)));
    }
    let flag = o.domain.as_deref().map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
    if let Some(d) = flag.as_deref().filter(|d| !rules::valid_domain(d)) {
        return Err(ErrorInfo::new(ErrorCode::InvalidName, format!("--domain {d} isn't a domain names can be made under")));
    }
    let typed = typed_domain(&asked, flag.as_deref()).map_err(|e| ErrorInfo::new(ErrorCode::InvalidName, e))?;

    // One `up` at a time for this user.
    state::ensure_home().map_err(config)?;
    let lock = platform::open_lock(&state::up_lock_path()).map_err(config)?;
    if lock.try_lock().is_err() {
        let pid = read_record().pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
        return Err(ErrorInfo::new(ErrorCode::Busy, format!("magicpipes up is already running{pid}; run magicpipes down first")));
    }
    let mut record = Record { pid: Some(access::pid()), admin: !o.no_admin, redirect: false };
    write_record(&lock, &record);
    let result = serve(&o, &asked, typed, &lock, &mut record).await;
    write_record(&lock, &Record::default());
    result
}

async fn serve(o: &Options, asked: &[Asked], typed: Option<String>, lock: &File, record: &mut Record) -> Result<(), ErrorInfo> {
    access::raise_open_files(OPEN_FILES);
    let options = LinkOptions {
        server: o.server.as_deref(),
        ca_cert: o.ca_cert.as_deref(),
        api_token: o.api_token.as_deref(),
        no_browser: o.no_browser,
        quiet: o.quiet,
        command: "up",
    };
    let link = Arc::new(Link::new(&options)?);
    let server = link.server().to_string();

    // What each one is, before anything is set up: one the server refuses ends it here.
    let mut found = Vec::with_capacity(asked.len());
    for a in asked {
        let f = link.find(&a.query()).await.map_err(|e| match connect::ends_serving(&e) && !e.is(ErrorCode::Unauthenticated) {
            true => ErrorInfo::wire(&e.code, format!("{}: {}", a.label, e.message)),
            false => e,
        })?;
        if f.name.as_deref().is_some_and(|n| n != a.label) {
            return Err(ErrorInfo::new(ErrorCode::Protocol, format!("the server answered about another tunnel than {}", a.label)));
        }
        found.push(f);
    }

    let mut book = Book::load();
    let domain = book.pin_domain(&server, typed.as_deref(), o.domain.is_some()).map_err(|e| ErrorInfo::new(ErrorCode::InvalidName, e))?;
    let keep: HashSet<(String, String)> = asked.iter().map(|a| (server.clone(), a.label.clone())).collect();
    let now = magicpipes_core::unix_now();
    let mut apps = Vec::with_capacity(asked.len());
    for (a, f) in asked.iter().zip(&found) {
        let spot = book.spot(&server, &a.label, now, &keep, port_free).map_err(|e| ErrorInfo::new(ErrorCode::LimitReached, format!("{}: {e}", a.label)))?;
        let protocol = if f.kind == Kind::Udp { Protocol::Udp } else { Protocol::Tcp };
        apps.push((a, App { label: a.label.clone(), kind: f.kind, online: f.online, protocol, spot, address: spot.address, port: spot.port, hostname: None, redirect: None, added: false, nameable: false }));
    }
    if let Err(e) = book.save() {
        eprintln!("Warning: couldn't keep the apps' addresses for next time: {e:#}");
    }

    let helper = if o.no_admin {
        None
    } else {
        let names = if o.no_names { None } else { domain.as_deref() };
        let h = Helper::start(names).await?;
        record.redirect = h.mode == Mode::Redirect;
        write_record(lock, record);
        Some(h)
    };
    let result = serve_apps(o, &link, apps, helper.as_ref(), domain.as_deref()).await;
    if let Some(h) = helper {
        h.finish().await;
    }
    result
}

/// Opens each app's listener, writes names and redirects, prints the list, then serves until
/// stopped, until the sign-in ends or until no app is left.
async fn serve_apps(o: &Options, link: &Arc<Link>, asked: Vec<(&Asked, App)>, helper: Option<&Helper>, domain: Option<&str>) -> Result<(), ErrorInfo> {
    let warn = |line: String| {
        if !o.quiet {
            eprintln!("{line}");
        }
    };
    let mut apps: Vec<App> = Vec::with_capacity(asked.len());
    let mut listeners = Vec::with_capacity(asked.len());
    for (a, mut app) in asked {
        let usual = usual_port(app.kind, a.port);
        let own = SocketAddrV4::new(app.spot.address, app.spot.port);
        let opened = match helper.map(|h| (h, h.mode)) {
            None => {
                // Where an ordinary user may listen: the app's own address, or 127.0.0.1 on macOS.
                let at = if access::ADDRESSES_NEED_ADMIN { SocketAddrV4::new(Ipv4Addr::LOCALHOST, app.spot.port) } else { own };
                app.address = *at.ip();
                Listener::bind(at, app.protocol).await.map_err(|e| format!("can't listen on {at}: {e}"))
            }
            Some((h, Mode::Listen)) => match h.call(Request::AddAddress { address: app.spot.address.to_string() }).await {
                Err(e) => Err(format!("couldn't add the address {}: {e}", app.spot.address)),
                Ok(_) => {
                    app.added = true;
                    let port = usual.unwrap_or(app.spot.port);
                    let request = Request::Listen { address: app.spot.address.to_string(), port, protocol: app.protocol };
                    match h.call(request).await.and_then(|mut fds| fds.pop().ok_or_else(|| "no socket came with the answer".to_string())) {
                        Ok(fd) => {
                            (app.port, app.nameable) = (port, true);
                            Listener::from_helper(fd, app.protocol).map_err(|e| e.to_string())
                        }
                        Err(e) => {
                            // Its port is taken here: at its own port instead, and without a name,
                            // which would lead to whatever holds the port.
                            warn(format!("{}: port {port} isn't free on this computer ({e}); it's at {own} instead, without a name.", app.label));
                            Listener::bind(own, app.protocol).await.map_err(|e| format!("can't listen on {own}: {e}"))
                        }
                    }
                }
            },
            Some((_, Mode::Redirect)) => {
                let listener = Listener::bind(own, app.protocol).await.map_err(|e| format!("can't listen on {own}: {e}"));
                if listener.is_ok() {
                    let port = usual.unwrap_or(app.spot.port);
                    app.redirect = Some(Redirect { address: app.spot.address, protocol: app.protocol, port, to: app.spot.port });
                    (app.port, app.nameable) = (port, true);
                }
                listener
            }
        };
        match opened {
            Ok(l) => {
                listeners.push(l);
                apps.push(app);
            }
            Err(e) => {
                warn(format!("{}: {}; left out.", app.label, shown(&e)));
                if app.added
                    && let Some(h) = helper
                {
                    let _ = h.call(Request::RemoveAddress { address: app.spot.address.to_string() }).await;
                }
            }
        }
    }
    if apps.is_empty() {
        return Err(ErrorInfo::new(ErrorCode::InvalidPort, "none of the apps could be given a listener here"));
    }

    let names_wanted = helper.is_some() && !o.no_names && domain.is_some();
    if let Some(h) = helper {
        if h.mode == Mode::Redirect && !set_redirects(h, &apps).await.unwrap_or_else(|e| {
            warn(format!("The redirect table couldn't be set ({e}); apps are at their own ports, without names."));
            false
        }) {
            for app in &mut apps {
                (app.redirect, app.port, app.nameable) = (None, app.spot.port, false);
            }
        }
        if let Some(d) = domain.filter(|_| names_wanted) {
            for app in apps.iter_mut().filter(|a| a.nameable) {
                app.hostname = Some(format!("{}.{d}", app.label));
            }
            if let Err(e) = set_names(h, &apps).await {
                warn(format!("Names are unavailable ({e}); the apps still work at their addresses."));
                for app in &mut apps {
                    app.hostname = None;
                }
            }
        }
    }

    let shown_domain = apps.iter().any(|a| a.hostname.is_some()).then_some(domain).flatten();
    if o.json {
        // One line, so a script can read it and carry on while this keeps running.
        println!("{}", json!({ "server": link.server(), "domain": shown_domain, "apps": apps.iter().map(App::json).collect::<Vec<_>>() }));
    } else {
        let count = if apps.len() == 1 { "1 app".to_string() } else { format!("{} apps", apps.len()) };
        println!("Connected to {}, as you. {count}:\n", link.server());
        let width = apps.iter().map(|a| a.shown_at().len()).max().unwrap_or(0);
        for app in &apps {
            let state = if app.online { "" } else { "offline" };
            let line = format!("  {:<width$}  {:<4}  {state}", app.shown_at(), app.kind.to_string().to_uppercase());
            println!("{}", line.trim_end());
        }
        println!("\nPress Ctrl+C to disconnect.");
    }
    if helper.is_some() && !o.no_names && domain.is_none() {
        warn("No names: say which domain they're under with --domain, or type a name in full (db.t.example.com).".into());
    } else if helper.is_none() {
        warn("Without --no-admin, apps also get names and their usual ports.".into());
    }

    // Each app's listener, served until it's dropped or a refusal ends it.
    type Ending = Pin<Box<dyn Future<Output = (usize, Option<ErrorInfo>)>>>;
    let open = Arc::new(Semaphore::new(connect::MAX_OPEN));
    let mut serving: FuturesUnordered<Ending> = FuturesUnordered::new();
    for (i, (app, listener)) in apps.iter().zip(listeners).enumerate() {
        let (fatal, mut ended) = mpsc::channel(1);
        let s = Serving { link: link.clone(), name: app.label.clone().into(), open: open.clone(), fatal, named: true, quiet: o.quiet };
        serving.push(Box::pin(async move {
            let serve = async move {
                match listener {
                    Listener::Tcp(l) => connect::serve_tcp(s, l).await,
                    Listener::Udp(u) => connect::serve_udp(s, u).await,
                }
            };
            tokio::select! {
                _ = serve => (i, None),
                e = ended.recv() => (i, e),
            }
        }));
    }
    let mut left = apps.len();
    let mut open_apps: Vec<bool> = vec![true; apps.len()];
    // Watched once for the whole run, so no signal falls between two turns of the loop.
    let stop = async {
        tokio::select! {
            _ = platform::interrupt() => {}
            _ = platform::terminate() => {}
            _ = access::hangup() => {}
        }
    };
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(()),
            ended = serving.next() => {
                let Some((i, e)) = ended else { return Ok(()) };
                let e = e.unwrap_or_else(|| connect::signed_out("up"));
                if e.is(ErrorCode::Unauthenticated) || e.is(ErrorCode::Unauthorized) {
                    return Err(e);
                }
                left -= 1;
                if left == 0 {
                    return Err(e);
                }
                // This app only: the tunnel went, or isn't shared with this person any more.
                if let Some(flag) = open_apps.get_mut(i) {
                    *flag = false;
                }
                let Some(app) = apps.get(i) else { continue };
                warn(format!("{}: {}. Closed it; the others carry on.", app.label, shown(&e.message)));
                if let Some(h) = helper {
                    let still: Vec<&App> = apps.iter().zip(&open_apps).filter(|(_, open)| **open).map(|(a, _)| a).collect();
                    if app.hostname.is_some() && let Err(e) = set_names_of(h, &still).await {
                        warn(format!("Couldn't take {}'s name out: {e}", app.label));
                    }
                    if app.redirect.is_some() {
                        let _ = set_redirects_of(h, &still).await;
                    }
                    if app.added {
                        let _ = h.call(Request::RemoveAddress { address: app.spot.address.to_string() }).await;
                    }
                }
            }
        }
    }
}

async fn set_redirects(h: &Helper, apps: &[App]) -> Result<bool, String> {
    set_redirects_of(h, &apps.iter().collect::<Vec<_>>()).await.map(|_| true)
}

async fn set_redirects_of(h: &Helper, apps: &[&App]) -> Result<(), String> {
    let entries = apps
        .iter()
        .filter_map(|a| a.redirect)
        .map(|r| RedirectEntry { address: r.address.to_string(), protocol: r.protocol, port: r.port, to: r.to })
        .collect();
    h.call(Request::Redirects { entries }).await.map(drop)
}

async fn set_names(h: &Helper, apps: &[App]) -> Result<(), String> {
    set_names_of(h, &apps.iter().collect::<Vec<_>>()).await
}

async fn set_names_of(h: &Helper, apps: &[&App]) -> Result<(), String> {
    let entries = apps.iter().filter_map(|a| a.hostname.as_ref().map(|n| NameEntry { address: a.spot.address.to_string(), name: n.clone() })).collect();
    h.call(Request::Names { entries }).await.map(drop)
}

/// What a killed `up` may have left: its block in the hosts file, loopback addresses in the range
/// (macOS), or, on Linux, its redirect table, which only root can list, so it's assumed left when
/// the `up` that made one didn't finish.
fn leftovers(record: &Record) -> bool {
    let block = access::read_regular(std::path::Path::new(access::HOSTS), hosts::MAX_HOSTS).is_ok_and(|t| hosts::has_block(&t));
    let addresses = access::loopback_addresses().unwrap_or_default().into_iter().any(rules::is_app_address);
    let table = record.redirect && access::nft_path().is_some();
    block || addresses || table
}

/// `magicpipes down`: stops this user's running `up`, and clears what a killed one left.
pub async fn down(json: bool) -> Result<(), ErrorInfo> {
    let path = state::up_lock_path();
    let mut stopped = None;
    if path.exists() {
        let lock = platform::open_lock(&path).map_err(config)?;
        if lock.try_lock().is_err() {
            // It writes its pid just after taking the lock.
            let mut pid = None;
            for _ in 0..20 {
                pid = read_record().pid;
                if pid.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let pid = pid.ok_or_else(|| ErrorInfo::new(ErrorCode::Busy, "magicpipes up is running, but didn't say its pid"))?;
            access::terminate_process(pid).map_err(|e| ErrorInfo::new(ErrorCode::Busy, format!("couldn't stop magicpipes up (pid {pid}): {e}")))?;
            let deadline = tokio::time::Instant::now() + STOP_TIMEOUT;
            while lock.try_lock().is_err() {
                if tokio::time::Instant::now() > deadline {
                    return Err(ErrorInfo::new(ErrorCode::Busy, format!("magicpipes up (pid {pid}) didn't stop within {}s", STOP_TIMEOUT.as_secs())));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            stopped = Some(pid);
        }
        // Held from here, so no `up` starts while what one left is cleared.
        let cleared = if leftovers(&read_record()) {
            Helper::start(None).await?.finish().await;
            write_record(&lock, &Record::default());
            true
        } else {
            false
        };
        return said(json, stopped, cleared);
    }
    let cleared = if leftovers(&Record::default()) {
        Helper::start(None).await?.finish().await;
        true
    } else {
        false
    };
    said(json, stopped, cleared)
}

fn said(json: bool, stopped: Option<u32>, cleared: bool) -> Result<(), ErrorInfo> {
    if json {
        println!("{}", json!({ "stopped": stopped.is_some(), "pid": stopped, "cleared": cleared }));
        return Ok(());
    }
    match (stopped, cleared) {
        (Some(pid), false) => println!("Disconnected: stopped magicpipes up (pid {pid}); its names and addresses are gone."),
        (Some(pid), true) => println!("Disconnected: stopped magicpipes up (pid {pid}), and cleared what an earlier one left."),
        (None, true) => println!("Cleared the names and addresses an earlier magicpipes up left."),
        (None, false) => println!("magicpipes up isn't running, and nothing was left behind."),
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
