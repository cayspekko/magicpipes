//! Data plane: public ingress, hostname and port routing, and forwarding over agent sessions.
//!
//! The data plane only reads an immutable [`RouteTable`] snapshot that the control plane
//! replaces wholesale via [`DataPlane::publish`]. A lookup is one read-lock acquisition to clone
//! an `Arc`, so management activity (database writes, UI rendering, certificate orders) never
//! blocks proxied traffic, and no request touches the database. Publishing also binds and
//! unbinds the listeners of port tunnels ([`ports`]) to match the table.
//!
//! Route removal lifecycle: once a new table without a hostname is published, *new* requests
//! for it get 404. Requests already in flight keep their own stream and run to completion.
//! WebSockets and port connections are long-lived, so they are checked again on every publish, and
//! closed once the tunnel is gone or no longer admits them.

pub mod connect;
pub mod desktop;
mod gate;
pub mod ingress;
mod io;
mod pool;
mod ports;
pub(crate) mod proxy;
pub mod ssh;
pub mod terminal;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use magicpipes_core::cidr::{self, Cidr};
use magicpipes_core::mux::{MuxHandle, MuxStream};
use magicpipes_core::proto::Kind;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_util::sync::CancellationToken;

use crate::authz::{self, Action, Principal, Resource, TunnelAuthz};
use crate::config::Config;
use crate::forwarded::TrustedProxies;
use crate::tunnel_auth::Signer;
pub use ports::PortSettings;

/// An agent's connections, as the data plane uses them: each new stream goes on the one with the
/// most data streams free, and losing one leaves the others serving. Every route of the agent's
/// shares it.
#[derive(Debug, Clone)]
pub struct AgentLink(Arc<[MuxHandle]>);

impl AgentLink {
    /// `lanes`: one session per connection, joined ([`MuxHandle::join`]).
    pub fn new(lanes: Vec<MuxHandle>) -> Self {
        Self(lanes.into())
    }

    /// The open connection with the most data streams free; `None` once all are closed.
    pub fn pick(&self) -> Option<&MuxHandle> {
        self.0.iter().filter(|s| !s.is_closed()).min_by_key(|s| s.data_streams())
    }

    pub fn is_online(&self) -> bool {
        self.0.iter().any(|s| !s.is_closed())
    }
}

/// One routable hostname or public port.
#[derive(Debug)]
pub struct Route {
    pub tunnel_id: String,
    /// `None` while the owning agent is disconnected.
    pub agent: Option<AgentLink>,
    pub stats: Arc<RouteStats>,
    pub access: AccessPolicy,
    /// Changes with the tunnel's settings, which retires its pooled connections.
    pub version: u64,
    /// SSH and RDP tunnels: the key the machine showed first (its sshd's host key, or its RDP
    /// certificate's public key), kept and required since; `None` before it's been seen.
    pub host_key: Option<String>,
    /// Private tunnels: pages of other origins may send unsafe requests and WebSocket handshakes
    /// as the visitor (`add --allow-cross-site`); off, [`gate::from_another_origin`] refuses them.
    pub cross_site: bool,
    /// Reached only through `magicpipes up` (`data/connect.rs`): a tunnel on a private name, or a
    /// website, an SSH machine or a desktop at the `client_only` level. Set by `ControlPlane::publish` from one function
    /// (`State::up_only`); browser desktops refuse it, such an SSH tunnel isn't in
    /// [`RouteTable::by_ssh`] at all, and the public listener answers for such a website as for a
    /// name nobody has, unless the connection came through `up` ([`connect::Through`]).
    pub up_only: bool,
}

/// Who may use a route: the client's network first, then [`authz::authorize`]. The one check
/// for HTTP requests, TCP connections and UDP flows.
#[derive(Debug)]
pub struct AccessPolicy {
    /// Client networks allowed to connect (empty = anyone). Port tunnels only, for now.
    pub allow: Vec<Cidr>,
    pub authz: TunnelAuthz,
}

impl AccessPolicy {
    /// The network check alone, which comes first for everyone.
    pub fn allows_network(&self, ip: IpAddr) -> bool {
        cidr::allowed(&self.allow, ip)
    }

    /// Whether `who`, connecting from `ip`, may reach the tunnel.
    pub fn admits(&self, who: &Principal, ip: IpAddr) -> bool {
        self.allows_network(ip) && authz::authorize(who, Action::Connect, Resource::Tunnel(&self.authz))
    }
}

/// Counters written by the data plane and read by the control plane: for the tunnel's status, and
/// for `/metrics`. Atomics only, and few per request.
#[derive(Debug, Default)]
pub struct RouteStats {
    /// Requests and connections that reached the agent, or tried to: everything but refusals.
    pub requests: AtomicU64,
    /// Of those, the ones that got no answer from the app ("couldn't reach app"): the sum of
    /// `offline`, `unreachable` and `timed_out`.
    pub upstream_errors: AtomicU64,
    last_outcome: AtomicU8,
    pub last_request_at: AtomicI64,
    /// The agent wasn't connected, or no longer served the tunnel.
    pub offline: AtomicU64,
    /// The app refused the connection, or closed it without an answer.
    pub unreachable: AtomicU64,
    /// The app didn't start answering in time (`upstream_response_timeout_secs`).
    pub timed_out: AtomicU64,
    /// Turned away before reaching the agent: its streams, or the client's share, were used up.
    pub refused: AtomicU64,
    /// Time to the answer: an HTTP response's first byte, or a connection to the app opening.
    pub latency: Latency,
    /// Bytes from visitors toward the app, and back: HTTP bodies, and port tunnels' connections.
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    None,
    Ok,
    LocalUnreachable,
    AgentOffline,
    /// The app didn't start answering in time.
    TimedOut,
}

impl RouteStats {
    fn record(&self, outcome: Outcome) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let cause = match outcome {
            Outcome::Ok | Outcome::None => None,
            Outcome::AgentOffline => Some(&self.offline),
            Outcome::LocalUnreachable => Some(&self.unreachable),
            Outcome::TimedOut => Some(&self.timed_out),
        };
        if let Some(cause) = cause {
            cause.fetch_add(1, Ordering::Relaxed);
            self.upstream_errors.fetch_add(1, Ordering::Relaxed);
        }
        self.last_outcome.store(outcome as u8, Ordering::Relaxed);
        self.last_request_at.store(magicpipes_core::unix_now(), Ordering::Relaxed);
    }

    fn refuse(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }

    pub fn last_outcome(&self) -> Outcome {
        match self.last_outcome.load(Ordering::Relaxed) {
            1 => Outcome::Ok,
            2 => Outcome::LocalUnreachable,
            3 => Outcome::AgentOffline,
            4 => Outcome::TimedOut,
            _ => Outcome::None,
        }
    }
}

/// Upper bounds of [`Latency`]'s buckets, in milliseconds; one more bucket holds the rest.
pub const LATENCY_BUCKETS_MS: [u64; 14] = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1_000, 2_500, 5_000, 10_000, 30_000];

/// How long answers took, counted in fixed buckets: one atomic increment per answer, and what
/// Prometheus calls a histogram.
#[derive(Debug, Default)]
pub struct Latency {
    /// Answers per bucket of [`LATENCY_BUCKETS_MS`] (not cumulative), the last for longer ones.
    pub buckets: [AtomicU64; LATENCY_BUCKETS_MS.len() + 1],
    /// All of them added up, in microseconds.
    pub sum_micros: AtomicU64,
}

impl Latency {
    pub fn record(&self, took: Duration) {
        let micros = u64::try_from(took.as_micros()).unwrap_or(u64::MAX);
        let i = LATENCY_BUCKETS_MS.iter().position(|ms| micros <= ms * 1000).unwrap_or(LATENCY_BUCKETS_MS.len());
        self.buckets[i].fetch_add(1, Ordering::Relaxed);
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }
}

#[derive(Debug, Default)]
pub struct RouteTable {
    pub by_host: HashMap<String, Arc<Route>>,
    /// Port tunnels, by protocol and public port.
    pub by_port: HashMap<(Kind, u16), Arc<Route>>,
    /// SSH tunnels, by name, which the gateway, browser terminals and `magicpipes up` reach. Not
    /// one on a private name or kept private ([`Route::up_only`]): that one is in `by_connect`.
    pub by_ssh: HashMap<String, Arc<Route>>,
    /// Private TCP and UDP tunnels, which `magicpipes up` reaches, and desktops, which it and
    /// browser desktops do, by name; and SSH tunnels and desktops on a private name or kept private,
    /// and websites reached only through `up` (the same route as in `by_host`), which only `up`
    /// reaches.
    pub by_connect: HashMap<String, (Kind, Arc<Route>)>,
    /// Active users, by id, for private tunnels: who a tunnel cookie stands for now.
    pub users: HashMap<String, TunnelUser>,
    /// Public keys for the SSH gateway, by SHA-256 fingerprint.
    pub ssh_keys: HashMap<String, GatewayKey>,
    /// For each domain with a web tunnel's hostname, a registered hostname or a wildcard's names
    /// below it, how many there are: an application's cookie for such a domain would reach them
    /// ([`RouteTable::count_below`]).
    pub below: HashMap<String, u32>,
}

impl RouteTable {
    /// Counts `hostnames` (a wildcard as `*.<domain>`) in [`RouteTable::below`] under each domain
    /// above them.
    pub fn count_below<'a>(&mut self, hostnames: impl IntoIterator<Item = &'a str>) {
        let unique: std::collections::HashSet<&str> = hostnames.into_iter().collect();
        for host in unique {
            for (i, b) in host.bytes().enumerate() {
                if b == b'.'
                    && let Some(domain) = host.get(i + 1..).filter(|d| !d.is_empty())
                {
                    *self.below.entry(domain.to_string()).or_default() += 1;
                }
            }
        }
    }
}

/// A public key the SSH gateway knows, and whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayKey {
    pub id: String,
    pub user_id: String,
}

/// A user as private tunnels see them: current role and tags, and the time before which their
/// cookies no longer count ("sign out everywhere", password changes).
#[derive(Debug, Clone)]
pub struct TunnelUser {
    pub email: String,
    pub principal: Principal,
    pub valid_after: i64,
}

#[derive(Clone)]
pub struct ProxySettings {
    pub upstream_response_timeout: Duration,
    pub websocket_idle_timeout: Duration,
    pub stream_open_timeout: Duration,
    pub ports: PortSettings,
    /// Names under this domain mean the same to the SSH gateway as the bare name.
    pub base_domain: String,
    /// Where people reach the SSH gateway (`Config::ssh_address`).
    pub ssh_address: Option<String>,
    pub trusted_proxies: TrustedProxies,
    /// Where private tunnels send browsers to sign in, e.g. `https://example.com:8443`.
    pub management_url: String,
    /// The management hostname, which connect passes are bound to.
    pub management_host: String,
    /// How long a private tunnel's cookie lasts.
    pub tunnel_cookie_ttl_secs: i64,
    /// Hostnames an application's cookies may not reach (`public.allow_cookie_domain`): everything
    /// under the base domain, and the management host.
    pub shared_domains: Vec<String>,
    /// What an authenticating proxy may have added, which is no application's business.
    pub identity_headers: Vec<http::HeaderName>,
    pub signer: Signer,
}

impl ProxySettings {
    pub fn from_config(cfg: &Config, signer: Signer) -> Self {
        let management_url = match cfg.management.listen.port() {
            443 => format!("https://{}", cfg.management.hostname),
            port => format!("https://{}:{port}", cfg.management.hostname),
        };
        Self {
            management_url,
            management_host: cfg.management.hostname.clone(),
            tunnel_cookie_ttl_secs: cfg.users.session_max_age_secs as i64,
            shared_domains: if cfg.public.allow_cookie_domain { Vec::new() } else { vec![cfg.base_domain.clone(), cfg.management.hostname.clone()] },
            identity_headers: cfg.proxy_auth.as_ref().map(|p| p.identity_headers()).unwrap_or_default(),
            signer,
            upstream_response_timeout: Duration::from_secs(cfg.public.upstream_response_timeout_secs),
            websocket_idle_timeout: Duration::from_secs(cfg.public.websocket_idle_timeout_secs),
            stream_open_timeout: Duration::from_secs(10),
            ports: PortSettings::from_config(&cfg.ports),
            base_domain: cfg.base_domain.clone(),
            ssh_address: cfg.ssh_address(),
            trusted_proxies: cfg.trusted_proxies(),
        }
    }
}

pub struct DataPlane {
    routes: RwLock<Arc<RouteTable>>,
    settings: ProxySettings,
    /// Bound port listeners; cancelling a token closes that listener.
    listeners: Mutex<HashMap<(Kind, u16), ports::Listening>>,
    /// Ports in the route table that could not be bound, with the reason.
    bind_errors: Mutex<HashMap<(Kind, u16), String>>,
    tcp_permits: Arc<Semaphore>,
    /// What one member's tunnels and one client address hold of them, on the public ports.
    port_shares: ports::Shares,
    /// Cancelled at shutdown: closes every port listener.
    shutdown: CancellationToken,
    me: Weak<DataPlane>,
    /// Bumped on every publish, so long-lived connections to private tunnels recheck access.
    generation: watch::Sender<u64>,
    /// Nonces of sign-in codes already used, per user, with when they were seen (bounded per
    /// user and in total, 65 s each).
    used_codes: Mutex<HashMap<String, HashMap<String, std::time::Instant>>>,
    /// Idle HTTP connections to agents, for the next request to the same tunnel.
    pool: pool::Pool<proxy::Progress<hyper::body::Incoming>>,
    /// The threads that carry traffic. `None` only in unit tests without a runtime.
    traffic: Option<tokio::runtime::Handle>,
    /// What the SSH gateway reports to the control plane, which is free to write it down. Traffic
    /// doesn't wait for this: when it's full, reports are dropped and counted in
    /// `ssh_reports_dropped`, which the control plane writes down (SEC-070).
    ssh_reports: mpsc::Sender<ssh::Report>,
    ssh_reports_dropped: std::sync::atomic::AtomicU64,
    ssh_reports_rx: Mutex<Option<mpsc::Receiver<ssh::Report>>>,
    /// The fingerprint of the SSH gateway's host key, once it has one.
    ssh_fingerprint: std::sync::OnceLock<String>,
    /// The SSH certificate authority browser terminals log in with, when the gateway is on.
    ssh_ca: std::sync::OnceLock<Arc<russh::keys::PrivateKey>>,
    terminals: terminal::Limits,
    desktops: terminal::Limits,
    /// Connections with a connect pass (`magicpipes up`) per person.
    connections: connect::Limits,
    /// What websites through `up` take from the public HTTPS listener, once it runs.
    websites: std::sync::OnceLock<connect::WebsiteSite>,
    /// Just after taking over from an older version: the machines connected to it, which are on
    /// their way here, and until when a request for one of their tunnels waits for it.
    hold: Mutex<Option<Hold>>,
    /// Requests waiting that way, at most.
    holding: Arc<Semaphore>,
}

struct Hold {
    agents: std::collections::HashSet<String>,
    until: tokio::time::Instant,
}

/// Requests that may wait at once for their machine after a handover; more fail as offline.
const MAX_HELD: usize = 4096;

impl DataPlane {
    /// Call on the threads that are to carry traffic.
    pub fn new(settings: ProxySettings, shutdown: CancellationToken) -> Arc<Self> {
        let traffic = tokio::runtime::Handle::try_current().ok();
        let (ssh_reports, ssh_reports_rx) = mpsc::channel(ssh::REPORT_QUEUE);
        let dp = Arc::new_cyclic(|me| Self {
            routes: RwLock::new(Arc::new(RouteTable::default())),
            tcp_permits: Arc::new(Semaphore::new(settings.ports.max_connections)),
            port_shares: ports::Shares::default(),
            settings,
            listeners: Mutex::default(),
            bind_errors: Mutex::default(),
            shutdown,
            me: me.clone(),
            generation: watch::Sender::new(0),
            used_codes: Mutex::default(),
            pool: pool::Pool::default(),
            traffic,
            ssh_reports,
            ssh_reports_dropped: std::sync::atomic::AtomicU64::new(0),
            ssh_reports_rx: Mutex::new(Some(ssh_reports_rx)),
            ssh_fingerprint: std::sync::OnceLock::new(),
            ssh_ca: std::sync::OnceLock::new(),
            terminals: terminal::Limits::default(),
            desktops: terminal::Limits::default(),
            connections: connect::Limits::default(),
            websites: std::sync::OnceLock::new(),
            hold: Mutex::new(None),
            holding: Arc::new(Semaphore::new(MAX_HELD)),
        });
        // Closes idle pooled connections that timed out, until shutdown. (Without a runtime, in
        // unit tests, nothing is pooled anyway.)
        if let Some(rt) = &dp.traffic {
            let (me, stop) = (Arc::downgrade(&dp), dp.shutdown.clone());
            rt.spawn(async move {
                let mut tick = tokio::time::interval(pool::IDLE_TIMEOUT / 2);
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = tick.tick() => match me.upgrade() {
                            Some(dp) => dp.pool.sweep(),
                            None => return,
                        },
                    }
                }
            });
        }
        dp
    }

    /// Hands a report to the control plane without waiting; one that doesn't fit is counted.
    pub(crate) fn report(&self, report: ssh::Report) {
        if self.ssh_reports.try_send(report).is_err() {
            self.ssh_reports_dropped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// How many reports didn't fit since the last call.
    pub fn dropped_reports(&self) -> u64 {
        self.ssh_reports_dropped.swap(0, std::sync::atomic::Ordering::Relaxed)
    }

    /// The SSH gateway's reports, for the control plane; `None` after the first call.
    pub fn take_ssh_reports(&self) -> Option<mpsc::Receiver<ssh::Report>> {
        self.ssh_reports_rx.lock().unwrap_or_else(|e| e.into_inner()).take()
    }

    /// Gives browser terminals their certificate authority (at startup, with the gateway).
    pub fn set_ssh_ca(&self, ca: russh::keys::PrivateKey) {
        let _ = self.ssh_ca.set(Arc::new(ca));
    }

    /// The certificate authority's public key, as a line for sshd (`TrustedUserCAKeys`).
    pub fn ssh_ca_public(&self) -> Option<String> {
        self.ssh_ca.get()?.public_key().to_openssh().ok()
    }

    /// The fingerprint of the SSH gateway's host key; `None` unless it's on.
    pub fn ssh_fingerprint(&self) -> Option<&str> {
        self.ssh_fingerprint.get().map(String::as_str)
    }

    pub fn signer(&self) -> &Signer {
        &self.settings.signer
    }

    /// Runs `f` so that what it spawns or binds belongs to the traffic threads, wherever this is
    /// called from: the control plane opens ports and starts agents' sessions.
    pub fn on_traffic_threads<T>(&self, f: impl FnOnce() -> T) -> T {
        let _traffic = self.traffic.as_ref().map(tokio::runtime::Handle::enter);
        f()
    }

    /// For the control plane's tests: whether a long-lived connection to the tunnel at `host`, opened
    /// by `user` (signed in at `issued_at`) or by nobody in particular, on a public listener or
    /// `through` `magicpipes up`, would go on in the published table ([`gate::still_admitted`]).
    #[cfg(test)]
    pub(crate) fn still_admitted(&self, host: &str, user: Option<(&str, i64)>, client: std::net::IpAddr, through: bool) -> bool {
        let table = self.table();
        let Some(tunnel) = table.by_host.get(host).map(|r| r.tunnel_id.clone()) else { return false };
        let who = match user {
            None => None,
            Some((id, issued_at)) => match table.users.get(id) {
                Some(u) => Some(gate::Admitted { user: u.clone(), user_id: id.to_string(), issued_at, expires_at: i64::MAX }),
                None => return false,
            },
        };
        gate::still_admitted(&table, host, &tunnel, who.as_ref(), client, through)
    }

    /// Lets websites reached only through `up` be served, with what they take from the public HTTPS
    /// listener (at startup, as it starts).
    pub fn set_website_site(&self, site: connect::WebsiteSite) {
        let _ = self.websites.set(site);
    }

    /// The published table. Crate-wide so the control plane's tests can see what was published.
    pub(crate) fn table(&self) -> Arc<RouteTable> {
        self.routes.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Marks a sign-in code's nonce as used; false if it was already. Kept per user, so one
    /// account signing in over and over can only use up its own share.
    fn use_code(&self, user_id: &str, nonce: &str) -> bool {
        // More sign-ins than this within a code's lifetime is a script, not a person.
        const PER_USER: usize = 32;
        // Codes are signed for real users, so this bounds memory, not who may sign in.
        const MAX_USERS: usize = 10_000;
        let mut used = self.used_codes.lock().unwrap_or_else(|e| e.into_inner());
        let ttl = Duration::from_secs(crate::tunnel_auth::CODE_TTL_SECS as u64 + 5);
        if !used.contains_key(user_id) && used.len() >= MAX_USERS {
            used.retain(|_, codes| {
                codes.retain(|_, at| at.elapsed() < ttl);
                !codes.is_empty()
            });
            if used.len() >= MAX_USERS {
                return false;
            }
        }
        let codes = used.entry(user_id.to_string()).or_default();
        if codes.len() >= PER_USER {
            codes.retain(|_, at| at.elapsed() < ttl);
            if codes.len() >= PER_USER {
                return false;
            }
        }
        codes.insert(nonce.to_string(), std::time::Instant::now()).is_none()
    }

    /// [`DataPlane::with_room`] on the agent's connection with the most room, and when nothing is
    /// idle to close but pooled connections are on their way back, on any of its connections, waits
    /// for one to come back ([`pool::RETURN_WAIT`] at most), which makes room, and picks again. For
    /// a stream of its own; a pooled request reuses what comes back instead.
    async fn with_room_or_wait<F, Fut>(&self, agent: &AgentLink, open: F) -> std::io::Result<MuxStream>
    where
        F: Fn(MuxHandle) -> Fut,
        Fut: Future<Output = std::io::Result<MuxStream>>,
    {
        let deadline = tokio::time::Instant::now() + pool::RETURN_WAIT;
        loop {
            let session = agent.pick().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "agent disconnected"))?;
            let seen = session.returns();
            match self.with_room(session, || open(session.clone())).await {
                // The one with the most room is full: so are the others.
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && session.data_streams_full() => {
                    if !session.wait_for_return(seen, deadline).await {
                        return Err(e);
                    }
                }
                other => return other,
            }
        }
    }

    /// Opens a stream with `open`. When the session's data streams are used up, idle pooled
    /// connections on it are closed to make room; a closed connection gives its stream back once
    /// its task notices, so this waits a moment between tries. A client over its own share gets
    /// no such help, and closes nothing.
    async fn with_room<F, Fut>(&self, session: &MuxHandle, open: F) -> std::io::Result<MuxStream>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = std::io::Result<MuxStream>>,
    {
        let mut tries = 0;
        loop {
            match open().await {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && tries < 3 && session.data_streams_full() && self.pool.evict(session) => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                other => return other,
            }
        }
    }

    /// Atomically replaces the routing table (called by the control plane only), then binds the
    /// listeners of new port routes and closes those of removed ones.
    pub fn publish(&self, table: RouteTable) {
        let keys: Vec<(Kind, u16)> = table.by_port.keys().copied().collect();
        *self.routes.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(table);
        self.generation.send_modify(|g| *g += 1);
        self.listeners.lock().unwrap_or_else(|e| e.into_inner()).retain(|key, listening| {
            let keep = keys.contains(key);
            if !keep {
                listening.stop.cancel();
                tracing::info!(kind = %key.0, port = key.1, "port closed");
            }
            keep
        });
        let mut errors = self.bind_errors.lock().unwrap_or_else(|e| e.into_inner());
        errors.clear();
        for (kind, port) in keys {
            if let Err(e) = self.bind_port(kind, port) {
                tracing::error!(%kind, port, error = %e, "could not open port");
                errors.insert((kind, port), e.to_string());
            }
        }
    }

    pub fn lookup(&self, host: &str) -> Option<Arc<Route>> {
        let table = self.routes.read().unwrap_or_else(|e| e.into_inner()).clone();
        table.by_host.get(host).cloned()
    }

    pub fn lookup_port(&self, kind: Kind, port: u16) -> Option<Arc<Route>> {
        let table = self.routes.read().unwrap_or_else(|e| e.into_inner()).clone();
        table.by_port.get(&(kind, port)).cloned()
    }

    /// Why a port tunnel's port is not open, if it is not.
    pub fn bind_error(&self, kind: Kind, port: u16) -> Option<String> {
        self.bind_errors.lock().unwrap_or_else(|e| e.into_inner()).get(&(kind, port)).cloned()
    }

    /// Opens the listener for a public port unless it is already open. Called before a port
    /// tunnel is registered, so that a port taken by another program fails the registration.
    pub fn bind_port(&self, kind: Kind, port: u16) -> std::io::Result<()> {
        let mut listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        if listeners.contains_key(&(kind, port)) {
            return Ok(());
        }
        let me = self.me.upgrade().ok_or_else(|| std::io::Error::other("server is shutting down"))?;
        let stop = self.shutdown.child_token();
        let listening = self.on_traffic_threads(|| ports::listen(me, kind, port, stop.clone()))?;
        listeners.insert((kind, port), listening);
        tracing::info!(%kind, port, "port open");
        Ok(())
    }

    /// The open port listeners, to hand to a new version of the server (`handover`), named as
    /// [`ports::fd_name`] names them.
    #[cfg(unix)]
    pub fn port_fds(&self) -> Vec<(String, std::os::fd::RawFd)> {
        use std::os::fd::AsRawFd;
        let listeners = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
        listeners.iter().filter_map(|((kind, port), l)| l.fd.as_ref().map(|fd| (ports::fd_name(*kind, *port), fd.as_raw_fd()))).collect()
    }

    /// This server is handing over to a new version: it keeps no idle connection to an agent, so
    /// each agent connection goes idle once its requests are done, and can be closed.
    pub fn stop_pooling(&self) {
        self.pool.close();
    }

    /// After taking over from an older version: requests for the tunnels of `agents`, which were
    /// connected to it, wait up to `for_how_long` for them to connect here instead of failing.
    pub fn hold_for(&self, agents: std::collections::HashSet<String>, for_how_long: Duration) {
        *self.hold.lock().unwrap_or_else(|e| e.into_inner()) = Some(Hold { agents, until: tokio::time::Instant::now() + for_how_long });
    }

    /// For a route whose machine isn't connected: if it's one the handover is waiting for, waits
    /// for it (as [`DataPlane::hold_for`] allows), and gives the route again, as `again` finds it,
    /// with its machine. `None` if it doesn't come, or isn't one to wait for.
    pub async fn wait_for_agent(&self, route: &Route, again: impl Fn(&DataPlane) -> Option<Arc<Route>>) -> Option<(Arc<Route>, AgentLink)> {
        let until = {
            let hold = self.hold.lock().unwrap_or_else(|e| e.into_inner());
            match &*hold {
                Some(h) if tokio::time::Instant::now() < h.until && h.agents.contains(&route.access.authz.agent_id) => h.until,
                _ => return None,
            }
        };
        let _waiting = self.holding.try_acquire().ok()?;
        // Subscribed before looking, so a publish in between isn't missed.
        let mut published = self.generation.subscribe();
        loop {
            if let Some(r) = again(self)
                && let Some(agent) = r.agent.clone().filter(AgentLink::is_online)
            {
                return Some((r, agent));
            }
            match tokio::time::timeout_at(until, published.changed()).await {
                Ok(Ok(())) => continue,
                _ => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hyper::body::Incoming;
    use hyper_util::rt::TokioIo;
    use magicpipes_core::mux::{self, MAX_DATA_STREAMS, MAX_DATA_STREAMS_PER_CLIENT, Mode};

    use super::*;

    const WAIT: Duration = Duration::from_secs(5);

    #[test]
    fn answers_fall_in_their_buckets_and_failures_count_by_cause() {
        let stats = RouteStats::default();
        for ms in [0, 1, 3, 30_000, 31_000] {
            stats.latency.record(Duration::from_millis(ms));
        }
        let counts: Vec<u64> = stats.latency.buckets.iter().map(|b| b.load(Ordering::Relaxed)).collect();
        // Up to 1 ms: two (bounds are inclusive), up to 5 ms: one, up to 30 s: one, longer: one.
        assert_eq!(counts, [2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1]);
        assert_eq!(stats.latency.sum_micros.load(Ordering::Relaxed), 61_004_000);

        for o in [Outcome::Ok, Outcome::AgentOffline, Outcome::LocalUnreachable, Outcome::LocalUnreachable, Outcome::TimedOut] {
            stats.record(o);
        }
        stats.refuse();
        let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let counted = (n(&stats.requests), n(&stats.upstream_errors), n(&stats.offline), n(&stats.unreachable), n(&stats.timed_out), n(&stats.refused));
        assert_eq!(counted, (5, 4, 1, 2, 1, 1), "a refusal isn't a request");
        assert_eq!(stats.last_outcome(), Outcome::TimedOut);
    }

    #[tokio::test]
    async fn idle_connections_make_room_for_new_streams() {
        let cfg: Config = toml::from_str("base_domain = \"t.test\"\n[management]\nhostname = \"m.t.test\"\n[tls]\nmode = \"dev-ca\"").unwrap();
        let dp = DataPlane::new(ProxySettings::from_config(&cfg, Signer::for_tests()), CancellationToken::new());
        let (a, b) = tokio::io::duplex(1 << 16);
        let (session, _rpcs) = mux::spawn(a, Mode::Server);
        let (_agent, mut inbound) = mux::spawn(b, Mode::Client);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(s) = inbound.recv().await {
                held.push(s);
            }
        });
        let idle = || async {
            let stream = session.open_shared(WAIT).await.unwrap();
            let (sender, conn) = hyper::client::conn::http1::handshake::<_, proxy::Progress<Incoming>>(TokioIo::new(stream)).await.unwrap();
            tokio::spawn(conn);
            dp.pool.put("tn_a", session.clone(), 0, sender);
        };
        idle().await;

        // A client over its own share closes nobody's idle connections.
        let busy: IpAddr = "203.0.113.1".parse().unwrap();
        let uses: Vec<_> = (0..MAX_DATA_STREAMS_PER_CLIENT).map(|_| session.client_use(busy).unwrap()).collect();
        assert_eq!(dp.with_room(&session, || session.open_data(WAIT, busy)).await.err().unwrap().kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(dp.pool.len(), 1);
        drop(uses);

        // Idle connections filling the budget don't stop a WebSocket or a port connection.
        for _ in 1..MAX_DATA_STREAMS {
            idle().await;
        }
        assert!(session.data_streams_full());
        let client: IpAddr = "203.0.113.2".parse().unwrap();
        assert_eq!(session.open_data(WAIT, client).await.err().unwrap().kind(), std::io::ErrorKind::WouldBlock);
        assert!(dp.with_room(&session, || session.open_data(WAIT, client)).await.is_ok());
        assert!(dp.pool.len() < MAX_DATA_STREAMS);
    }

    /// Under load, finished requests' connections hold the session's streams until their tasks
    /// put them back, and nothing is idle: a new stream waits for one, rather than being refused.
    #[tokio::test]
    async fn connections_on_their_way_back_make_room() {
        let cfg: Config = toml::from_str("base_domain = \"t.test\"\n[management]\nhostname = \"m.t.test\"\n[tls]\nmode = \"dev-ca\"").unwrap();
        let dp = DataPlane::new(ProxySettings::from_config(&cfg, Signer::for_tests()), CancellationToken::new());
        let (a, b) = tokio::io::duplex(1 << 16);
        let (session, _rpcs) = mux::spawn(a, Mode::Server);
        let (_agent, mut inbound) = mux::spawn(b, Mode::Client);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(s) = inbound.recv().await {
                held.push(s);
            }
        });
        let mut lent = Vec::new();
        for _ in 0..MAX_DATA_STREAMS {
            let stream = session.open_shared(WAIT).await.unwrap();
            let (sender, conn) = hyper::client::conn::http1::handshake::<_, proxy::Progress<Incoming>>(TokioIo::new(stream)).await.unwrap();
            tokio::spawn(conn);
            session.lend();
            lent.push(sender);
        }
        assert!(session.data_streams_full() && dp.pool.len() == 0);

        let client: IpAddr = "203.0.113.2".parse().unwrap();
        let opening = tokio::spawn({
            let (dp, agent) = (dp.clone(), AgentLink::new(vec![session.clone()]));
            async move { dp.with_room_or_wait(&agent, move |s| async move { s.open_data(WAIT, client).await }).await.map(drop) }
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!opening.is_finished(), "refused while connections were on their way back");
        // One comes back to the pool: it's closed to make room, and the stream opens.
        dp.pool.put("tn_a", session.clone(), 0, lent.pop().unwrap());
        session.came_back();
        assert!(tokio::time::timeout(WAIT, opening).await.unwrap().unwrap().is_ok());
    }

    /// A session to an agent that accepts every stream and holds it.
    fn lane() -> MuxHandle {
        let (a, b) = tokio::io::duplex(1 << 16);
        let (session, _rpcs) = mux::spawn(a, Mode::Server);
        let (_agent, mut inbound) = mux::spawn(b, Mode::Client);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(s) = inbound.recv().await {
                held.push(s);
            }
        });
        session
    }

    /// An agent's streams go on whichever of its connections has the most room: a full one, or a
    /// closed one, sends them to the others, and one coming back anywhere lets a waiting stream in.
    #[tokio::test]
    async fn streams_go_where_an_agents_connections_have_room() {
        let cfg: Config = toml::from_str("base_domain = \"t.test\"\n[management]\nhostname = \"m.t.test\"\n[tls]\nmode = \"dev-ca\"").unwrap();
        let dp = DataPlane::new(ProxySettings::from_config(&cfg, Signer::for_tests()), CancellationToken::new());
        let first = lane();
        let second = lane().join(&first);
        let agent = AgentLink::new(vec![first.clone(), second.clone()]);
        // Fill the first connection; the agent still has room on the second.
        let mut held: Vec<MuxStream> = Vec::new();
        for _ in 0..MAX_DATA_STREAMS {
            held.push(first.open_shared(WAIT).await.unwrap());
        }
        assert!(first.data_streams_full());
        assert!(agent.pick().unwrap().same_session(&second), "the one with room");
        let client: IpAddr = "203.0.113.3".parse().unwrap();
        let s = dp.with_room_or_wait(&agent, move |s| async move { s.open_data(WAIT, client).await }).await.unwrap();
        assert_eq!(second.data_streams(), 1, "it went on the second");
        held.push(s);

        // Both full, with pooled connections on their way back: one coming back on the second wakes
        // a stream waiting on the first, which then goes where the room is.
        while !second.data_streams_full() {
            held.push(second.open_shared(WAIT).await.unwrap());
        }
        first.lend();
        let waiting = tokio::spawn({
            let (dp, agent) = (dp.clone(), agent.clone());
            async move { dp.with_room_or_wait(&agent, move |s| async move { s.open_data(WAIT, client).await }).await.map(drop) }
        });
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(!waiting.is_finished(), "nothing to take yet");
        // The second gives a stream back, as a connection does when it's closed, and says so.
        held.pop();
        second.came_back();
        assert!(tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap().is_ok());

        // A closed connection takes no streams; the agent is online while one is open.
        drop(held);
        first.close();
        tokio::time::timeout(WAIT, first.closed()).await.unwrap();
        assert!(agent.is_online() && agent.pick().unwrap().same_session(&second));
        second.close();
        tokio::time::timeout(WAIT, second.closed()).await.unwrap();
        assert!(!agent.is_online() && agent.pick().is_none());
    }
}
