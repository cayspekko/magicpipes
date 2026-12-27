//! Agent control path: keeps authenticated sessions to the server, reconnects with exponential
//! backoff, restores registrations after every reconnect and offers RPCs.
//!
//! The agent holds several connections ("lanes", [`DEFAULT_CONNECTIONS`] unless configured), each a
//! session of its own: the server spreads streams across them, and losing one leaves the others
//! serving while it reconnects. They're equal: any carries RPCs, each pings and reconnects by itself.
//! Only the first connects before the server is known to keep an agent's connections together
//! (protocol 9); an older one would let each new connection replace the last.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::anyhow;
use bytes::Bytes;
use http::{Request, StatusCode, header};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::mux::{self, Mode, MuxHandle, MuxStream};
use magicpipes_core::proto::{
    self, AGENT_CONNECT_PATH, CONNECTIONS_PROTOCOL, INSTANCE_HEADER, MAX_CONNECTIONS, PROTOCOL_HEADER, PROTOCOL_VERSION, REMOTE_UPGRADE_HEADER,
    REPLACES_HEADER, RegisterTunnel, Request as Rpc, Response as RpcResponse, UPGRADE_PROTOCOL, VERSION_HEADER, Visibility,
};
use rustls::ClientConfig;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;

use super::forward;
use super::tunnels::{Registration, Tunnels};
use crate::https;
use crate::state::{AgentConfig, LocalTunnel};

const PING_INTERVAL: Duration = Duration::from_secs(15);
const PING_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A connection the server asked to replace stays until the server closes it, which it does once
/// what's on it is done (at most its `upgrades.drain_secs`, up to an hour); this is the backstop.
const RETIRE_WITHIN: Duration = Duration::from_secs(2 * 3600);
/// A session that lasted this long resets the reconnect backoff; a shorter one (the server closing
/// it at once, say, or another machine with the same credentials) keeps it growing.
const STABLE_SESSION: Duration = Duration::from_secs(30);
/// How long a lane the server has no room for waits before asking again while the agent's other
/// connections serve: the first wait, doubled after each refusal up to the last. Long, since a
/// server configured to keep fewer than the agent wants says the same each time; short enough that
/// an agent that came back while the server still counted its old connections (until it notices
/// they're gone, up to its `agents.session_timeout_secs` after their last ping) gets the rest back
/// before the server's "Fewer connections" alert (5 minutes).
const ROOM_RETRY_FIRST: Duration = Duration::from_secs(60);
const ROOM_RETRY_MAX: Duration = Duration::from_secs(600);
/// What a refused agent with no connection says it's waiting for.
const STILL_COUNTED: &str =
    "the server has no room for another connection of this agent's: it still counts earlier ones, until it notices they're gone";
/// Connections held to a server that keeps them together, unless `MAGICPIPES_CONNECTIONS` or
/// `connections` in config.json says otherwise.
pub const DEFAULT_CONNECTIONS: usize = 4;

/// Whether lane `lane` may connect, given the protocol of the server the latest connection reached
/// (0 before any): the first always may; the others only to a server that keeps an agent's
/// connections together, since an older one lets each new connection replace the last.
fn may_connect(lane: usize, reached: u32) -> bool {
    lane == 0 || reached >= CONNECTIONS_PROTOCOL
}

/// How many connections to hold: the environment's choice, else the configuration's, else the
/// default; always between 1 and [`MAX_CONNECTIONS`].
pub fn connections_wanted(configured: Option<u8>, env: Option<&str>) -> usize {
    let asked = env.and_then(|v| v.trim().parse::<usize>().ok()).or(configured.map(usize::from)).unwrap_or(DEFAULT_CONNECTIONS);
    asked.clamp(1, MAX_CONNECTIONS)
}

#[derive(Clone, Debug)]
pub enum ConnState {
    Connecting { attempt: u32, last_error: Option<String> },
    /// `server_protocol`: the server's protocol version (`proto::PROTOCOL_VERSION`).
    Connected { handle: MuxHandle, since: i64, server_protocol: u32 },
    /// The server rejected our credentials; retried slowly in case of a transient server issue.
    Unauthorized(String),
}

pub struct Session {
    cfg: AgentConfig,
    tls: Arc<ClientConfig>,
    tunnels: Arc<Tunnels>,
    state: watch::Sender<ConnState>,
    /// Held while registering a tunnel (`add`, and restoring after a reconnect), so the two never
    /// interleave and an older copy of a tunnel's settings can't overwrite a newer one.
    pub register_lock: tokio::sync::Mutex<()>,
    /// Sent on every connection, so the server keeps this run's together: random per run.
    instance: String,
    /// The open connection of each lane.
    lanes: Mutex<Vec<Option<MuxHandle>>>,
    /// The protocol of the server the latest connection reached (0 before any): lanes past the
    /// first wait for one that keeps connections together.
    reached: watch::Sender<u32>,
    /// Re-registering the tunnels after the agent was offline; stopped if it goes offline again.
    restoring: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// The run of this agent this one takes over from (an upgrade), sent on every connection.
    replaces: Option<String>,
    /// Where the server's request to upgrade goes, if this machine's user allows it.
    upgrades: Mutex<Option<mpsc::Sender<()>>>,
    /// Streams under way on any connection.
    active: Arc<std::sync::atomic::AtomicUsize>,
    /// The port of the server's tunnels' public addresses, 0 until the server has said: from
    /// config.json, or else the first a connection is told (see [`Session::learn_public_port`]).
    public_port: std::sync::atomic::AtomicU32,
}

/// How a connection ended.
enum Served {
    /// Lost or closed.
    Ended,
    /// The server asked for a new one (protocol 12); this one stays for what's on it.
    Moving,
}

#[derive(Debug)]
pub enum RpcError {
    /// No usable session (with the reason).
    Unavailable(String),
    /// The server answered with an error.
    Server(proto::ErrorBody),
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Unavailable(m) => write!(f, "{m}"),
            RpcError::Server(e) => write!(f, "{} ({})", e.message, e.code),
        }
    }
}

impl Session {
    /// `replaces`: the instance of the run this one takes over from, at an upgrade.
    pub fn new(cfg: AgentConfig, tunnels: Arc<Tunnels>, replaces: Option<String>) -> anyhow::Result<Arc<Self>> {
        let tls = https::tls_config(cfg.ca_cert_pem.as_deref())?;
        let (state, _) = watch::channel(ConnState::Connecting { attempt: 0, last_error: None });
        let wanted = connections_wanted(cfg.connections, std::env::var("MAGICPIPES_CONNECTIONS").ok().as_deref());
        Ok(Arc::new(Self {
            public_port: std::sync::atomic::AtomicU32::new(cfg.public_port.map_or(0, u32::from)),
            cfg,
            tls,
            tunnels,
            state,
            register_lock: tokio::sync::Mutex::new(()),
            instance: magicpipes_core::secret::random_string(24),
            lanes: Mutex::new(vec![None; wanted]),
            reached: watch::Sender::new(0),
            restoring: Mutex::new(None),
            replaces,
            upgrades: Mutex::new(None),
            active: Arc::default(),
        }))
    }

    /// Which run of the agent this is, as its connections say.
    #[cfg(unix)]
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// Lets the server's requests to upgrade reach `tx`; done only where the machine's user allows
    /// it (`allow_remote_upgrade`).
    pub fn take_upgrade_requests(&self, tx: mpsc::Sender<()>) {
        *self.upgrades.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    pub fn config(&self) -> &AgentConfig {
        &self.cfg
    }

    /// The port of the server's tunnels' public addresses, once the server has said it.
    pub fn public_port(&self) -> Option<u16> {
        u16::try_from(self.public_port.load(std::sync::atomic::Ordering::Relaxed)).ok().filter(|p| *p != 0)
    }

    /// Keeps the port of public addresses the server says on a connection, the first time this
    /// machine is told one, and writes it to config.json. From then on the check after `add`
    /// connects at no other port, whatever a later answer or connection says (SEC-049): a server
    /// that turns hostile can't then send the check to a port of its choosing.
    fn learn_public_port(&self, said: Option<u16>) {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(port) = said else { return };
        match self.public_port.compare_exchange(0, u32::from(port), Relaxed, Relaxed) {
            Ok(_) => {
                tracing::info!(port, "the server's public addresses use this port; kept in config.json");
                let agent_id = self.cfg.agent_id.clone();
                // A file write: not on the session's task.
                tokio::task::spawn_blocking(move || {
                    if let Err(e) = AgentConfig::keep_public_port(&agent_id, port) {
                        tracing::warn!(error = %format!("{e:#}"), "could not write the server's public port to config.json");
                    }
                });
            }
            Err(kept) if kept != u32::from(port) => tracing::warn!(
                kept,
                said = port,
                "the server says another port for public addresses than this machine keeps; if its port changed, delete public_port from config.json and restart the agent"
            ),
            Err(_) => {}
        }
    }

    /// Streams under way on any of its connections.
    pub fn active_streams(&self) -> usize {
        self.active.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// How many connections to the server are open now.
    pub fn connections(&self) -> usize {
        self.lanes.lock().unwrap_or_else(|e| e.into_inner()).iter().flatten().filter(|h| !h.is_closed()).count()
    }

    pub fn server(&self) -> &str {
        &self.cfg.server
    }

    pub fn state(&self) -> ConnState {
        self.state.borrow().clone()
    }

    /// The connected server's protocol version.
    pub fn server_protocol(&self) -> Option<u32> {
        match &*self.state.borrow() {
            ConnState::Connected { server_protocol, .. } => Some(*server_protocol),
            _ => None,
        }
    }

    /// Runs every lane's connect/serve/reconnect loop until `shutdown`.
    pub async fn run(self: Arc<Self>, shutdown: CancellationToken) {
        let wanted = self.lanes.lock().unwrap_or_else(|e| e.into_inner()).len();
        let mut lanes = tokio::task::JoinSet::new();
        for lane in 0..wanted {
            lanes.spawn(self.clone().lane(lane, shutdown.clone()));
        }
        while lanes.join_next().await.is_some() {}
    }

    /// One connection, kept until `shutdown`, with its own backoff. Past the first, it connects
    /// only to a server known to keep an agent's connections together. One the server has no room
    /// for asks again: with the usual backoff while the agent has no connection (the server still
    /// counts ones that are gone), else rarely ([`room_backoff`]), or at once if the others go.
    async fn lane(self: Arc<Self>, lane: usize, shutdown: CancellationToken) {
        let mut attempt: u32 = 0;
        // Refusals for room in a row while the agent's other connections served.
        let mut refused: u32 = 0;
        let mut moved = false;
        loop {
            if lane > 0 && !self.server_keeps_connections(&shutdown).await {
                return;
            }
            let result = tokio::select! {
                _ = shutdown.cancelled() => return,
                r = self.connect() => r,
            };
            match result {
                Ok((handle, inbound, server_protocol)) => {
                    refused = 0;
                    self.reached.send_replace(server_protocol);
                    if !may_connect(lane, server_protocol) {
                        // The server changed under us: an older one would drop the others for this.
                        handle.close();
                        continue;
                    }
                    let started = std::time::Instant::now();
                    let served = self.serve(lane, handle, inbound, server_protocol, moved, &shutdown).await;
                    if shutdown.is_cancelled() {
                        return;
                    }
                    moved = matches!(served, Served::Moving);
                    if moved {
                        // To the server's new version, at once.
                        attempt = 0;
                        continue;
                    }
                    attempt = if started.elapsed() >= STABLE_SESSION { 0 } else { attempt.saturating_add(1) };
                    tracing::warn!(lane, attempt, "connection to the server lost; reconnecting");
                }
                Err(ConnectError::Unauthorized(msg)) => {
                    tracing::error!(error = %msg, "server rejected agent credentials; run `magicpipes login` again");
                    self.state.send_replace(ConnState::Unauthorized(msg));
                    tokio::select! {
                        _ = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    }
                    continue;
                }
                Err(ConnectError::Full) => {
                    attempt = attempt.saturating_add(1);
                    if self.connections() == 0 {
                        // Never given up: the agent would stay offline (LR-77).
                        tracing::warn!(lane, attempt, "{STILL_COUNTED}; trying again");
                        self.state.send_replace(ConnState::Connecting { attempt, last_error: Some(STILL_COUNTED.into()) });
                    } else {
                        refused = refused.saturating_add(1);
                        let wait = room_backoff(refused);
                        if refused == 1 {
                            tracing::info!(lane, retry_in_secs = wait.as_secs(), "the server has no room for another connection of this agent's; going on with fewer for now");
                        }
                        let mut state = self.state.subscribe();
                        tokio::select! {
                            _ = shutdown.cancelled() => return,
                            _ = tokio::time::sleep(wait) => continue,
                            // The others are gone: this lane may be the one to bring the agent back,
                            // after the usual backoff below.
                            _ = state.wait_for(|s| matches!(s, ConnState::Connecting { .. })) => {}
                        }
                    }
                }
                Err(ConnectError::Other(e)) => {
                    attempt = attempt.saturating_add(1);
                    let msg = format!("{e:#}");
                    tracing::warn!(lane, attempt, error = %msg, "could not connect to server");
                    if self.connections() == 0 {
                        self.state.send_replace(ConnState::Connecting { attempt, last_error: Some(msg) });
                    }
                }
            }
            let backoff = backoff(attempt);
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(backoff) => {}
            }
        }
    }

    /// Waits until a connection has reached a server that keeps an agent's connections together;
    /// `false` at shutdown.
    async fn server_keeps_connections(&self, shutdown: &CancellationToken) -> bool {
        let mut reached = self.reached.subscribe();
        tokio::select! {
            _ = shutdown.cancelled() => false,
            r = reached.wait_for(|v| may_connect(1, *v)) => r.is_ok(),
        }
    }

    /// A lane's connection is up: the agent is connected now, if it wasn't. `true` when this is
    /// the first of its connections to be up.
    fn up(&self, lane: usize, handle: &MuxHandle, server_protocol: u32) -> bool {
        let mut lanes = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        let first = lanes.iter().flatten().all(|h| h.is_closed());
        let before = lanes[lane].replace(handle.clone());
        if first {
            self.state.send_replace(ConnState::Connected { handle: handle.clone(), since: magicpipes_core::unix_now(), server_protocol });
        } else if let Some(before) = before {
            // A connection that moved: RPCs go on its replacement from now on.
            self.state.send_if_modified(|s| match s {
                ConnState::Connected { handle: h, server_protocol: p, .. } if h.same_session(&before) => {
                    *h = handle.clone();
                    *p = server_protocol;
                    true
                }
                _ => false,
            });
        }
        first
    }

    /// A connection the server asked to replace has closed: if its lane hasn't connected again
    /// meanwhile, that lane is down.
    fn retired(&self, lane: usize, handle: &MuxHandle) {
        let still = self.lanes.lock().unwrap_or_else(|e| e.into_inner())[lane].as_ref().is_some_and(|h| h.same_session(handle));
        if still {
            self.down(lane, handle);
        }
    }

    /// A lane's connection is gone. While others are open, RPCs move to one of them; with none
    /// left, the agent is offline until one comes back.
    fn down(&self, lane: usize, handle: &MuxHandle) {
        let mut lanes = self.lanes.lock().unwrap_or_else(|e| e.into_inner());
        lanes[lane] = None;
        match lanes.iter().flatten().find(|h| !h.is_closed()).cloned() {
            Some(open) => {
                self.state.send_if_modified(|s| match s {
                    ConnState::Connected { handle: h, .. } if h.same_session(handle) => {
                        *h = open;
                        true
                    }
                    _ => false,
                });
            }
            None => {
                if let Some(restoring) = self.restoring.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    restoring.abort();
                }
                self.tunnels.mark_all_pending();
                self.state.send_replace(ConnState::Connecting { attempt: 0, last_error: Some("connection lost".into()) });
            }
        }
    }

    async fn connect(&self) -> Result<(MuxHandle, mpsc::Receiver<MuxStream>, u32), ConnectError> {
        let (host, port) = https::parse_server(&self.cfg.server)?;
        let stream = https::connect(&host, port, &self.tls, None).await?;
        let mut req = Request::get(AGENT_CONNECT_PATH)
            .header(header::HOST, https::host_header(&host, port))
            .header(header::AUTHORIZATION, format!("Bearer {}", self.cfg.agent_token))
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, UPGRADE_PROTOCOL)
            .header(PROTOCOL_HEADER, PROTOCOL_VERSION)
            .header(INSTANCE_HEADER, &self.instance)
            .header(VERSION_HEADER, env!("CARGO_PKG_VERSION"))
            .header(header::USER_AGENT, concat!("magicpipes/", env!("CARGO_PKG_VERSION")));
        // Only where it can upgrade itself without a gap.
        if self.cfg.allow_remote_upgrade && cfg!(unix) {
            req = req.header(REMOTE_UPGRADE_HEADER, "1");
        }
        if let Some(old) = &self.replaces {
            req = req.header(REPLACES_HEADER, old);
        }
        let req = req.body(Full::new(Bytes::new())).map_err(|e| ConnectError::Other(e.into()))?;
        let resp = tokio::time::timeout(Duration::from_secs(15), https::send(stream, req))
            .await
            .map_err(|_| ConnectError::Other(anyhow!("server did not answer the connect request")))??;
        match resp.status() {
            StatusCode::SWITCHING_PROTOCOLS => {}
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(ConnectError::Unauthorized("agent credentials were rejected by the server".into()));
            }
            StatusCode::CONFLICT => return Err(ConnectError::Full),
            s => return Err(ConnectError::Other(anyhow!("unexpected response from server: {s}"))),
        }
        let server_protocol = proto::peer_protocol(resp.headers().get(PROTOCOL_HEADER).and_then(|v| v.to_str().ok()));
        self.learn_public_port(proto::public_port(resp.headers().get(proto::PUBLIC_PORT_HEADER).and_then(|v| v.to_str().ok())));
        let upgraded = hyper::upgrade::on(resp).await.map_err(|e| ConnectError::Other(e.into()))?;
        let (handle, inbound) = mux::spawn(TokioIo::new(upgraded), Mode::Client);
        Ok((handle, inbound, server_protocol))
    }

    /// Serves one connection until it ends, or the server asks for a new one: `moved` says this
    /// is that new one.
    async fn serve(
        self: &Arc<Self>,
        lane: usize,
        handle: MuxHandle,
        inbound: mpsc::Receiver<MuxStream>,
        server_protocol: u32,
        moved: bool,
        shutdown: &CancellationToken,
    ) -> Served {
        // The server's new version knows nothing of the tunnels' runs yet: the first lane
        // registers them again there.
        if self.up(lane, &handle, server_protocol) || (moved && lane == 0) {
            tracing::info!(server = %self.cfg.server, server_protocol, "connected to server");
            // Back from offline: the server may have lost track of the tunnels meanwhile.
            let me = self.clone();
            let restore = tokio::spawn(async move { me.restore().await });
            if let Some(old) = self.restoring.lock().unwrap_or_else(|e| e.into_inner()).replace(restore) {
                old.abort();
            }
        } else {
            tracing::debug!(lane, "another connection to the server");
        }
        let reconnect = Arc::new(tokio::sync::Notify::new());
        let asks = forward::Asks {
            reconnect: reconnect.clone(),
            upgrade: self.upgrades.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            active: self.active.clone(),
        };
        let fwd = tokio::spawn(forward::serve(inbound, self.tunnels.clone(), server_protocol, asks));

        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.tick().await;
        // A ping that times out means the connection is gone. One that fails outright is
        // tolerated once: a busy session can briefly refuse a new stream.
        let mut failed = 0;
        let mut moving = false;
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = handle.closed() => break,
                _ = reconnect.notified() => {
                    moving = true;
                    break;
                }
                _ = ping.tick() => {
                    match tokio::time::timeout(PING_TIMEOUT, rpc_on(&handle, &Rpc::Ping)).await {
                        Ok(Ok(RpcResponse::Pong)) => failed = 0,
                        Err(_) => {
                            tracing::warn!("ping timed out");
                            break;
                        }
                        Ok(other) => {
                            failed += 1;
                            tracing::warn!(result = ?other.map(|_| ()), failed, "ping failed");
                            if failed >= 2 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if moving && !shutdown.is_cancelled() {
            tracing::info!(lane, "the server is handing over to a new version; connecting to it");
            // This connection stays for what's on it, until the server closes it.
            let me = self.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = handle.closed() => {}
                    _ = tokio::time::sleep(RETIRE_WITHIN) => handle.close(),
                }
                fwd.abort();
                me.retired(lane, &handle);
            });
            return Served::Moving;
        }
        handle.close();
        fwd.abort();
        if let Some(why) = handle.failure() {
            tracing::warn!(lane, error = why, "the connection to the server failed");
        }
        self.down(lane, &handle);
        Served::Ended
    }

    /// Re-registers every local tunnel on a new session (idempotent on the server). Each one is
    /// read again under `register_lock`, so an `add` that changed it meanwhile wins.
    async fn restore(&self) {
        for id in self.tunnels.list().into_iter().map(|t| t.id) {
            let _lock = self.register_lock.lock().await;
            let Some(t) = self.tunnels.find(|t| t.id == id) else { continue };
            // A machine kept reached only through `up`, and a server from before it could keep one
            // so (rolled back, on the same database): that server reads the mark on a website only,
            // so it refuses this registration and still hands the machine to its SSH gateway and
            // to browsers. Not served there, whatever it answers.
            if t.up_only && t.kind.is_machine() && self.server_protocol().is_some_and(|v| v < proto::PRIVATE_MACHINES_PROTOCOL) {
                tracing::error!(tunnel = %t.name, "the server is older than this tunnel's level (reached only through magicpipes up); no longer serving it");
                self.tunnels.withdraw(&t.id, "the server is too old to keep it reached only through magicpipes up; it needs a newer magicpipesd".into());
                continue;
            }
            let req = RegisterTunnel {
                id: Some(t.id.clone()),
                name: Some(t.name.clone()),
                target: t.server_description(),
                kind: t.kind,
                // Keeps the port if the server had to recreate the tunnel (e.g. a restored backup).
                remote_port: t.public_port,
                allow: t.allow.clone(),
                // The server keeps the tunnel's stored visibility and tags. Sending
                // ours would replay tags an administrator may have deleted since.
                visibility: None,
                tags: Vec::new(),
                // If the server lost the tunnel, it comes back at the same custom hostname.
                hostname: t.custom_hostname.then(|| t.hostname.clone()),
                // The server keeps whether it checks the tunnel, and how.
                checks: None,
                check_path: None,
                // And whether pages of other origins may send it unsafe requests.
                cross_site: None,
            };
            match self.rpc(&Rpc::Register(req), Duration::from_secs(15)).await {
                // Never let a private tunnel come back public (e.g. after a server downgrade).
                // Never serve something other than what was added: a private tunnel the server made
                // public (after a server downgrade), or a raw port it made an HTTPS hostname. The
                // agent stops serving it even if removing it on the server fails.
                // A more closed level (a website only through `up`) is kept: it is still private.
                Ok(RpcResponse::Tunnel(info)) if t.visibility == Some(Visibility::Private) && !info.visibility.is_some_and(Visibility::is_private) => {
                    tracing::error!(tunnel = %t.name, "the server did not keep the tunnel private; no longer serving it");
                    self.tunnels.withdraw(&t.id, "the server no longer supports private tunnels".into());
                    if let Err(e) = self.rpc(&Rpc::Unregister { id: info.id }, Duration::from_secs(10)).await {
                        tracing::warn!(tunnel = %t.name, error = %e, "could not remove the tunnel on the server");
                    }
                }
                // Nor a tunnel kept reached only through `up` come back open to sign-ins from
                // anywhere, or to the SSH gateway and the browser: nothing here asks to change its
                // level, so the server changed it.
                Ok(RpcResponse::Tunnel(info)) if t.up_only && info.visibility != Some(Visibility::ClientOnly) => {
                    tracing::error!(tunnel = %t.name, "the server did not keep the tunnel reached only through magicpipes up; no longer serving it");
                    self.tunnels.withdraw(&t.id, "the server no longer keeps it reached only through magicpipes up".into());
                    if let Err(e) = self.rpc(&Rpc::Unregister { id: info.id }, Duration::from_secs(10)).await {
                        tracing::warn!(tunnel = %t.name, error = %e, "could not remove the tunnel on the server");
                    }
                }
                Ok(RpcResponse::Tunnel(info)) if t.custom_hostname && info.hostname != t.hostname => {
                    tracing::error!(tunnel = %t.name, hostname = %t.hostname, "the server did not keep the tunnel's hostname; no longer serving it");
                    self.tunnels.withdraw(&t.id, format!("the server no longer serves {}", t.hostname));
                    if let Err(e) = self.rpc(&Rpc::Unregister { id: info.id }, Duration::from_secs(10)).await {
                        tracing::warn!(tunnel = %t.name, error = %e, "could not remove the tunnel on the server");
                    }
                }
                Ok(RpcResponse::Tunnel(info)) if info.kind != t.kind => {
                    tracing::error!(tunnel = %t.name, kind = %t.kind, "the server registered the tunnel as another kind; no longer serving it");
                    self.tunnels.withdraw(&t.id, format!("the server no longer supports {} tunnels", t.kind));
                    if let Err(e) = self.rpc(&Rpc::Unregister { id: info.id }, Duration::from_secs(10)).await {
                        tracing::warn!(tunnel = %t.name, error = %e, "could not remove the tunnel on the server");
                    }
                }
                Ok(RpcResponse::Tunnel(info)) => {
                    tracing::info!(tunnel = %t.name, "tunnel restored");
                    let updated = LocalTunnel {
                        public_url: info.public_url,
                        hostname: info.hostname,
                        name: info.name,
                        public_port: info.public_port.or(t.public_port),
                        visibility: info.visibility.map(Visibility::kept),
                        tags: info.tags,
                        access: info.access,
                        owner_tag: info.owner_tag,
                        replicas: info.replicas,
                        // As the server keeps it: one kept so before can't be otherwise here (above).
                        up_only: info.visibility == Some(Visibility::ClientOnly),
                        ..t
                    };
                    self.tunnels.upsert(updated, Registration::Registered);
                }
                Err(RpcError::Server(e)) if e.is(ErrorCode::NotFound) => {
                    tracing::warn!(tunnel = %t.name, "tunnel no longer exists on the server; removing it locally");
                    self.tunnels.remove(&t.id);
                }
                Err(e) => {
                    tracing::warn!(tunnel = %t.name, error = %e, "could not restore tunnel");
                    self.tunnels.set_registration(&t.id, Registration::Failed, Some(e.to_string()));
                }
                Ok(other) => tracing::warn!(?other, "unexpected response to register"),
            }
        }
    }

    /// Waits until a session is established (or `timeout` passes).
    pub async fn wait_connected(&self, timeout: Duration) -> Result<MuxHandle, String> {
        let mut rx = self.state.subscribe();
        let res = tokio::time::timeout(timeout, async {
            loop {
                match &*rx.borrow_and_update() {
                    ConnState::Connected { handle, .. } if !handle.is_closed() => return Ok(handle.clone()),
                    ConnState::Unauthorized(m) => return Err(m.clone()),
                    _ => {}
                }
                if rx.changed().await.is_err() {
                    return Err("agent is shutting down".to_string());
                }
            }
        })
        .await;
        match res {
            Ok(r) => r,
            Err(_) => Err(match &*self.state.borrow() {
                ConnState::Connecting { last_error: Some(e), .. } => format!("could not connect to {}: {e}", self.cfg.server),
                _ => format!("timed out connecting to {}", self.cfg.server),
            }),
        }
    }

    pub async fn rpc(&self, req: &Rpc, timeout: Duration) -> Result<RpcResponse, RpcError> {
        let handle = match &*self.state.borrow() {
            ConnState::Connected { handle, .. } if !handle.is_closed() => handle.clone(),
            _ => return Err(RpcError::Unavailable("not connected to the server".into())),
        };
        match tokio::time::timeout(timeout, rpc_on(&handle, req)).await {
            Ok(Ok(RpcResponse::Error(e))) => Err(RpcError::Server(e)),
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(RpcError::Unavailable(format!("request to server failed: {e}"))),
            Err(_) => Err(RpcError::Unavailable("request to server timed out".into())),
        }
    }
}

async fn rpc_on(handle: &MuxHandle, req: &Rpc) -> anyhow::Result<RpcResponse> {
    let mut stream = handle.open(Duration::from_secs(10)).await?;
    proto::write_frame(&mut stream, req).await?;
    let resp = proto::read_frame(&mut stream).await?;
    let _ = stream.shutdown().await;
    Ok(resp)
}

enum ConnectError {
    Unauthorized(String),
    /// The server has no room for another connection of this agent's.
    Full,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for ConnectError {
    fn from(e: anyhow::Error) -> Self {
        ConnectError::Other(e)
    }
}

fn backoff(attempt: u32) -> Duration {
    if attempt == 0 {
        return Duration::from_millis(200);
    }
    jittered(Duration::from_millis(500).saturating_mul(1 << attempt.min(6)).min(MAX_BACKOFF))
}

/// The wait before a lane asks again after its `refused`th refusal for room in a row (from 1).
fn room_backoff(refused: u32) -> Duration {
    jittered(ROOM_RETRY_FIRST.saturating_mul(1 << refused.saturating_sub(1).min(4)).min(ROOM_RETRY_MAX))
}

/// `base` +-20%, so many agents don't reconnect in lockstep after a server restart.
fn jittered(base: Duration) -> Duration {
    let jitter = (magicpipes_core::secret::random_u64() % 400) as i64 - 200;
    let ms = (base.as_millis() as i64 * (1000 + jitter) / 1000).max(100) as u64;
    Duration::from_millis(ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_connection_until_the_server_keeps_them_together() {
        assert!(may_connect(0, 0), "the first finds out what the server is");
        assert!(!may_connect(1, 0) && !may_connect(3, CONNECTIONS_PROTOCOL - 1), "an older server would drop the others");
        assert!(may_connect(1, CONNECTIONS_PROTOCOL) && may_connect(7, CONNECTIONS_PROTOCOL + 1));
    }

    #[test]
    fn a_lane_without_room_asks_again_rarely_and_within_bounds() {
        let within = |d: Duration, base: Duration| d >= base * 4 / 5 && d <= base * 6 / 5;
        for _ in 0..100 {
            assert!(within(room_backoff(1), ROOM_RETRY_FIRST), "{:?}", room_backoff(1));
            assert!(within(room_backoff(2), ROOM_RETRY_FIRST * 2));
            assert!(within(room_backoff(5), ROOM_RETRY_MAX) && within(room_backoff(u32::MAX), ROOM_RETRY_MAX));
            assert!(within(room_backoff(0), ROOM_RETRY_FIRST), "never shorter than the first");
            assert!(backoff(u32::MAX) <= MAX_BACKOFF * 6 / 5);
        }
    }

    #[test]
    fn connections_come_from_the_environment_then_the_configuration() {
        assert_eq!(connections_wanted(None, None), DEFAULT_CONNECTIONS);
        assert_eq!(connections_wanted(Some(2), None), 2);
        assert_eq!(connections_wanted(Some(2), Some("6")), 6, "the environment wins, for containers");
        assert_eq!(connections_wanted(Some(3), Some("lots")), 3, "an unreadable value is ignored");
        assert_eq!((connections_wanted(Some(0), None), connections_wanted(None, Some("99"))), (1, MAX_CONNECTIONS), "kept within bounds");
    }
}
