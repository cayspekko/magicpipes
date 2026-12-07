//! Port tunnels: a TCP listener or UDP socket per allocated public port.
//!
//! Each accepted TCP connection becomes one [`ServerOpen::Data`] stream to the owning agent,
//! piped byte for byte once the agent reports [`StreamStatus::Ok`]. UDP has no connections, so each
//! client address (a "flow") gets one [`ServerOpen::Datagram`] stream carrying its datagrams in
//! both directions; a flow ends after `udp_idle_timeout` without traffic.
//!
//! Routes are looked up per connection or flow, and open connections and flows are checked again
//! on every publish, so an agent reconnecting or a tunnel changing its allow-list takes effect
//! immediately. A port stays open while its agent is offline (so no other program can take it);
//! connections then close at once and datagrams are dropped. One client address (see
//! [`client_key`]) may hold only a share of a tunnel's UDP flows.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use magicpipes_core::mux::MuxStream;
use magicpipes_core::proto::{self, Kind, ServerOpen, StreamStatus};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{AgentLink, DataPlane, Outcome, Route};
use crate::authz::Principal;
use crate::forwarded::client_key;
use crate::proxy_header;
use crate::config::PortsConfig;

#[derive(Debug, Clone)]
pub struct PortSettings {
    pub bind: IpAddr,
    pub proxy_protocol: bool,
    pub max_connections: usize,
    /// What one member's tunnels, and one client address, may hold of `max_connections`.
    pub max_per_member: usize,
    pub max_per_client: usize,
    pub tcp_idle_timeout: Option<Duration>,
    pub udp_idle_timeout: Duration,
    pub udp_max_flows: usize,
}

impl PortSettings {
    pub fn from_config(cfg: &PortsConfig) -> Self {
        let max_connections = cfg.max_connections.max(1);
        Self {
            bind: cfg.bind,
            proxy_protocol: cfg.proxy_protocol,
            max_connections,
            max_per_member: cfg.max_connections_per_member.unwrap_or_else(|| member_share(max_connections)).clamp(1, max_connections),
            max_per_client: cfg.max_connections_per_client.clamp(1, max_connections),
            tcp_idle_timeout: crate::config::optional_secs(cfg.tcp_idle_timeout_secs),
            udp_idle_timeout: Duration::from_secs(cfg.udp_idle_timeout_secs.max(1)),
            udp_max_flows: cfg.udp_max_flows.max(1),
        }
    }
}

/// Queued datagrams per UDP flow while its stream is opening or busy; more are dropped.
/// How often a listener that refuses connections over its limit says so in the log (SEC-074).
pub(super) const REFUSALS_EVERY: std::time::Duration = std::time::Duration::from_secs(10);
const FLOW_QUEUE: usize = 64;

/// The part of `udp_max_flows` one client address may hold.
fn flows_per_client(max_flows: usize) -> usize {
    (max_flows / 8).max(1)
}

/// The part of `[ports] max_connections` one member's tunnels may hold when
/// `max_connections_per_member` isn't set: a quarter, so no member's applications, however long
/// they keep connections open, leave other members' port tunnels without places (SEC-091).
fn member_share(max_connections: usize) -> usize {
    (max_connections / 4).max(1)
}

/// Open TCP connections on public ports per member and per client address (SEC-091). The pool
/// (`[ports] max_connections`) is one for every port tunnel of every machine, and a raw
/// connection has no request to end and by default no idle time-out, so without shares one
/// member whose application never closes, or one address that never hangs up, held it all.
/// Locked once when a connection opens and once when it closes, never across an `.await`.
pub(super) struct Shares {
    /// By the tunnel's owner, or by the machine when nobody owns it ([`member_key`]).
    members: Arc<Mutex<HashMap<String, usize>>>,
    clients: Arc<crate::listen::PerClient>,
    member_refusals: crate::listen::Refusals,
    client_refusals: crate::listen::Refusals,
}

impl Default for Shares {
    fn default() -> Self {
        Self {
            members: Arc::default(),
            clients: Arc::default(),
            member_refusals: crate::listen::Refusals::new(REFUSALS_EVERY),
            client_refusals: crate::listen::Refusals::new(REFUSALS_EVERY),
        }
    }
}

/// One connection counted against a member; released on drop.
struct MemberSlot(Arc<Mutex<HashMap<String, usize>>>, String);

impl Drop for MemberSlot {
    fn drop(&mut self) {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.1);
            }
        }
    }
}

/// Whose share a tunnel's connections count against: its owner's, whichever of their machines
/// serves it; a service agent, which nobody owns, has its own. The prefixes keep a user's and
/// an agent's id apart.
fn member_key(authz: &crate::authz::TunnelAuthz) -> String {
    match &authz.owner_user_id {
        Some(user) => format!("user:{user}"),
        None => format!("agent:{}", authz.agent_id),
    }
}

impl Shares {
    fn member(&self, authz: &crate::authz::TunnelAuthz, max: usize) -> Option<MemberSlot> {
        let key = member_key(authz);
        let mut map = self.members.lock().unwrap_or_else(PoisonError::into_inner);
        let n = map.entry(key.clone()).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        drop(map);
        Some(MemberSlot(self.members.clone(), key))
    }
}

/// An open port: cancelling `stop` closes it.
pub(super) struct Listening {
    pub stop: CancellationToken,
    /// Another descriptor for its socket, to hand to a new version of the server.
    #[cfg(unix)]
    pub fd: Option<std::os::fd::OwnedFd>,
}

/// What a port's socket is called when it's handed to a new version of the server.
#[cfg(unix)]
pub fn fd_name(kind: Kind, port: u16) -> String {
    format!("{kind}:{port}")
}

/// Binds `port` and serves it until `stop` is cancelled. Binding is synchronous so the caller
/// learns at once if the port is taken. A socket the older version handed over is taken instead.
pub(super) fn listen(dp: Arc<DataPlane>, kind: Kind, port: u16, stop: CancellationToken) -> io::Result<Listening> {
    let addr = SocketAddr::new(dp.settings.ports.bind, port);
    #[cfg(unix)]
    let handed = magicpipes_core::fds::take(&fd_name(kind, port));
    #[cfg(not(unix))]
    let handed: Option<std::convert::Infallible> = None;
    let dup: Option<socket2::Socket>;
    match kind {
        Kind::Tcp => {
            let std = match handed {
                #[cfg(unix)]
                Some(fd) => std::net::TcpListener::from(fd),
                // std sets SO_REUSEADDR on Unix, so a restarted server can rebind at once.
                _ => std::net::TcpListener::bind(addr)?,
            };
            std.set_nonblocking(true)?;
            dup = SockRef::from(&std).try_clone().ok();
            let listener = TcpListener::from_std(std)?;
            tokio::spawn(serve_tcp(dp, port, listener, stop.clone()));
        }
        Kind::Udp => {
            let std = match handed {
                #[cfg(unix)]
                Some(fd) => std::net::UdpSocket::from(fd),
                _ => std::net::UdpSocket::bind(addr)?,
            };
            std.set_nonblocking(true)?;
            dup = SockRef::from(&std).try_clone().ok();
            let socket = Arc::new(UdpSocket::from_std(std)?);
            tokio::spawn(serve_udp(dp, port, socket, stop.clone()));
        }
        Kind::Http | Kind::Ssh | Kind::Rdp | Kind::Vnc => return Err(io::Error::other("this kind of tunnel has no port of its own")),
    }
    #[cfg(unix)]
    let listening = Listening { stop, fd: dup.map(std::os::fd::OwnedFd::from) };
    #[cfg(not(unix))]
    let listening = {
        drop(dup);
        Listening { stop }
    };
    Ok(listening)
}

/// The route for a new connection or flow, if the client may use it and the agent is online.
/// `wait`: a TCP connection may wait a moment for a machine moving to this server after a
/// handover; a datagram can't, since one socket carries every flow.
async fn admit(dp: &DataPlane, kind: Kind, port: u16, peer: SocketAddr, wait: bool) -> Option<(Arc<Route>, AgentLink)> {
    let route = dp.lookup_port(kind, port)?;
    if !route.access.admits(&Principal::Anonymous, peer.ip()) {
        tracing::debug!(%kind, port, %peer, "client not admitted by the tunnel's access policy");
        return None;
    }
    if let Some(a) = route.agent.as_ref().filter(|a| a.is_online()) {
        let agent = a.clone();
        return Some((route, agent));
    }
    if wait && let Some(found) = dp.wait_for_agent(&route, |dp| dp.lookup_port(kind, port)).await {
        return Some(found);
    }
    route.stats.record(Outcome::AgentOffline);
    None
}

/// Returns once `peer` may no longer use the tunnel on `port`: it was removed, or its allow-list
/// no longer admits the client. Checked on every publish.
async fn revoked(dp: &DataPlane, kind: Kind, port: u16, peer: IpAddr, tunnel_id: &str) {
    let mut changes = dp.generation.subscribe();
    loop {
        let ok = dp.lookup_port(kind, port).is_some_and(|r| r.tunnel_id == tunnel_id && r.access.admits(&Principal::Anonymous, peer));
        if !ok || changes.changed().await.is_err() {
            return;
        }
    }
}

/// Opens a data stream to the agent for `client`, on its connection with the most room, and
/// waits for its status byte.
pub(super) async fn open(dp: &DataPlane, route: &Route, agent: &AgentLink, client: IpAddr, header: ServerOpen) -> Option<MuxStream> {
    opened(dp, route, agent, client, header).await.ok()
}

/// [`open`], saying why not: [`Outcome::None`] when the client's or the agent's share of streams
/// is used up, else what was counted.
pub(super) async fn opened(dp: &DataPlane, route: &Route, agent: &AgentLink, client: IpAddr, header: ServerOpen) -> Result<MuxStream, Outcome> {
    let timeout = dp.settings.stream_open_timeout;
    let key = client_key(client);
    let started = std::time::Instant::now();
    let mut stream = match dp.with_room_or_wait(agent, move |session| async move { session.open_data(timeout, key).await }).await {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            tracing::debug!(tunnel = %route.tunnel_id, %client, "agent stream budget used up; refusing");
            route.stats.refuse();
            return Err(Outcome::None);
        }
        Err(_) => {
            route.stats.record(Outcome::AgentOffline);
            return Err(Outcome::AgentOffline);
        }
    };
    let status = async {
        proto::write_frame(&mut stream, &header).await?;
        stream.read_u8().await
    };
    let outcome = match tokio::time::timeout(timeout, status).await.ok().and_then(Result::ok).and_then(StreamStatus::from_byte) {
        Some(StreamStatus::Ok) => Outcome::Ok,
        Some(StreamStatus::LocalUnreachable) => Outcome::LocalUnreachable,
        _ => Outcome::AgentOffline,
    };
    route.stats.record(outcome);
    if outcome != Outcome::Ok {
        return Err(outcome);
    }
    route.stats.latency.record(started.elapsed());
    Ok(stream)
}

async fn serve_tcp(dp: Arc<DataPlane>, port: u16, listener: TcpListener, stop: CancellationToken) {
    let refusals = crate::listen::Refusals::new(REFUSALS_EVERY);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(port, error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let Ok(permit) = dp.tcp_permits.clone().try_acquire_owned() else {
            if let Some(refused) = refusals.note() {
                tracing::warn!(port, refused, last = %peer, "too many open port connections; refusing");
            }
            continue;
        };
        let dp = dp.clone();
        tokio::spawn(async move {
            let _permit = permit;
            tcp_connection(&dp, port, tcp, peer).await;
        });
    }
}

async fn tcp_connection(dp: &DataPlane, port: u16, mut tcp: TcpStream, mut peer: SocketAddr) {
    let _ = tcp.set_nodelay(true);
    // Notices clients that vanished without closing, which would otherwise hold a stream forever.
    let _ = SockRef::from(&tcp).set_tcp_keepalive(&TcpKeepalive::new().with_time(Duration::from_secs(60)));
    if dp.settings.ports.proxy_protocol {
        match proxy_header::client_addr(&mut tcp, peer, &dp.settings.trusted_proxies).await {
            Ok(client) => peer = client,
            Err(e) => return tracing::debug!(port, %peer, error = %e, "bad PROXY header"),
        }
    }
    // The client's share first (its address is known only now, behind a proxy), then the
    // member's, which needs the route. Both are held until the connection ends.
    let Some(_client) = dp.port_shares.clients.acquire(peer.ip(), dp.settings.ports.max_per_client) else {
        if let Some(refused) = dp.port_shares.client_refusals.note() {
            tracing::warn!(port, refused, last = %peer, "too many open port connections from one client address; refusing");
        }
        return;
    };
    let Some((route, session)) = admit(dp, Kind::Tcp, port, peer, true).await else { return };
    let Some(_member) = dp.port_shares.member(&route.access.authz, dp.settings.ports.max_per_member) else {
        route.stats.refuse();
        if let Some(refused) = dp.port_shares.member_refusals.note() {
            tracing::warn!(port, refused, tunnel = %route.tunnel_id, "too many open port connections to one member's tunnels; refusing");
        }
        return;
    };
    let header = ServerOpen::Data { tunnel_id: route.tunnel_id.clone(), peer: Some(peer.to_string()) };
    let Some(stream) = open(dp, &route, &session, peer.ip(), header).await else { return };
    tokio::select! {
        _ = super::io::bridge(tcp, stream, dp.settings.ports.tcp_idle_timeout, CancellationToken::new(), route.stats.clone()) => {}
        _ = revoked(dp, Kind::Tcp, port, peer.ip(), &route.tunnel_id) => {
            tracing::debug!(port, %peer, "closing a port connection the tunnel no longer admits");
        }
    }
}

async fn serve_udp(dp: Arc<DataPlane>, port: u16, socket: Arc<UdpSocket>, stop: CancellationToken) {
    let mut flows: HashMap<SocketAddr, mpsc::Sender<Bytes>> = HashMap::new();
    let mut buf = vec![0u8; proto::MAX_DATAGRAM];
    loop {
        let (n, peer) = tokio::select! {
            _ = stop.cancelled() => return,
            r = socket.recv_from(&mut buf) => match r {
                Ok(v) => v,
                // e.g. an ICMP "port unreachable" from an earlier reply (reported on Windows).
                Err(e) => {
                    tracing::debug!(port, error = %e, "UDP receive failed");
                    continue;
                }
            },
        };
        let datagram = Bytes::copy_from_slice(&buf[..n]);
        if let Some(tx) = flows.get(&peer)
            && !tx.is_closed()
        {
            // A full queue drops the datagram, as a congested network would.
            let _ = tx.try_send(datagram);
            continue;
        }
        flows.retain(|_, tx| !tx.is_closed());
        let max = dp.settings.ports.udp_max_flows;
        if flows.len() >= max {
            tracing::debug!(port, %peer, "too many UDP clients; dropping datagram");
            continue;
        }
        let key = client_key(peer.ip());
        if flows.keys().filter(|a| client_key(a.ip()) == key).count() >= flows_per_client(max) {
            tracing::debug!(port, %peer, "too many UDP flows from this client; dropping datagram");
            continue;
        }
        let Some((route, session)) = admit(&dp, Kind::Udp, port, peer, false).await else { continue };
        let (tx, rx) = mpsc::channel(FLOW_QUEUE);
        let _ = tx.try_send(datagram);
        flows.insert(peer, tx);
        tokio::spawn(udp_flow(dp.clone(), port, route, session, socket.clone(), peer, rx));
    }
}

/// One UDP client: its datagrams go to the agent on one stream, and replies come back on it.
async fn udp_flow(
    dp: Arc<DataPlane>,
    port: u16,
    route: Arc<Route>,
    agent: AgentLink,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    mut rx: mpsc::Receiver<Bytes>,
) {
    let header = ServerOpen::Datagram { tunnel_id: route.tunnel_id.clone(), peer: Some(peer.to_string()) };
    let Some(stream) = open(&dp, &route, &agent, peer.ip(), header).await else { return };
    let (mut rd, mut wr) = tokio::io::split(stream);
    let idle = dp.settings.ports.udp_idle_timeout;
    let epoch = Instant::now();
    let last = AtomicU64::new(0);
    let touch = || last.store(epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
    // Replies run as one future: a frame read must never be cancelled halfway.
    let replies = async {
        let mut buf = Vec::new();
        while let Ok(true) = proto::read_datagram(&mut rd, &mut buf).await {
            touch();
            route.stats.bytes_out.fetch_add(buf.len() as u64, Ordering::Relaxed);
            if socket.send_to(&buf, peer).await.is_err() {
                break;
            }
        }
    };
    let requests = async {
        let mut tick = tokio::time::interval((idle / 4).clamp(Duration::from_millis(100), Duration::from_secs(5)));
        loop {
            tokio::select! {
                d = rx.recv() => match d {
                    Some(d) => {
                        touch();
                        route.stats.bytes_in.fetch_add(d.len() as u64, Ordering::Relaxed);
                        if proto::write_datagram(&mut wr, &d).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                },
                _ = tick.tick() => {
                    let quiet = epoch.elapsed().saturating_sub(Duration::from_millis(last.load(Ordering::Relaxed)));
                    if quiet >= idle {
                        break;
                    }
                }
            }
        }
    };
    tokio::select! {
        _ = replies => {}
        _ = requests => {}
        _ = revoked(&dp, Kind::Udp, port, peer.ip(), &route.tunnel_id) => {}
    }
    tracing::debug!(port, %peer, "UDP flow ended");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunnel_of(owner: Option<&str>, agent: &str) -> crate::authz::TunnelAuthz {
        crate::authz::TunnelAuthz { agent_id: agent.into(), owner_user_id: owner.map(str::to_string), public: true, access: Vec::new() }
    }

    /// SEC-091. The defaults: a member's tunnels hold a quarter of the pool and an address 256;
    /// neither is ever nothing or more than the pool, whatever the file says.
    #[test]
    fn a_member_and_an_address_hold_a_share_of_the_port_connections() {
        let settings = |text: &str| PortSettings::from_config(&toml::from_str::<PortsConfig>(text).unwrap());
        let defaults = settings("");
        assert_eq!((defaults.max_connections, defaults.max_per_member, defaults.max_per_client), (10_000, 2_500, 256));
        let small = settings("max_connections = 8");
        assert_eq!((small.max_per_member, small.max_per_client), (2, 8));
        assert_eq!(settings("max_connections = 2").max_per_member, 1);
        let set = settings("max_connections = 100\nmax_connections_per_member = 500\nmax_connections_per_client = 0");
        assert_eq!((set.max_per_member, set.max_per_client), (100, 1));
        assert_eq!(settings("max_connections_per_member = 0").max_per_member, 1);
    }

    /// SEC-091. A member's share is one count across their machines; another member's, and a
    /// service agent's, are their own; a connection that ends gives its place back, and nothing
    /// is kept for a member with none open.
    #[test]
    fn a_members_share_spans_their_machines_and_comes_back() {
        let shares = Shares::default();
        let (laptop, desktop) = (tunnel_of(Some("eve"), "a1"), tunnel_of(Some("eve"), "a2"));
        let first = shares.member(&laptop, 2).expect("the first");
        let _second = shares.member(&desktop, 2).expect("the second, on her other machine");
        assert!(shares.member(&laptop, 2).is_none() && shares.member(&desktop, 2).is_none(), "a third, on either machine");
        let _ann = shares.member(&tunnel_of(Some("ann"), "a3"), 2).expect("another member's");
        let _service = shares.member(&tunnel_of(None, "eve"), 2).expect("a service agent whose id reads like her user id");
        drop(first);
        let _again = shares.member(&desktop, 2).expect("the place given back");
        drop((_second, _again, _ann, _service));
        assert!(shares.members.lock().unwrap().is_empty());
    }

    #[test]
    fn a_client_holds_a_share_of_the_flows() {
        assert_eq!(flows_per_client(128), 16);
        assert_eq!(flows_per_client(4), 1);
    }
}
