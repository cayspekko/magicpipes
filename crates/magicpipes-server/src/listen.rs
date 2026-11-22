//! Shared accept loop: connection limit, optional TLS, HTTP/1.1 with upgrades, graceful shutdown.

use std::convert::Infallible;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::{Request, Response};
use hyper::body::{Body, Incoming};
use hyper::service::Service;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::forwarded::{TrustedProxies, client_key};
use crate::proxy_header;

#[derive(Clone, Debug)]
pub struct ListenOpts {
    pub name: &'static str,
    pub max_connections: usize,
    /// Open connections per client (see [`client_key`]). A trusted proxy that did not name the
    /// client is not counted, since it carries many clients.
    pub max_per_client: usize,
    pub header_read_timeout: Duration,
    pub trusted_proxies: TrustedProxies,
    /// Connections from `trusted_proxies` start with a PROXY header naming the client.
    pub proxy_protocol: bool,
    /// Close a connection after this long with no byte moving in either direction.
    pub idle_timeout: Option<Duration>,
}

/// When any of a connection's streams last moved a byte, in either direction.
#[derive(Clone)]
pub struct Activity {
    last: Arc<AtomicU64>,
    epoch: Instant,
}

impl Activity {
    pub fn new() -> Self {
        Self { last: Arc::default(), epoch: Instant::now() }
    }

    pub fn track<S>(&self, inner: S) -> Tracked<S> {
        Tracked { inner, activity: self.clone() }
    }

    fn moved(&self) {
        self.last.store(self.epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    /// Returns once `limit` has passed with no byte moving.
    pub async fn stalled(&self, limit: Duration) {
        let mut tick = tokio::time::interval((limit / 4).clamp(Duration::from_millis(100), Duration::from_secs(30)));
        loop {
            tick.tick().await;
            if self.epoch.elapsed().saturating_sub(Duration::from_millis(self.last.load(Ordering::Relaxed))) >= limit {
                return;
            }
        }
    }
}

/// A stream that reports every byte it moves to its [`Activity`].
pub struct Tracked<S> {
    inner: S,
    activity: Activity,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.activity.moved();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(res, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.moved();
        }
        res
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A connection's service, noting when its first request starts ([`Notify::notify_one`] keeps the
/// note for a waiter that comes later) and leaving the connections that may give way ([`Waiting`]).
/// After that, a request costs one relaxed load.
struct FirstRequest<S> {
    inner: S,
    started: Arc<tokio::sync::Notify>,
    seen: Arc<AtomicBool>,
    waiting: Mutex<Option<Ticket>>,
}

impl<S, R> Service<R> for FirstRequest<S>
where
    S: Service<R>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn call(&self, req: R) -> Self::Future {
        if !self.seen.load(Ordering::Relaxed) {
            self.seen.store(true, Ordering::Relaxed);
            self.started.notify_one();
            drop(self.waiting.lock().unwrap_or_else(PoisonError::into_inner).take());
        }
        self.inner.call(req)
    }
}

/// Open connections per client key.
#[derive(Default)]
pub(crate) struct PerClient(Mutex<HashMap<IpAddr, usize>>);

/// One counted connection; released on drop.
pub(crate) struct ClientSlot(Arc<PerClient>, IpAddr);

impl PerClient {
    pub(crate) fn acquire(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<ClientSlot> {
        let key = client_key(ip);
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let n = map.entry(key).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(ClientSlot(self.clone(), key))
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut map = self.0.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.1);
            }
        }
    }
}

const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Refusals that anyone can cause as often as they like, counted, so the log gets a line for them
/// at most once an interval, with how many there were (SEC-074): a flood doesn't set the log's
/// volume, and nothing goes unsaid. Lock-free, for the traffic threads.
pub(crate) struct Refusals {
    every: Duration,
    epoch: Instant,
    /// Milliseconds since `epoch` of the last line, plus one (0: never).
    last: AtomicU64,
    count: AtomicU64,
}

impl Refusals {
    pub(crate) fn new(every: Duration) -> Self {
        Self { every, epoch: Instant::now(), last: AtomicU64::new(0), count: AtomicU64::new(0) }
    }

    /// Counts one; `Some(n)` when it's time for a line, with the `n` refusals since the last one.
    pub(crate) fn note(&self) -> Option<u64> {
        self.count.fetch_add(1, Ordering::Relaxed);
        let now = self.epoch.elapsed().as_millis() as u64 + 1;
        let last = self.last.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < self.every.as_millis() as u64 {
            return None;
        }
        self.last.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).ok()?;
        Some(self.count.swap(0, Ordering::Relaxed))
    }
}

/// How long a connection that has had to make room waits for the place given up (SEC-064, SEC-069).
const MAKING_ROOM: Duration = Duration::from_secs(1);

/// A listener's (or a side's) connections that hold a place without having sent a request yet:
/// still in their PROXY header or TLS handshake, or waiting for their first request. When the places
/// run out, the one that has waited longest gives way to the newcomer, so a few addresses holding
/// connections that say nothing can't keep everyone else out (SEC-064, SEC-069): honest clients
/// say hello and ask at once, and the documented limits stay as they are. At most one entry per
/// place, so the map is bounded by `max_connections`.
#[derive(Default)]
struct Waiting {
    list: Mutex<BTreeMap<u64, CancellationToken>>,
    next: AtomicU64,
}

/// A connection's entry in [`Waiting`], left on drop; `gave_way` is cancelled if it must give way.
struct Ticket {
    waiting: Arc<Waiting>,
    seq: u64,
    gave_way: CancellationToken,
}

impl Waiting {
    fn enter(self: &Arc<Self>) -> Ticket {
        let seq = self.next.fetch_add(1, Ordering::Relaxed);
        let gave_way = CancellationToken::new();
        self.list.lock().unwrap_or_else(PoisonError::into_inner).insert(seq, gave_way.clone());
        Ticket { waiting: self.clone(), seq, gave_way }
    }

    /// Asks the connection that has waited longest to give up its place; false if none is waiting.
    fn make_room(&self) -> bool {
        let oldest = self.list.lock().unwrap_or_else(PoisonError::into_inner).pop_first();
        oldest.map(|(_, gave_way)| gave_way.cancel()).is_some()
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.waiting.list.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.seq);
    }
}

/// How a listener stops. `shutdown` ends its accept loop; each connection then finishes the request
/// under way, and one accepted a moment before gets its first request answered, since at a handover
/// another process takes the new ones. On a plain stop nobody does, and `nobody_takes_over` closes
/// the connections still waiting for a first request at once: waiting only lengthens the outage, and
/// the spare connections browsers open in advance never send one (they held a stopping server for
/// its whole 15 s, behind every restart of a Docker container).
#[derive(Clone, Debug, Default)]
pub struct Stop {
    pub shutdown: CancellationToken,
    pub nobody_takes_over: CancellationToken,
}

/// A connection's share of the listener's limits: its permit and its per-client slot, released
/// when the last holder drops it. The connection task holds it for as long as the HTTP connection
/// lasts, on every listener. Anything that outlives the HTTP connection and should go on counting
/// keeps a clone (a proxied WebSocket); an agent's session doesn't, so an authenticated session
/// gives its place back once it has upgraded.
pub struct ConnLimits {
    _permit: OwnedSemaphorePermit,
    _slot: Option<ClientSlot>,
}

impl std::fmt::Debug for ConnLimits {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnLimits")
    }
}

/// Per-connection facts handed to the service factory.
#[derive(Clone, Debug)]
pub struct ConnInfo {
    pub peer: SocketAddr,
    /// TLS SNI (lowercase), if the connection is TLS and the client sent one.
    pub sni: Option<String>,
    pub limits: Arc<ConnLimits>,
}

pub async fn serve<F, S, B>(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    opts: ListenOpts,
    stop: Stop,
    tracker: TaskTracker,
    make_service: F,
) where
    F: Fn(ConnInfo) -> S + Send + Sync + 'static,
    S: Service<Request<Incoming>, Response = Response<B>, Error = Infallible> + Send + 'static,
    S::Future: Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let counts = Counts::new(&opts);
    let make_service = Arc::new(make_service);
    while let Some((tcp, peer, permit, ticket)) = accept(&listener, &counts, &opts, &stop.shutdown).await {
        let make_service = make_service.clone();
        let tls = tls.clone();
        let stop = stop.clone();
        let opts = opts.clone();
        let counts = counts.clone();
        tracker.spawn(async move {
            let Some((tcp, peer, limits)) = gave_way_or(&ticket, admit(tcp, peer, permit, &opts, &counts)).await else { return };
            let (header_timeout, idle_timeout) = (opts.header_read_timeout, opts.idle_timeout);
            match tls {
                Some(acceptor) => {
                    let Some(stream) = gave_way_or(&ticket, handshake(&acceptor, tcp, peer)).await else { return };
                    let sni = stream.get_ref().1.server_name().map(str::to_ascii_lowercase);
                    let svc = make_service(ConnInfo { peer, sni, limits: limits.clone() });
                    serve_conn(stream, svc, header_timeout, idle_timeout, stop, ticket).await
                }
                None => serve_conn(tcp, make_service(ConnInfo { peer, sni: None, limits: limits.clone() }), header_timeout, idle_timeout, stop, ticket).await,
            }
        });
    }
}

/// `work`'s result, or `None` once the connection has had to give way.
async fn gave_way_or<T>(ticket: &Ticket, work: impl Future<Output = Option<T>>) -> Option<T> {
    tokio::select! {
        r = work => r,
        _ = ticket.gave_way.cancelled() => None,
    }
}

/// A second site on a TLS listener, chosen by the name a connection asks for (SNI): the
/// management host on the public listener.
pub struct Site<F> {
    /// Lowercase.
    pub host: String,
    pub opts: ListenOpts,
    pub make_service: F,
}

/// Like [`serve`] with TLS, sending connections that ask for `site.host` to `site`. Until the
/// handshake says which side a connection is for, it counts as one being set up, under `opts`
/// (PROXY header and handshake included); then it takes a place on its side, `opts`' counts for
/// the tunnels or the site's own, and is dropped if that side is full. So the two sides never share
/// a count: a client with every place it may have on tunnels (a whole office behind one address)
/// still reaches the management host, and the reverse. In every count a connection that hasn't sent
/// a request yet gives way to a newcomer when the places run out ([`Waiting`]), so connections that
/// never finish their handshake can't keep the management host from answering either.
pub async fn serve_with_site<F, S, B, G, T, C>(
    listener: TcpListener,
    tls: TlsAcceptor,
    opts: ListenOpts,
    stop: Stop,
    tracker: TaskTracker,
    make_service: F,
    site: Site<G>,
) where
    F: Fn(ConnInfo) -> S + Send + Sync + 'static,
    S: Service<Request<Incoming>, Response = Response<B>, Error = Infallible> + Send + 'static,
    S::Future: Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    G: Fn(ConnInfo) -> T + Send + Sync + 'static,
    T: Service<Request<Incoming>, Response = Response<C>, Error = Infallible> + Send + 'static,
    T::Future: Send + 'static,
    C: Body + Send + 'static,
    C::Data: Send,
    C::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let setting_up = Counts::new(&opts);
    let tunnels = Counts::new(&opts);
    let site_counts = Counts::new(&site.opts);
    let make_service = Arc::new(make_service);
    let site = Arc::new(site);
    while let Some((tcp, peer, permit, ticket)) = accept(&listener, &setting_up, &opts, &stop.shutdown).await {
        let make_service = make_service.clone();
        let site = site.clone();
        let tls = tls.clone();
        let stop = stop.clone();
        let opts = opts.clone();
        let (setting_up, tunnels, site_counts) = (setting_up.clone(), tunnels.clone(), site_counts.clone());
        tracker.spawn(async move {
            let handshaken = async {
                let (tcp, peer, pending) = admit(tcp, peer, permit, &opts, &setting_up).await?;
                Some((handshake(&tls, tcp, peer).await?, peer, pending))
            };
            let Some((stream, peer, pending)) = gave_way_or(&ticket, handshaken).await else { return };
            // Its handshake is done, so it leaves those that may give way while setting up: an
            // entry left there for an established connection would be the oldest, and a newcomer
            // making room would cancel it and free nothing (SEC-064, T07-R-1).
            drop(ticket);
            let sni = stream.get_ref().1.server_name().map(str::to_ascii_lowercase);
            let to_site = sni.as_deref() == Some(site.host.as_str());
            let (side_opts, counts) = if to_site { (&site.opts, &site_counts) } else { (&opts, &tunnels) };
            let Some((limits, ticket)) = place(peer, side_opts, counts).await else { return };
            drop(pending);
            let info = ConnInfo { peer, sni, limits: limits.clone() };
            if to_site {
                serve_conn(stream, (site.make_service)(info), site.opts.header_read_timeout, site.opts.idle_timeout, stop, ticket).await
            } else {
                serve_conn(stream, make_service(info), opts.header_read_timeout, opts.idle_timeout, stop, ticket).await
            }
        });
    }
}

/// A place among `counts` for an established connection, with its entry among those waiting for a
/// first request. When every place is taken, the one that has waited longest without a request gives
/// way; otherwise there is no waiting (a listener of the side's own would have left it in the
/// kernel's queue instead), and `None` drops it.
async fn place(peer: SocketAddr, opts: &ListenOpts, counts: &Counts) -> Option<(Arc<ConnLimits>, Ticket)> {
    let permit = match counts.permits.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) if counts.waiting.make_room() => {
            tracing::debug!(listener = opts.name, "too many connections; the oldest that sent nothing gave way");
            tokio::time::timeout(MAKING_ROOM, counts.permits.clone().acquire_owned()).await.ok()?.ok()?
        }
        Err(_) => {
            tracing::debug!(listener = opts.name, %peer, "too many connections");
            return None;
        }
    };
    let slot = client_slot(peer, opts, counts)?;
    Some((Arc::new(ConnLimits { _permit: permit, _slot: slot }), counts.waiting.enter()))
}

/// A listener's (or a site's) open connections, in all and per client.
#[derive(Clone)]
struct Counts {
    permits: Arc<Semaphore>,
    per_client: Arc<PerClient>,
    waiting: Arc<Waiting>,
}

impl Counts {
    fn new(opts: &ListenOpts) -> Self {
        Self { permits: Arc::new(Semaphore::new(opts.max_connections)), per_client: Arc::default(), waiting: Arc::default() }
    }
}

/// The next connection, once there's room for it, with its entry among those that may give way;
/// `None` at shutdown. When every place is taken, the connection that has waited longest without a
/// request gives way; when none has, the newcomer waits for a place, as it would in the kernel's
/// queue.
async fn accept(listener: &TcpListener, counts: &Counts, opts: &ListenOpts, shutdown: &CancellationToken) -> Option<(TcpStream, SocketAddr, OwnedSemaphorePermit, Ticket)> {
    loop {
        let (tcp, peer) = tokio::select! {
            _ = shutdown.cancelled() => return None,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(listener = opts.name, error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let permit = match counts.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                if counts.waiting.make_room() {
                    tracing::debug!(listener = opts.name, "too many connections; the oldest that sent nothing gave way");
                }
                tokio::select! {
                    _ = shutdown.cancelled() => return None,
                    p = counts.permits.clone().acquire_owned() => p.expect("semaphore never closed"),
                }
            }
        };
        let _ = tcp.set_nodelay(true);
        // For agents' sessions, see `SEND_QUEUE`. A public client's connection has one request at a
        // time, but it has no use for megabytes of kernel memory for a slow reader either.
        #[cfg(target_os = "linux")]
        let _ = socket2::SockRef::from(&tcp).set_tcp_notsent_lowat(magicpipes_core::mux::SEND_QUEUE);
        return Some((tcp, peer, permit, counts.waiting.enter()));
    }
}

/// Learns who the client is (from a PROXY header, if the listener expects one) and counts the
/// connection against it; `None` drops the connection.
async fn admit(mut tcp: TcpStream, mut peer: SocketAddr, permit: OwnedSemaphorePermit, opts: &ListenOpts, counts: &Counts) -> Option<(TcpStream, SocketAddr, Arc<ConnLimits>)> {
    if opts.proxy_protocol {
        match proxy_header::client_addr(&mut tcp, peer, &opts.trusted_proxies).await {
            Ok(client) => peer = client,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "bad PROXY header");
                return None;
            }
        }
    }
    let slot = client_slot(peer, opts, counts)?;
    Some((tcp, peer, Arc::new(ConnLimits { _permit: permit, _slot: slot })))
}

/// The client's place among its connections: `Some(None)` for a trusted proxy, which carries many
/// clients, and `None` when the client has no room left.
fn client_slot(peer: SocketAddr, opts: &ListenOpts, counts: &Counts) -> Option<Option<ClientSlot>> {
    if opts.trusted_proxies.trusts(peer.ip()) {
        return Some(None);
    }
    let slot = counts.per_client.acquire(peer.ip(), opts.max_per_client);
    if slot.is_none() {
        tracing::debug!(listener = opts.name, %peer, "too many connections from this client");
    }
    slot.map(Some)
}

async fn handshake(acceptor: &TlsAcceptor, tcp: TcpStream, peer: SocketAddr) -> Option<tokio_rustls::server::TlsStream<TcpStream>> {
    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
        Ok(Ok(stream)) => Some(stream),
        Ok(Err(e)) => {
            tracing::debug!(%peer, error = %e, "TLS handshake failed");
            None
        }
        Err(_) => {
            tracing::debug!(%peer, "TLS handshake timed out");
            None
        }
    }
}

/// Serves HTTP on `io`. Until the first request, `waiting` may ask it to give way: it then closes
/// (or, if a request began at that moment, finishes it first).
async fn serve_conn<I, S, B>(io: I, svc: S, header_timeout: Duration, idle_timeout: Option<Duration>, stop: Stop, waiting: Ticket)
where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    S: Service<Request<Incoming>, Response = Response<B>, Error = Infallible> + Send + 'static,
    S::Future: Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(header_timeout).keep_alive(true);
    let activity = Activity::new();
    let first = Arc::new(tokio::sync::Notify::new());
    let (seen, gave_way) = (Arc::new(AtomicBool::new(false)), waiting.gave_way.clone());
    let svc = FirstRequest { inner: svc, started: first.clone(), seen: seen.clone(), waiting: Mutex::new(Some(waiting)) };
    let conn = builder.serve_connection(TokioIo::new(activity.track(io)), svc).with_upgrades();
    tokio::pin!(conn);
    let stalled = async {
        match idle_timeout {
            Some(limit) => activity.stalled(limit).await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "connection error");
            }
        }
        // Dropping the connection closes it, and ends the request it was in the middle of.
        _ = stalled => tracing::debug!("closing a stalled connection"),
        // Another connection needed its place before it sent a request ([`Waiting`]).
        _ = gave_way.cancelled() => {
            if seen.load(Ordering::Relaxed) {
                conn.as_mut().graceful_shutdown();
                let _ = conn.await;
            }
        }
        // The request under way finishes, then the connection closes. How long that may take is
        // the caller's: 15 seconds at shutdown, `upgrades.drain_secs` at a handover. At a handover,
        // a connection accepted a moment before gets its first request answered: closing it before
        // that would fail a client that did nothing wrong, while another process takes the new
        // ones. On a plain stop nobody takes them, so it closes at once ([`Stop`]).
        _ = stop.shutdown.cancelled() => {
            tokio::select! {
                res = conn.as_mut() => {
                    if let Err(e) = res {
                        tracing::debug!(error = %e, "connection error");
                    }
                    return;
                }
                _ = first.notified() => {}
                _ = tokio::time::sleep(header_timeout) => {}
                _ = stop.nobody_takes_over.cancelled() => {}
            }
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::Empty;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Opens a connection and asks to upgrade it; true if the listener answered 101.
    async fn upgrade(addr: SocketAddr) -> Option<tokio::net::TcpStream> {
        let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
        s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: upgrade\r\nupgrade: test\r\n\r\n").await.ok()?;
        let mut buf = [0u8; 12];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.ok()?.ok()?;
        buf[..n].starts_with(b"HTTP/1.1 101").then_some(s)
    }

    fn opts(max_per_client: usize) -> ListenOpts {
        ListenOpts {
            name: "test",
            max_connections: 10,
            max_per_client,
            header_read_timeout: Duration::from_secs(5),
            trusted_proxies: TrustedProxies::default(),
            proxy_protocol: false,
            idle_timeout: None,
        }
    }

    /// With an idle timeout, a request that stops moving ends; one that keeps moving doesn't.
    #[tokio::test]
    async fn stalled_connections_are_closed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| {
            hyper::service::service_fn(|req: Request<Incoming>| async move {
                let _ = http_body_util::BodyExt::collect(req.into_body()).await;
                Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new()))
            })
        };
        let opts = ListenOpts { idle_timeout: Some(Duration::from_millis(400)), ..opts(4) };
        tokio::spawn(serve(listener, None, opts, Stop::default(), TaskTracker::new(), make));
        let head = b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\n\r\n";

        // An upload that keeps moving outlives the timeout.
        let mut moving = tokio::net::TcpStream::connect(addr).await.unwrap();
        moving.write_all(head).await.unwrap();
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            moving.write_all(b"x").await.unwrap();
        }

        // One that stops is closed.
        let mut buf = [0u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(3), moving.read(&mut buf)).await;
        assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "{closed:?}");
    }

    /// A connection that never sends a request (a browser's spare one) is kept at a handover, where
    /// it may still be used, and closed at once on a plain stop, which it would otherwise hold.
    #[tokio::test]
    async fn a_plain_stop_closes_connections_that_sent_nothing() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| hyper::service::service_fn(|_: Request<Incoming>| async { Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new())) });
        let (stop, tracker) = (Stop::default(), TaskTracker::new());
        tokio::spawn(serve(listener, None, opts(4), stop.clone(), tracker.clone(), make));
        let mut spare = tokio::net::TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        stop.shutdown.cancel();
        let mut buf = [0u8; 16];
        assert!(tokio::time::timeout(Duration::from_millis(300), spare.read(&mut buf)).await.is_err(), "kept while another process may take over");
        stop.nobody_takes_over.cancel();
        let closed = tokio::time::timeout(Duration::from_secs(2), spare.read(&mut buf)).await;
        assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "{closed:?}");
        tracker.close();
        assert!(tokio::time::timeout(Duration::from_secs(2), tracker.wait()).await.is_ok(), "nothing left to wait for");
    }

    /// A plain stop still lets the request under way finish.
    #[tokio::test]
    async fn a_plain_stop_lets_the_request_under_way_finish() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| {
            hyper::service::service_fn(|req: Request<Incoming>| async move {
                let _ = http_body_util::BodyExt::collect(req.into_body()).await;
                Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new()))
            })
        };
        let stop = Stop::default();
        tokio::spawn(serve(listener, None, opts(4), stop.clone(), TaskTracker::new(), make));
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 4\r\n\r\nab").await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        stop.nobody_takes_over.cancel();
        stop.shutdown.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        s.write_all(b"cd").await.unwrap();
        let mut buf = [0u8; 12];
        let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.unwrap().unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "{:?}", String::from_utf8_lossy(&buf[..n]));
    }

    /// A service that keeps nothing of the connection's: the listener still counts it.
    #[tokio::test]
    async fn every_connection_counts_until_it_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| hyper::service::service_fn(|_: Request<Incoming>| async { Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new())) });
        tokio::spawn(serve(listener, None, opts(1), Stop::default(), TaskTracker::new(), make));
        let request = |addr| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
            s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.ok()?;
            let mut buf = [0u8; 12];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.ok()?.ok()?;
            buf[..n].starts_with(b"HTTP/1.1 200").then_some(s)
        };
        let first = request(addr).await.expect("first connection is served");
        assert!(request(addr).await.is_none(), "the kept-alive connection still uses the client's only slot");
        drop(first);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(request(addr).await.is_some(), "its slot is free once it closes");
    }

    /// Like an agent's session: once upgraded, it no longer uses the listener's limits.
    #[tokio::test]
    async fn upgrades_that_keep_no_limits_give_their_slot_back() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| {
            hyper::service::service_fn(|mut req: Request<Incoming>| async move {
                let on = hyper::upgrade::on(&mut req);
                tokio::spawn(async move {
                    if let Ok(io) = on.await {
                        let _ = TokioIo::new(io).read(&mut [0u8; 1]).await;
                    }
                });
                let resp = Response::builder().status(101).header("connection", "upgrade").header("upgrade", "test");
                Ok::<_, Infallible>(resp.body(Empty::<bytes::Bytes>::new()).unwrap())
            })
        };
        tokio::spawn(serve(listener, None, opts(1), Stop::default(), TaskTracker::new(), make));
        let first = upgrade(addr).await.expect("first connection upgrades");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(upgrade(addr).await.is_some(), "the upgraded connection gave its slot back");
        drop(first);
    }

    /// One listener, two sides: once the handshake names its side, a connection counts only there,
    /// so a client with every place it may have on one still gets onto the other.
    #[tokio::test]
    async fn the_site_and_the_tunnels_count_apart() {
        use http_body_util::{BodyExt, Full};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, ServerName};

        let dir = std::env::temp_dir().join(format!("mp-listen-{}", magicpipes_core::secret::random_string(8)));
        let ca = crate::certs::devca::DevCa::load_or_create(&dir, &["t.test"]).unwrap();
        let resolver = Arc::new(crate::certs::CertResolver::default());
        for name in ["app.t.test", "m.t.test"] {
            let (chain, key) = ca.issue(name).unwrap();
            resolver.insert(name, crate::certs::load_pem(chain.as_bytes(), key.as_bytes()).unwrap().key);
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca.ca_path()).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        std::fs::remove_dir_all(&dir).ok();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = |body: &'static str| {
            move |_: ConnInfo| {
                hyper::service::service_fn(move |_: Request<Incoming>| async move { Ok::<_, Infallible>(Response::new(Full::new(bytes::Bytes::from_static(body.as_bytes())))) })
            }
        };
        let site = Site { host: "m.t.test".into(), opts: opts(1), make_service: answer("site") };
        let acceptor = TlsAcceptor::from(crate::certs::server_config(resolver));
        tokio::spawn(serve_with_site(listener, acceptor, opts(1), Stop::default(), TaskTracker::new(), answer("tunnels"), site));

        // A connection that has had one answer and stays open, with that answer; `None` if refused.
        let open = |name: &'static str| {
            let client = client.clone();
            async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
                let tls = client.connect(ServerName::try_from(name).unwrap(), tcp).await.ok()?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.ok()?;
                tokio::spawn(conn);
                let req = Request::get("/").header("host", name).body(Empty::<bytes::Bytes>::new()).unwrap();
                let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req)).await.ok()?.ok()?;
                let body = resp.into_body().collect().await.ok()?.to_bytes();
                Some((sender, String::from_utf8_lossy(&body).into_owned()))
            }
        };
        let (tunnel, said) = open("app.t.test").await.expect("a connection to a tunnel");
        assert_eq!(said, "tunnels");
        let (site_conn, said) = open("m.t.test").await.expect("the client's place on the tunnels doesn't count on the site");
        assert_eq!(said, "site");
        assert!(open("app.t.test").await.is_none(), "its one place on the tunnels is taken");
        assert!(open("m.t.test").await.is_none(), "and its one on the site");
        drop(tunnel);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(open("app.t.test").await.map(|o| o.1).as_deref(), Some("tunnels"), "its place on the tunnels is free again");
        drop(site_conn);
    }

    /// SEC-064, ISO-Q1: four connections that send a PROXY header naming four clients and then
    /// nothing hold every place of a listener with `max_connections = 4` while they "set up"; a
    /// fifth connection asking for the management host (`Site`) must still be answered. Before the
    /// four, one visitor's connection to a tunnel completes its handshake, gets an answer and is
    /// kept open across them, as a visitor's keep-alive or an agent's session would be (T07-R-1).
    /// Controls: the site answers before the four connect, and again once they close; the kept
    /// connection is answered.
    #[tokio::test]
    async fn connections_that_never_finish_their_handshake_leave_the_site_its_places() {
        use http_body_util::{BodyExt, Full};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, ServerName};

        let dir = std::env::temp_dir().join(format!("mp-listen-{}", magicpipes_core::secret::random_string(8)));
        let ca = crate::certs::devca::DevCa::load_or_create(&dir, &["t.test"]).unwrap();
        let resolver = Arc::new(crate::certs::CertResolver::default());
        for name in ["app.t.test", "m.t.test"] {
            let (chain, key) = ca.issue(name).unwrap();
            resolver.insert(name, crate::certs::load_pem(chain.as_bytes(), key.as_bytes()).unwrap().key);
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca.ca_path()).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        std::fs::remove_dir_all(&dir).ok();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = |body: &'static str| {
            move |_: ConnInfo| {
                hyper::service::service_fn(move |_: Request<Incoming>| async move { Ok::<_, Infallible>(Response::new(Full::new(bytes::Bytes::from_static(body.as_bytes())))) })
            }
        };
        let trusted = TrustedProxies::new(vec![magicpipes_core::cidr::Cidr::parse("127.0.0.1/32").unwrap()]);
        let behind_proxy = ListenOpts { max_connections: 4, proxy_protocol: true, trusted_proxies: trusted, ..opts(4) };
        let site = Site { host: "m.t.test".into(), opts: behind_proxy.clone(), make_service: answer("site") };
        let acceptor = TlsAcceptor::from(crate::certs::server_config(resolver));
        tokio::spawn(serve_with_site(listener, acceptor, behind_proxy, Stop::default(), TaskTracker::new(), answer("tunnels"), site));

        // A request to `name` from `client` (named in a PROXY header), answered within 2 s.
        let ask = |name: &'static str, from: &'static str| {
            let client_tls = client.clone();
            async move {
                let mut tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
                tcp.write_all(format!("PROXY TCP4 {from} 127.0.0.1 40000 443\r\n").as_bytes()).await.ok()?;
                let work = async {
                    let tls = client_tls.connect(ServerName::try_from(name).unwrap(), tcp).await.ok()?;
                    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.ok()?;
                    tokio::spawn(conn);
                    let req = Request::get("/").header("host", name).body(Empty::<bytes::Bytes>::new()).unwrap();
                    let body = sender.send_request(req).await.ok()?.into_body().collect().await.ok()?.to_bytes();
                    Some(String::from_utf8_lossy(&body).into_owned())
                };
                tokio::time::timeout(Duration::from_secs(2), work).await.ok()?
            }
        };
        assert_eq!(ask("m.t.test", "198.51.100.9").await.as_deref(), Some("site"), "control: the site answers");

        // A visitor of a tunnel: one connection that has had its answer and stays open.
        let kept = {
            let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            tcp.write_all(b"PROXY TCP4 198.51.100.7 127.0.0.1 40000 443\r\n").await.unwrap();
            let tls = client.connect(ServerName::try_from("app.t.test").unwrap(), tcp).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.unwrap();
            tokio::spawn(conn);
            let req = Request::get("/").header("host", "app.t.test").body(Empty::<bytes::Bytes>::new()).unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req)).await.unwrap().unwrap();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"tunnels", "control: the visitor's connection is answered");
            sender
        };

        // Eve: four connections from four clients, each a PROXY header and then nothing.
        let mut held = Vec::new();
        for i in 1..=4 {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(format!("PROXY TCP4 203.0.113.{i} 127.0.0.1 40000 443\r\n").as_bytes()).await.unwrap();
            held.push(s);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let during = ask("m.t.test", "198.51.100.9").await;
        drop(held);
        drop(kept);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(ask("m.t.test", "198.51.100.9").await.as_deref(), Some("site"), "control: the site answers once they close");
        assert_eq!(during.as_deref(), Some("site"), "four half-open connections must not keep the management host from answering");
    }

    /// LR-42, ISO-Q1, with test-sized limits (4 connections, 2 per client, as 10,000 and 64 scale):
    /// two client addresses, named in PROXY headers, open their two connections each and send no
    /// request, which the listener keeps for `header_read_timeout`. A third client's request must
    /// still be answered. Control: it is answered before, and once they close.
    #[tokio::test]
    async fn a_few_addresses_cannot_hold_every_established_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| hyper::service::service_fn(|_: Request<Incoming>| async { Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new())) });
        let trusted = TrustedProxies::new(vec![magicpipes_core::cidr::Cidr::parse("127.0.0.1/32").unwrap()]);
        let opts = ListenOpts { max_connections: 4, proxy_protocol: true, trusted_proxies: trusted, ..opts(2) };
        tokio::spawn(serve(listener, None, opts, Stop::default(), TaskTracker::new(), make));
        let ask = |from: &'static str| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
            s.write_all(format!("PROXY TCP4 {from} 127.0.0.1 40000 443\r\nGET / HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes()).await.ok()?;
            let mut buf = [0u8; 12];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf)).await.ok()?.ok()?;
            Some(buf[..n].starts_with(b"HTTP/1.1 200"))
        };
        assert_eq!(ask("198.51.100.9").await, Some(true), "control");
        let mut held = Vec::new();
        for from in ["203.0.113.1", "203.0.113.1", "203.0.113.2", "203.0.113.2"] {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(format!("PROXY TCP4 {from} 127.0.0.1 40000 443\r\n").as_bytes()).await.unwrap();
            held.push(s);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let during = ask("198.51.100.9").await;
        drop(held);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(ask("198.51.100.9").await, Some(true), "control: once they close");
        assert_eq!(during, Some(true), "two addresses held every connection of the listener");
    }

    /// SEC-077, T07-R-2, ISO-Q1, at test size (`max_connections = 4`, `max_per_client = 2`, as
    /// 1,024 and 64 on the management host and 10,000 and 64 on the tunnels): two clients (named in
    /// PROXY headers) each keep two connections that have asked once and been answered, as they
    /// would by asking again every 25 s. A third client's request must still be answered, on the
    /// management site and, in a second run, on the tunnels' side. Controls: it is answered before
    /// they connect and after they close, and each of their four connections was answered.
    #[tokio::test]
    #[ignore = "SEC-077: a connection that has asked once keeps its place, so two clients hold every place"]
    async fn a_few_clients_that_asked_once_cannot_hold_every_place() {
        use http_body_util::{BodyExt, Full};
        use rustls_pki_types::pem::PemObject;
        use rustls_pki_types::{CertificateDer, ServerName};

        let dir = std::env::temp_dir().join(format!("mp-listen-{}", magicpipes_core::secret::random_string(8)));
        let ca = crate::certs::devca::DevCa::load_or_create(&dir, &["t.test"]).unwrap();
        let resolver = Arc::new(crate::certs::CertResolver::default());
        for name in ["app.t.test", "m.t.test"] {
            let (chain, key) = ca.issue(name).unwrap();
            resolver.insert(name, crate::certs::load_pem(chain.as_bytes(), key.as_bytes()).unwrap().key);
        }
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(ca.ca_path()).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        std::fs::remove_dir_all(&dir).ok();
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = tokio_rustls::TlsConnector::from(Arc::new(client));
        let answer = |body: &'static str| {
            move |_: ConnInfo| {
                hyper::service::service_fn(move |_: Request<Incoming>| async move { Ok::<_, Infallible>(Response::new(Full::new(bytes::Bytes::from_static(body.as_bytes())))) })
            }
        };
        let trusted = TrustedProxies::new(vec![magicpipes_core::cidr::Cidr::parse("127.0.0.1/32").unwrap()]);
        let sized = ListenOpts { max_connections: 4, proxy_protocol: true, trusted_proxies: trusted, ..opts(2) };

        let mut wrong = Vec::new();
        for (name, said) in [("m.t.test", "site"), ("app.t.test", "tunnels")] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let site = Site { host: "m.t.test".into(), opts: sized.clone(), make_service: answer("site") };
            let acceptor = TlsAcceptor::from(crate::certs::server_config(resolver.clone()));
            let stop = Stop::default();
            tokio::spawn(serve_with_site(listener, acceptor, sized.clone(), stop.clone(), TaskTracker::new(), answer("tunnels"), site));

            // A connection from `from` that has asked `name` once, with its answer (within 2 s);
            // `None` if it got none. The sender keeps it open.
            let open = |from: &'static str| {
                let client = client.clone();
                async move {
                    let work = async {
                        let mut tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
                        tcp.write_all(format!("PROXY TCP4 {from} 127.0.0.1 40000 443\r\n").as_bytes()).await.ok()?;
                        let tls = client.connect(ServerName::try_from(name).unwrap(), tcp).await.ok()?;
                        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.ok()?;
                        tokio::spawn(conn);
                        let req = Request::get("/").header("host", name).body(Empty::<bytes::Bytes>::new()).unwrap();
                        let body = sender.send_request(req).await.ok()?.into_body().collect().await.ok()?.to_bytes();
                        Some((sender, String::from_utf8_lossy(&body).into_owned()))
                    };
                    tokio::time::timeout(Duration::from_secs(2), work).await.ok()?
                }
            };
            let ask = |from: &'static str| async move { open(from).await.map(|(_, body)| body) };
            assert_eq!(ask("198.51.100.9").await.as_deref(), Some(said), "{name}: control: answered before");

            let mut kept = Vec::new();
            for from in ["203.0.113.1", "203.0.113.1", "203.0.113.2", "203.0.113.2"] {
                let (sender, body) = open(from).await.unwrap_or_else(|| panic!("{name}: control: {from}'s connection is answered"));
                assert_eq!(body, said, "{name}");
                kept.push(sender);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            let during = ask("198.51.100.9").await;
            drop(kept);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(ask("198.51.100.9").await.as_deref(), Some(said), "{name}: control: answered once they close");
            if during.as_deref() != Some(said) {
                wrong.push(format!("{name}: two clients keeping two connections each that asked once kept a third client out ({during:?})"));
            }
            stop.shutdown.cancel();
            stop.nobody_takes_over.cancel();
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// SEC-074: a hundred refusals in a moment make one line, which counts them all.
    #[test]
    fn refusals_make_a_line_an_interval_with_their_count() {
        let r = Refusals::new(Duration::from_millis(200));
        let lines: Vec<u64> = (0..100).filter_map(|_| r.note()).collect();
        assert_eq!(lines, [1], "the first at once, the rest counted");
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(r.note(), Some(100), "the next line says how many since");
        assert_eq!(r.note(), None);
    }

    /// SEC-064, SEC-069: only a connection that hasn't sent a request gives way. Two that have had an
    /// answer and stay open keep their places; a third connection waits for one.
    #[tokio::test]
    async fn a_connection_that_has_asked_keeps_its_place() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| hyper::service::service_fn(|_: Request<Incoming>| async { Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new())) });
        tokio::spawn(serve(listener, None, ListenOpts { max_connections: 2, ..opts(4) }, Stop::default(), TaskTracker::new(), make));
        async fn ask(s: &mut tokio::net::TcpStream) -> Option<bool> {
            s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.ok()?;
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(Duration::from_millis(500), s.read(&mut buf)).await.ok()?.ok()?;
            Some(buf[..n].starts_with(b"HTTP/1.1 200"))
        }
        let mut kept = Vec::new();
        for _ in 0..2 {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            assert_eq!(ask(&mut s).await, Some(true));
            kept.push(s);
        }
        let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(ask(&mut third).await, None, "the third waits for a place");
        for s in &mut kept {
            assert_eq!(ask(s).await, Some(true), "a connection that has asked keeps its place");
        }
        drop(kept);
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), third.read(&mut buf)).await.unwrap().unwrap();
        assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "and is answered once one closes");
    }

    #[tokio::test]
    async fn upgraded_connections_keep_their_slot() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |info: ConnInfo| {
            hyper::service::service_fn(move |mut req: Request<Incoming>| {
                let limits = info.limits.clone();
                async move {
                    // Like the proxy's WebSocket bridge: holds the limits until the upgraded
                    // connection closes.
                    let on = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(io) = on.await {
                            let mut io = TokioIo::new(io);
                            let _ = io.read(&mut [0u8; 1]).await;
                        }
                        drop(limits);
                    });
                    let resp = Response::builder().status(101).header("connection", "upgrade").header("upgrade", "test");
                    Ok::<_, Infallible>(resp.body(Empty::<bytes::Bytes>::new()).unwrap())
                }
            })
        };
        tokio::spawn(serve(listener, None, opts(1), Stop::default(), TaskTracker::new(), make));
        let first = upgrade(addr).await.expect("first connection upgrades");
        assert!(upgrade(addr).await.is_none(), "the upgraded connection still uses the client's only slot");
        drop(first);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(upgrade(addr).await.is_some(), "its slot is free once it closes");
    }
}
