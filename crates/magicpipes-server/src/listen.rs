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

use crate::forwarded::{TrustedProxies, network_key};
use magicpipes_core::mux::Patient;
use crate::proxy_header;

#[derive(Clone, Debug)]
pub struct ListenOpts {
    pub name: &'static str,
    pub max_connections: usize,
    /// Open connections per client (see [`network_key`]: an IPv4 address or an IPv6 /48). A trusted
    /// proxy that did not name the client is not counted, since it carries many clients.
    pub max_per_client: usize,
    pub header_read_timeout: Duration,
    pub trusted_proxies: TrustedProxies,
    /// Connections from `trusted_proxies` start with a PROXY header naming the client.
    pub proxy_protocol: bool,
    /// Close a connection after this long with no byte moving in either direction.
    pub idle_timeout: Option<Duration>,
    /// When places run short and no connection is idle, one whose request has been under way this
    /// long is closed for the newcomer ([`Waiting`]); `None`: a request keeps its place.
    pub busy_gives_way_after: Option<Duration>,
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
/// note for a waiter that comes later). While a request is under way, from its head until its
/// answer has been sent, the connection is out of those that may give way ([`Waiting`]); once
/// answered it is back among them, as the newest (SEC-077). An upgraded connection stays out: it
/// no longer serves requests, and what it holds is the upgrade's.
struct Answering<S> {
    inner: S,
    started: Arc<tokio::sync::Notify>,
    seen: Arc<AtomicBool>,
    ticket: Arc<Ticket>,
}

/// The answer under way: dropped once it has been sent (or abandoned), when its connection may
/// give way again.
struct Answered(Option<Arc<Ticket>>);

impl Drop for Answered {
    fn drop(&mut self) {
        if let Some(ticket) = self.0.take() {
            ticket.idle();
        }
    }
}

/// A response body that marks its connection idle once it has been sent ([`Answered`]).
struct Answer<B> {
    inner: B,
    done: Option<Answered>,
}

impl<B: Body + Unpin> Body for Answer<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<B::Data>, B::Error>>> {
        let this = self.get_mut();
        let res = Pin::new(&mut this.inner).poll_frame(cx);
        if matches!(res, Poll::Ready(None)) {
            this.done = None;
        }
        res
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

type AnswerFuture<F, B, E> = futures_util::future::Map<
    futures_util::future::Join<F, std::future::Ready<Answered>>,
    fn((Result<Response<B>, E>, Answered)) -> Result<Response<Answer<B>>, E>,
>;

/// Hands the answer its [`Answered`], or, for an upgrade, lets the connection stay out of
/// [`Waiting`] for good.
fn attach<B, E>((res, mut done): (Result<Response<B>, E>, Answered)) -> Result<Response<Answer<B>>, E> {
    res.map(|resp| {
        if resp.status() == http::StatusCode::SWITCHING_PROTOCOLS
            && let Some(ticket) = done.0.take()
        {
            ticket.upgraded();
        }
        resp.map(|inner| Answer { inner, done: Some(done) })
    })
}

impl<S, B> Service<Request<Incoming>> for Answering<S>
where
    S: Service<Request<Incoming>, Response = Response<B>>,
{
    type Response = Response<Answer<B>>;
    type Error = S::Error;
    type Future = AnswerFuture<S::Future, B, S::Error>;

    fn call(&self, req: Request<Incoming>) -> Self::Future {
        if !self.seen.load(Ordering::Relaxed) {
            self.seen.store(true, Ordering::Relaxed);
            self.started.notify_one();
        }
        self.ticket.busy();
        let done = std::future::ready(Answered(Some(self.ticket.clone())));
        futures_util::FutureExt::map(futures_util::future::join(self.inner.call(req), done), attach as fn(_) -> _)
    }
}

/// Open connections per client, by [`network_key`].
#[derive(Default)]
pub(crate) struct PerClient(Mutex<HashMap<IpAddr, usize>>);

/// One counted connection; released on drop.
pub(crate) struct ClientSlot(Arc<PerClient>, IpAddr);

impl PerClient {
    pub(crate) fn acquire(self: &Arc<Self>, ip: IpAddr, max: usize) -> Option<ClientSlot> {
        let key = network_key(ip);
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

pub(crate) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// What hyper may buffer for one connection: a request's head must fit, and an answer waits here,
/// copied, for a client that reads slowly. hyper's default (about 400 KiB) for every visitor who
/// doesn't read was the largest part of what one agent connection could make the server hold
/// (SEC-082); data waits in the stream instead, where its window applies.
const CONN_BUFFER: usize = magicpipes_core::mux::COPY_BUFFER;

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

/// A listener's (or a side's) connections that hold a place without a request under way: still in
/// their PROXY header or TLS handshake, waiting for their first request, or kept open after an
/// answer. When the places run out, the one that has waited longest gives way to the newcomer, so a
/// few addresses holding connections that say nothing, or that ask once and then keep quiet, can't
/// keep everyone else out (SEC-064, SEC-069, SEC-077): honest clients say hello and ask at once,
/// a browser opens its kept connection again when it needs one, and the documented limits stay as
/// they are. A connection in the middle of a request keeps its place, except on a side with
/// `busy_gives_way_after` (the management host, whose requests are short): there, when no connection
/// is idle, the one that has been busy longest, past that time, is closed, so requests that never
/// finish (a body sent a byte at a time, an answer read as slowly) can't hold every place either.
/// Busy counts from the first of the requests a connection made without a pause of at least that
/// time between them, so one that finishes a request and starts the next in the same write ages as
/// one long request would (SEC-083). At most one entry per place in each map, so both are bounded by
/// `max_connections`.
#[derive(Default)]
struct Waiting {
    lists: Mutex<Lists>,
    next: AtomicU64,
    busy_after: Option<Duration>,
}

/// [`Waiting`]'s entries, by when they were listed.
#[derive(Default)]
struct Lists {
    /// Connections without a request under way.
    idle: BTreeMap<u64, CancellationToken>,
    /// With `busy_after`: connections with a request under way, by when they became busy (see
    /// [`Streak`]) and then by when they were listed.
    busy: BTreeMap<(Instant, u64), CancellationToken>,
}

/// No entry in [`Waiting`].
const UNLISTED: u64 = u64::MAX;

/// On a side with `busy_after`: since when a connection has been busy, a pause shorter than that
/// between its requests not counting (SEC-083), and its entry in [`Lists::busy`].
#[derive(Default)]
struct Streak {
    since: Option<Instant>,
    /// When its last request was answered.
    answered: Option<Instant>,
    listed: Option<(Instant, u64)>,
}

/// A connection's entry in [`Waiting`], left on drop. `gave_way` is cancelled if it must give way
/// while idle (it then finishes a request that began at that moment), `cut` if it must while its
/// request is under way (it closes at once). `seq`, `streak` and `busy` change only under the lock.
struct Ticket {
    waiting: Arc<Waiting>,
    seq: AtomicU64,
    streak: Mutex<Streak>,
    /// Requests under way (one at a time on HTTP/1.1, counted all the same).
    busy: AtomicU64,
    gave_way: CancellationToken,
    cut: CancellationToken,
}

impl Waiting {
    fn new(busy_after: Option<Duration>) -> Self {
        Self { busy_after, ..Self::default() }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Lists> {
        self.lists.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enter(self: &Arc<Self>) -> Ticket {
        let gave_way = CancellationToken::new();
        let mut lists = self.lock();
        let seq = self.next.fetch_add(1, Ordering::Relaxed);
        lists.idle.insert(seq, gave_way.clone());
        Ticket {
            waiting: self.clone(),
            seq: AtomicU64::new(seq),
            streak: Mutex::default(),
            busy: AtomicU64::new(0),
            gave_way,
            cut: CancellationToken::new(),
        }
    }

    /// Asks the connection that has waited longest to give up its place, or else, with
    /// `busy_after`, the one whose request has been under way longest, past that time; false if
    /// there is none. Cancelled under the lock, so a connection can't list itself again once asked
    /// ([`Ticket::idle`]).
    fn make_room(&self) -> bool {
        let mut lists = self.lock();
        if let Some((_, gave_way)) = lists.idle.pop_first() {
            gave_way.cancel();
            return true;
        }
        let Some(after) = self.busy_after else { return false };
        match lists.busy.first_entry() {
            Some(oldest) if oldest.key().0.elapsed() >= after => {
                oldest.remove().cancel();
                true
            }
            _ => false,
        }
    }
}

impl Ticket {
    /// A request has started: the connection keeps its place until it has been answered (on a side
    /// with `busy_after`, until it has been under way that long and places run short).
    fn busy(&self) {
        let mut lists = self.waiting.lock();
        let busy = self.busy.fetch_add(1, Ordering::Relaxed) + 1;
        let seq = self.seq.swap(UNLISTED, Ordering::Relaxed);
        if seq != UNLISTED {
            lists.idle.remove(&seq);
        }
        if let Some(after) = self.waiting.busy_after
            && busy == 1
            && !self.cut.is_cancelled()
        {
            let now = Instant::now();
            let mut streak = self.streak.lock().unwrap_or_else(PoisonError::into_inner);
            let since = match (streak.since, streak.answered) {
                (Some(since), Some(answered)) if now.saturating_duration_since(answered) < after => since,
                _ => now,
            };
            let key = (since, self.waiting.next.fetch_add(1, Ordering::Relaxed));
            lists.busy.insert(key, self.cut.clone());
            (streak.since, streak.listed) = (Some(since), Some(key));
        }
    }

    /// A request has been answered: with none other under way, the connection may give way again,
    /// after every connection that has waited longer.
    fn idle(&self) {
        let mut lists = self.waiting.lock();
        let busy = self.busy.load(Ordering::Relaxed).saturating_sub(1);
        self.busy.store(busy, Ordering::Relaxed);
        if busy > 0 {
            return;
        }
        if self.waiting.busy_after.is_some() {
            let mut streak = self.streak.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(key) = streak.listed.take() {
                lists.busy.remove(&key);
            }
            streak.answered = Some(Instant::now());
        }
        if self.seq.load(Ordering::Relaxed) == UNLISTED && !self.gave_way.is_cancelled() {
            let seq = self.waiting.next.fetch_add(1, Ordering::Relaxed);
            lists.idle.insert(seq, self.gave_way.clone());
            self.seq.store(seq, Ordering::Relaxed);
        }
    }

    /// The connection was upgraded: it serves no more requests, and keeps its place for as long as
    /// the upgrade lasts.
    fn upgraded(&self) {
        let mut lists = self.waiting.lock();
        if let Some(key) = self.streak.lock().unwrap_or_else(PoisonError::into_inner).listed.take() {
            lists.busy.remove(&key);
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let (seq, busy) = (*self.seq.get_mut(), self.streak.get_mut().unwrap_or_else(PoisonError::into_inner).listed.take());
        if seq != UNLISTED || busy.is_some() {
            let mut lists = self.waiting.lock();
            lists.idle.remove(&seq);
            if let Some(key) = busy {
                lists.busy.remove(&key);
            }
        }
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
    _permit: Option<OwnedSemaphorePermit>,
    _slot: Option<ClientSlot>,
    /// What a connection that takes no listener's place holds instead ([`ConnLimits::holding`]).
    _held: Option<Box<dyn Send + Sync>>,
}

impl ConnLimits {
    /// For a connection that takes no place among a listener's: a website's through
    /// `magicpipes up` (step 15d-2), which holds `held` (its person's place among their 64 and the
    /// shared `[ports] max_connections`) instead, until it and anything upgraded from it end.
    pub fn holding(held: impl Send + Sync + 'static) -> Self {
        Self { _permit: None, _slot: None, _held: Some(Box::new(held)) }
    }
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
    /// A connection to a website through `magicpipes up` (step 15d-2): who opened it, for which
    /// tunnel, from where. `None` on every listener.
    pub through: Option<Arc<crate::data::connect::Through>>,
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
    B: Body + Send + Unpin + 'static,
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
                    let Some(stream) = gave_way_or(&ticket, handshake(&acceptor, Patient::new(tcp), peer)).await else { return };
                    let sni = stream.get_ref().1.server_name().map(str::to_ascii_lowercase);
                    let svc = make_service(ConnInfo { peer, sni, limits: limits.clone(), through: None });
                    serve_conn(stream, svc, header_timeout, idle_timeout, stop, ticket).await
                }
                None => serve_conn(Patient::new(tcp), make_service(ConnInfo { peer, sni: None, limits: limits.clone(), through: None }), header_timeout, idle_timeout, stop, ticket).await,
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
/// still reaches the management host, and the reverse. In every count a connection without a
/// request under way gives way to a newcomer when the places run out ([`Waiting`]), so connections
/// that never finish their handshake, or that ask once and keep quiet, can't keep the management
/// host from answering either.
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
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    G: Fn(ConnInfo) -> T + Send + Sync + 'static,
    T: Service<Request<Incoming>, Response = Response<C>, Error = Infallible> + Send + 'static,
    T::Future: Send + 'static,
    C: Body + Send + Unpin + 'static,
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
                Some((handshake(&tls, Patient::new(tcp), peer).await?, peer, pending))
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
            let info = ConnInfo { peer, sni, limits: limits.clone(), through: None };
            if to_site {
                serve_conn(stream, (site.make_service)(info), site.opts.header_read_timeout, site.opts.idle_timeout, stop, ticket).await
            } else {
                serve_conn(stream, make_service(info), opts.header_read_timeout, opts.idle_timeout, stop, ticket).await
            }
        });
    }
}

/// A place among `counts` for an established connection, with its entry among those that may give
/// way. When every place is taken, the one that has waited longest without a request under way gives
/// way; otherwise there is no waiting (a listener of the side's own would have left it in the
/// kernel's queue instead), and `None` drops it. The client's share is checked first, so a client
/// that has used it up can't make anyone else's connection give way.
async fn place(peer: SocketAddr, opts: &ListenOpts, counts: &Counts) -> Option<(Arc<ConnLimits>, Ticket)> {
    let slot = client_slot(peer, opts, counts)?;
    let permit = match counts.permits.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) if counts.waiting.make_room() => {
            tracing::debug!(listener = opts.name, "too many connections; the one idle longest gave way");
            tokio::time::timeout(MAKING_ROOM, counts.permits.clone().acquire_owned()).await.ok()?.ok()?
        }
        Err(_) => {
            tracing::debug!(listener = opts.name, %peer, "too many connections");
            return None;
        }
    };
    Some((Arc::new(ConnLimits { _permit: Some(permit), _slot: slot, _held: None }), counts.waiting.enter()))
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
        Self { permits: Arc::new(Semaphore::new(opts.max_connections)), per_client: Arc::default(), waiting: Arc::new(Waiting::new(opts.busy_gives_way_after)) }
    }
}

/// The next connection, once there's room for it, with its entry among those that may give way;
/// `None` at shutdown. When every place is taken, the connection that has waited longest without a
/// request under way gives way; while every one has a request under way, the newcomer waits for a
/// place, as it would in the kernel's queue, and asks again once one may have been answered.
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
                let mut asked = false;
                loop {
                    // Every place may have had a request under way; look again each
                    // `MAKING_ROOM`, since one may have been answered since.
                    if !asked && counts.waiting.make_room() {
                        tracing::debug!(listener = opts.name, "too many connections; the one idle longest gave way");
                        asked = true;
                    }
                    tokio::select! {
                        _ = shutdown.cancelled() => return None,
                        p = counts.permits.clone().acquire_owned() => break p.expect("semaphore never closed"),
                        _ = tokio::time::sleep(MAKING_ROOM) => {}
                    }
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
    Some((tcp, peer, Arc::new(ConnLimits { _permit: Some(permit), _slot: slot, _held: None })))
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

/// Every connection a listener serves rides out a passing shortage of network buffers ([`Patient`]):
/// an agent's session most of all, since it carries every tunnel of its machine (SEC-088).
async fn handshake(acceptor: &TlsAcceptor, tcp: Patient<TcpStream>, peer: SocketAddr) -> Option<tokio_rustls::server::TlsStream<Patient<TcpStream>>> {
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

/// Serves HTTP on a connection that came through `magicpipes up` to a website (step 15d-2), as a
/// listener serves one of its own: the same HTTP/1.1, header and idle timeouts, and [`Stop`]. It
/// takes no place among a listener's (its limits are its person's, [`ConnLimits::holding`]), so it
/// never gives way to a listener's newcomers, nor makes theirs give way.
pub async fn serve_through<I, S, B>(io: I, svc: S, header_timeout: Duration, idle_timeout: Option<Duration>, stop: Stop)
where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    S: Service<Request<Incoming>, Response = Response<B>, Error = Infallible> + Send + 'static,
    S::Future: Send + 'static,
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // A list of its own, which nobody asks to make room.
    let ticket = Arc::new(Waiting::new(None)).enter();
    serve_conn(io, svc, header_timeout, idle_timeout, stop, ticket).await
}

/// Serves HTTP on `io`. While no request is under way, `waiting` may ask it to give way: it then
/// closes (or, if a request began at that moment, finishes it first).
async fn serve_conn<I, S, B>(io: I, svc: S, header_timeout: Duration, idle_timeout: Option<Duration>, stop: Stop, waiting: Ticket)
where
    I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    S: Service<Request<Incoming>, Response = Response<B>, Error = Infallible> + Send + 'static,
    S::Future: Send + 'static,
    B: Body + Send + Unpin + 'static,
    B::Data: Send,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder.timer(TokioTimer::new()).header_read_timeout(header_timeout).keep_alive(true).max_buf_size(CONN_BUFFER);
    let activity = Activity::new();
    let first = Arc::new(tokio::sync::Notify::new());
    let (seen, gave_way, cut) = (Arc::new(AtomicBool::new(false)), waiting.gave_way.clone(), waiting.cut.clone());
    let svc = Answering { inner: svc, started: first.clone(), seen: seen.clone(), ticket: Arc::new(waiting) };
    let conn = builder.serve_connection(TokioIo::new(activity.track(io)), svc).with_upgrades();
    tokio::pin!(conn);
    let stalled = async {
        match idle_timeout {
            Some(limit) => activity.stalled(limit).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(stalled);
    tokio::select! {
        res = conn.as_mut() => {
            if let Err(e) = res {
                tracing::debug!(error = %e, "connection error");
            }
        }
        // Dropping the connection closes it, and ends the request it was in the middle of.
        _ = &mut stalled => tracing::debug!("closing a stalled connection"),
        // Places ran short, none was idle, and this one's request has been under way longest
        // (`busy_gives_way_after`): it ends here.
        _ = cut.cancelled() => tracing::debug!("closing a connection whose request took longest, to make room"),
        // Another connection needed its place while this one had no request under way
        // ([`Waiting`]). Kept open after an answer, it closes at once; a request that began at
        // that moment is answered first.
        _ = gave_way.cancelled() => {
            if seen.load(Ordering::Relaxed) {
                conn.as_mut().graceful_shutdown();
                tokio::select! {
                    _ = conn.as_mut() => {}
                    _ = &mut stalled => tracing::debug!("closing a stalled connection"),
                }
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
            busy_gives_way_after: None,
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

    /// SEC-064, SEC-069, SEC-077: only a connection without a request under way gives way, the one
    /// idle longest first. With two places: one connection that has had its answer and stays open
    /// gives way to a third; one in the middle of a request keeps its place and is answered. With
    /// both in the middle of a request, a fourth waits, and gets a place once one of them has been
    /// answered.
    #[tokio::test]
    async fn only_a_connection_without_a_request_under_way_gives_way() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| {
            hyper::service::service_fn(|req: Request<Incoming>| async move {
                let _ = http_body_util::BodyExt::collect(req.into_body()).await;
                Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new()))
            })
        };
        tokio::spawn(serve(listener, None, ListenOpts { max_connections: 2, ..opts(4) }, Stop::default(), TaskTracker::new(), make));
        async fn answered(s: &mut tokio::net::TcpStream, wait: Duration) -> Option<bool> {
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(wait, s.read(&mut buf)).await.ok()?.ok()?;
            Some(buf[..n].starts_with(b"HTTP/1.1 200"))
        }
        async fn ask(s: &mut tokio::net::TcpStream) -> Option<bool> {
            s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.ok()?;
            answered(s, Duration::from_secs(2)).await
        }
        // Half a request: its body is still to come.
        async fn start(s: &mut tokio::net::TcpStream) {
            s.write_all(b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 4\r\n\r\nab").await.unwrap();
        }

        let mut idle = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(ask(&mut idle).await, Some(true));
        let mut busy = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(ask(&mut busy).await, Some(true));
        start(&mut busy).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut third = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(ask(&mut third).await, Some(true), "the connection idle longest gave way");
        let mut buf = [0u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut buf)).await;
        assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "and was closed: {closed:?}");
        busy.write_all(b"cd").await.unwrap();
        assert_eq!(answered(&mut busy, Duration::from_secs(2)).await, Some(true), "a request under way keeps its place");

        start(&mut busy).await;
        start(&mut third).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut fourth = tokio::net::TcpStream::connect(addr).await.unwrap();
        fourth.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        assert_eq!(answered(&mut fourth, Duration::from_millis(500)).await, None, "the fourth waits while both are under way");
        third.write_all(b"cd").await.unwrap();
        assert_eq!(answered(&mut third, Duration::from_secs(2)).await, Some(true));
        assert_eq!(answered(&mut fourth, Duration::from_secs(3)).await, Some(true), "and gets a place once one has been answered");
        busy.write_all(b"cd").await.unwrap();
        assert_eq!(answered(&mut busy, Duration::from_secs(2)).await, Some(true), "the other, still under way, kept its place");
    }

    /// SEC-077 (the management host's setting): with `busy_gives_way_after`, requests that never
    /// finish can't hold every place. With two places, both connections in the middle of a request
    /// whose body never comes: a newcomer waits while they are younger than the limit, then the older
    /// one is closed for it and it is answered; the younger keeps its place and is answered. Control:
    /// with no idle connection and none past the limit, the newcomer is not answered.
    #[tokio::test]
    async fn on_a_side_with_a_limit_requests_that_never_finish_give_way_too() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| {
            hyper::service::service_fn(|req: Request<Incoming>| async move {
                let _ = http_body_util::BodyExt::collect(req.into_body()).await;
                Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new()))
            })
        };
        // The limit is well past the control's window (LR-53): the newcomer can be answered no sooner
        // than its first re-ask after the older request turns 3 s, about 3.6 s in, and the control ends
        // at about 1.2 s.
        let opts = ListenOpts { max_connections: 2, busy_gives_way_after: Some(Duration::from_secs(3)), ..opts(4) };
        tokio::spawn(serve(listener, None, opts, Stop::default(), TaskTracker::new(), make));
        async fn answered(s: &mut tokio::net::TcpStream, wait: Duration) -> Option<bool> {
            let mut buf = [0u8; 1024];
            let n = tokio::time::timeout(wait, s.read(&mut buf)).await.ok()?.ok()?;
            Some(buf[..n].starts_with(b"HTTP/1.1 200"))
        }
        let half = b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 4\r\n\r\nab";

        let mut older = tokio::net::TcpStream::connect(addr).await.unwrap();
        older.write_all(half).await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut younger = tokio::net::TcpStream::connect(addr).await.unwrap();
        younger.write_all(half).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let mut newcomer = tokio::net::TcpStream::connect(addr).await.unwrap();
        newcomer.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.unwrap();
        assert_eq!(answered(&mut newcomer, Duration::from_millis(600)).await, None, "control: both are younger than the limit");
        assert_eq!(answered(&mut newcomer, Duration::from_secs(5)).await, Some(true), "the newcomer is answered once one is past it");
        let mut buf = [0u8; 16];
        let closed = tokio::time::timeout(Duration::from_secs(2), older.read(&mut buf)).await;
        assert!(matches!(closed, Ok(Ok(0)) | Ok(Err(_))), "the older request was closed: {closed:?}");
        younger.write_all(b"cd").await.unwrap();
        assert_eq!(answered(&mut younger, Duration::from_secs(2)).await, Some(true), "the younger kept its place");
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

    /// A resolver with certificates for `app.t.test` and `m.t.test` from a fresh development CA,
    /// and a client that trusts that CA.
    fn test_tls() -> (Arc<crate::certs::CertResolver>, tokio_rustls::TlsConnector) {
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;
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
        (resolver, tokio_rustls::TlsConnector::from(Arc::new(client)))
    }

    /// How Eve holds her places on the tunnels' side in [`tunnels_side_under`].
    #[derive(Clone, Copy, Debug)]
    enum Hold {
        /// A request whose head says `content-length: 1000`, three bytes of its body, then nothing.
        BodyThatNeverEnds,
        /// An upgrade (101) to a tunnel of her own, whose application keeps it open.
        Upgrade,
    }

    /// What [`tunnels_side_under`] saw.
    struct Held {
        /// What the newcomer from another network got while Eve held her connections, within 5 s.
        during: Option<String>,
        /// How many of Eve's connections were in place (her request was taken, or her upgrade answered).
        eve_in_place: usize,
        /// Bytes of the download that began before Eve, as its client received them to the end; an
        /// error if it was cut.
        download: Option<Result<usize, String>>,
    }

    /// The download's size: 30 pieces of 1 KiB, one every 200 ms (6 s in all).
    const DOWNLOAD: usize = 30 * 1024;

    /// The tunnels' side of a listener at test size (`max_connections = 4`, `max_per_client = 2`,
    /// PROXY headers from a trusted proxy, and, as `main.rs` sets it, no `busy_gives_way_after` and
    /// no idle timeout, `body_idle_timeout_secs` being unset by default). With `download`, a visitor
    /// from 198.51.100.7 starts a slow download first. Then Eve opens a connection from each address
    /// in `eve` and holds it as `hold` says; then a newcomer from 198.51.100.9 asks. Panics unless
    /// the controls hold: the newcomer is answered before Eve and after her connections close.
    async fn tunnels_side_under(hold: Hold, eve: [&'static str; 4], download: bool) -> Held {
        use http_body_util::{BodyExt, Full, StreamBody};
        use rustls_pki_types::ServerName;
        type Out = http_body_util::combinators::UnsyncBoxBody<bytes::Bytes, Infallible>;

        let (resolver, client) = test_tls();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let tunnels = |info: ConnInfo| {
            hyper::service::service_fn(move |mut req: Request<Incoming>| {
                let limits = info.limits.clone();
                async move {
                    let text = |s: &'static str| Full::new(bytes::Bytes::from_static(s.as_bytes())).boxed_unsync();
                    let resp: Response<Out> = if req.uri().path() == "/download" {
                        let pieces = futures_util::stream::unfold(0usize, |i| async move {
                            if i == DOWNLOAD / 1024 {
                                return None;
                            }
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            Some((Ok::<_, Infallible>(hyper::body::Frame::data(bytes::Bytes::from(vec![b'x'; 1024]))), i + 1))
                        });
                        Response::new(StreamBody::new(pieces).boxed_unsync())
                    } else if req.headers().contains_key(http::header::UPGRADE) {
                        // Eve's own application: it keeps the upgraded connection open. Like the proxy's
                        // WebSocket bridge, the upgrade keeps the connection's limits while it lasts.
                        let on = hyper::upgrade::on(&mut req);
                        tokio::spawn(async move {
                            if let Ok(io) = on.await {
                                let _ = TokioIo::new(io).read(&mut [0u8; 1]).await;
                            }
                            drop(limits);
                        });
                        Response::builder().status(101).header("connection", "upgrade").header("upgrade", "test").body(text("")).unwrap()
                    } else {
                        // An application that reads the whole body before it answers.
                        let _ = req.into_body().collect().await;
                        Response::new(text("tunnels"))
                    };
                    Ok::<_, Infallible>(resp)
                }
            })
        };
        let site_answer = |_: ConnInfo| hyper::service::service_fn(|_: Request<Incoming>| async { Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new())) });
        let trusted = TrustedProxies::new(vec![magicpipes_core::cidr::Cidr::parse("127.0.0.1/32").unwrap()]);
        let sized = ListenOpts { max_connections: 4, proxy_protocol: true, trusted_proxies: trusted, ..opts(2) };
        let site = Site { host: "m.t.test".into(), opts: sized.clone(), make_service: site_answer };
        let acceptor = TlsAcceptor::from(crate::certs::server_config(resolver));
        let stop = Stop::default();
        tokio::spawn(serve_with_site(listener, acceptor, sized, stop.clone(), TaskTracker::new(), tunnels, site));

        // A TLS connection to the tunnels' side from `from` (named in a PROXY header).
        let connect = |from: &'static str| {
            let client = client.clone();
            async move {
                let mut tcp = tokio::net::TcpStream::connect(addr).await.ok()?;
                let family = if from.contains(':') { "TCP6" } else { "TCP4" };
                let to = if from.contains(':') { "2001:db8:ffff::1" } else { "127.0.0.1" };
                tcp.write_all(format!("PROXY {family} {from} {to} 40000 443\r\n").as_bytes()).await.ok()?;
                tokio::time::timeout(Duration::from_secs(2), client.connect(ServerName::try_from("app.t.test").unwrap(), tcp)).await.ok()?.ok()
            }
        };
        // A plain request from `from`: its answer's body, within `wait`.
        let ask = |from: &'static str, wait: Duration| async move {
            let work = async {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(connect(from).await?)).await.ok()?;
                tokio::spawn(conn);
                let req = Request::get("/").header("host", "app.t.test").body(Empty::<bytes::Bytes>::new()).unwrap();
                let body = sender.send_request(req).await.ok()?.into_body().collect().await.ok()?.to_bytes();
                Some(String::from_utf8_lossy(&body).into_owned())
            };
            tokio::time::timeout(wait, work).await.ok()?
        };
        assert_eq!(ask("198.51.100.9", Duration::from_secs(2)).await.as_deref(), Some("tunnels"), "control: the newcomer is answered before Eve");

        // An innocent download that began before Eve: its client reads every byte as it comes.
        let download = if download {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(connect("198.51.100.7").await.expect("the download connects"))).await.unwrap();
            tokio::spawn(conn);
            let req = Request::get("/download").header("host", "app.t.test").body(Empty::<bytes::Bytes>::new()).unwrap();
            let resp = tokio::time::timeout(Duration::from_secs(2), sender.send_request(req)).await.expect("the download starts").unwrap();
            Some(tokio::spawn(async move {
                let body = resp.into_body().collect().await.map_err(|e| e.to_string())?;
                drop(sender);
                Ok::<_, String>(body.to_bytes().len())
            }))
        } else {
            None
        };

        let mut held = Vec::new();
        for from in eve {
            let Some(mut s) = connect(from).await else { continue };
            match hold {
                Hold::BodyThatNeverEnds => {
                    let _ = s.write_all(b"POST /up HTTP/1.1\r\nhost: app.t.test\r\ncontent-length: 1000\r\n\r\nabc").await;
                    let _ = s.flush().await;
                }
                Hold::Upgrade => {
                    let _ = s.write_all(b"GET /ws HTTP/1.1\r\nhost: app.t.test\r\nconnection: upgrade\r\nupgrade: test\r\n\r\n").await;
                    let _ = s.flush().await;
                }
            }
            held.push(s);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Hers is in place if the listener kept it: an upgrade has its 101; a body that never ends
        // has no answer and no close.
        let mut eve_in_place = 0;
        for s in &mut held {
            let mut buf = [0u8; 64];
            match tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 && buf[..n].starts_with(b"HTTP/1.1 101") => eve_in_place += 1,
                Err(_) if matches!(hold, Hold::BodyThatNeverEnds) => eve_in_place += 1,
                _ => {}
            }
        }

        let during = ask("198.51.100.9", Duration::from_secs(5)).await;
        drop(held);
        let mut after = None;
        for _ in 0..20 {
            after = ask("198.51.100.9", Duration::from_secs(2)).await;
            if after.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(after.as_deref(), Some("tunnels"), "control: the newcomer is answered once Eve's connections close");
        let download = match download {
            Some(task) => Some(tokio::time::timeout(Duration::from_secs(15), task).await.map_err(|_| "never finished".to_string()).and_then(|r| r.map_err(|e| e.to_string())).and_then(|r| r)),
            None => None,
        };
        stop.shutdown.cancel();
        stop.nobody_takes_over.cancel();
        Held { during, eve_in_place, download }
    }

    /// Two /64s of one IPv6 /48 (2001:db8:1::/48), Eve's ordinary allocation.
    const ONE_SLASH_48: [&str; 4] = ["2001:db8:1:1::1", "2001:db8:1:1::2", "2001:db8:1:2::1", "2001:db8:1:2::2"];

    /// SEC-077 (tunnels' side), ISO-Q1, ISO-Q5, at test size (4 places, 2 a client, as 10,000 and
    /// 64): two client addresses in different /64s of one IPv6 /48 each keep two connections with a
    /// request under way that never finishes (a head with `content-length`, part of the body, then
    /// nothing). A visitor from another network must be answered within 5 s. Controls: answered
    /// before Eve and after her connections close; a download from a third network that began before
    /// her is served to its end, so a fix that cuts innocent requests fails here too.
    #[tokio::test]
    async fn one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish() {
        let held = tunnels_side_under(Hold::BodyThatNeverEnds, ONE_SLASH_48, true).await;
        let download = held.download.expect("a download");
        assert_eq!(download, Ok(DOWNLOAD), "control: the download that began before Eve is served to its end");
        assert!(held.eve_in_place >= 2, "control: Eve's connections were taken ({} in place)", held.eve_in_place);
        assert_eq!(held.during.as_deref(), Some("tunnels"), "one /48 held every place of the tunnels' side ({} of Eve's in place)", held.eve_in_place);
    }

    /// SEC-077 (tunnels' side, upgrades), ISO-Q1, ISO-Q5: as above, with each of Eve's connections an
    /// upgraded (101) stream to a tunnel of her own, which `attach` takes out of both lists for good.
    /// Same controls.
    #[tokio::test]
    async fn one_network_cannot_hold_every_tunnel_place_with_upgrades_of_its_own() {
        let held = tunnels_side_under(Hold::Upgrade, ONE_SLASH_48, true).await;
        let download = held.download.expect("a download");
        assert_eq!(download, Ok(DOWNLOAD), "control: the download that began before Eve is served to its end");
        assert!(held.eve_in_place >= 2, "control: Eve's upgrades were answered ({} in place)", held.eve_in_place);
        assert_eq!(held.during.as_deref(), Some("tunnels"), "one /48's upgrades held every place of the tunnels' side ({} of Eve's in place)", held.eve_in_place);
    }

    /// SEC-077's remainder, a record (not a fix target): four clients on four different networks
    /// (four IPv4 addresses), each within its share, keep every place of the tunnels' side with a
    /// request that never finishes. Today a newcomer from a fifth network is not answered while they
    /// hold; this pins that edge so a change to it is seen. Control: answered before and after.
    #[tokio::test]
    async fn four_networks_within_their_shares_still_hold_every_tunnel_place() {
        let held = tunnels_side_under(Hold::BodyThatNeverEnds, ["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"], false).await;
        assert_eq!(held.eve_in_place, 4, "control: all four were taken");
        assert_eq!(held.during, None, "the record changed: a newcomer was answered while four networks held every place");
    }

    /// SEC-083, T08-R-1, ISO-Q1, ISO-Q5: on a side with `busy_gives_way_after` (the management host's
    /// setting), two places, 1.5 s. Two kept connections each send `POST` with `content-length: 4`
    /// and `ab`, then every second `cd` and the next half request in one write, so each request is
    /// always younger than the limit and no new connection is needed. A newcomer must still be
    /// answered within 5 s. Controls: answered before and after; each of the two was answered at
    /// least once while it renewed (so the renewal is real requests, not a stuck connection).
    #[tokio::test]
    async fn requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let make = |_: ConnInfo| {
            hyper::service::service_fn(|req: Request<Incoming>| async move {
                let _ = http_body_util::BodyExt::collect(req.into_body()).await;
                Ok::<_, Infallible>(Response::new(Empty::<bytes::Bytes>::new()))
            })
        };
        let opts = ListenOpts { max_connections: 2, busy_gives_way_after: Some(Duration::from_millis(1500)), ..opts(4) };
        tokio::spawn(serve(listener, None, opts, Stop::default(), TaskTracker::new(), make));
        let ask = |wait: Duration| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
            s.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.ok()?;
            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(wait, s.read(&mut buf)).await.ok()?.ok()?;
            Some(buf[..n].starts_with(b"HTTP/1.1 200"))
        };
        assert_eq!(ask(Duration::from_secs(2)).await, Some(true), "control: answered before");

        let half = b"POST / HTTP/1.1\r\nhost: x\r\ncontent-length: 4\r\n\r\nab";
        let stop = CancellationToken::new();
        let answers: Arc<[AtomicU64; 2]> = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
        for i in 0..2 {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(half).await.unwrap();
            let (stop, answers) = (stop.clone(), answers.clone());
            tokio::spawn(async move {
                let (mut r, mut w) = s.into_split();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(k) = r.read(&mut buf).await {
                        if k == 0 {
                            break;
                        }
                        let n = buf[..k].windows(12).filter(|w| w == b"HTTP/1.1 200").count() as u64;
                        answers[i].fetch_add(n, Ordering::Relaxed);
                    }
                });
                while !stop.is_cancelled() {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    if w.write_all(&[b"cd".as_slice(), half].concat()).await.is_err() {
                        break;
                    }
                }
            });
        }
        // Control: the renewal is real requests, answered, on both connections, before the newcomer.
        let renewing = async {
            while answers.iter().any(|a| a.load(Ordering::Relaxed) < 2) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        assert!(tokio::time::timeout(Duration::from_secs(5), renewing).await.is_ok(), "control: each of Eve's connections had two answers");
        let during = ask(Duration::from_secs(5)).await;
        let answered: Vec<u64> = answers.iter().map(|a| a.load(Ordering::Relaxed)).collect();
        stop.cancel();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        // Her connections are still open (only their writers stopped): their requests age past the
        // limit, and a newcomer gets a place once one is.
        assert_eq!(ask(Duration::from_secs(4)).await, Some(true), "control: answered once they stop renewing");
        assert_eq!(during, Some(true), "two kept connections renewing a request every second held every place ({answered:?} answers)");
    }
}
