//! HTTP/1.1 reverse proxy over agent data streams.
//!
//! For each public request: resolve the route, then send the request over an HTTP/1.1 client
//! connection to the owning agent: an idle one from the [`super::pool`] when there is one, else
//! a new yamux stream on the agent's session that announces the tunnel id. A connection goes
//! back to the pool once its response has been read to the end. Bodies stream in both directions
//! (hyper `Incoming` is passed through untouched). `Upgrade` requests (WebSockets) and readiness
//! probes get a connection of their own; upgrades are bridged as raw byte streams after the
//! `101` response.

// Error pages are returned by value through `Result<_, Response>` on purpose.
#![allow(clippy::result_large_err)]

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use hyper::client::conn::http1::SendRequest;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::mux::{ClientUse, MuxHandle};
use magicpipes_core::proto::{self, ERROR_HEADER, PROBE_ACK_HEADER, PROBE_HEADER, ServerOpen};
use magicpipes_core::theme::PALETTE;
use tokio_util::sync::CancellationToken;

use super::io::{StatusPrefixed, UpstreamStatus, bridge, find_status};
use super::{gate, pool};
use super::{AgentLink, DataPlane, Outcome, Route};
use crate::authz::Principal;
use crate::forwarded::{TrustedProxies, client_key};
use crate::listen::ConnInfo;

pub type ProxyBody = BoxBody<Bytes, BodyError>;
/// What ends a response body early: the application's connection, or the visitor's access.
pub type BodyError = Box<dyn std::error::Error + Send + Sync>;

/// `Strict-Transport-Security` on the pages MagicPipes serves, on tunnel hosts and the management host.
pub const HSTS: &str = "max-age=31536000";

/// How long a removed tunnel's WebSockets may stay open for the agent to end them.
const REMOVAL_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

const HOP_BY_HOP: &[HeaderName] = &[
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

pub async fn handle(
    dp: Arc<DataPlane>,
    conn: Arc<ConnInfo>,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, Infallible> {
    Ok(match proxy(&dp, &conn, req).await {
        Ok(resp) => resp,
        // What MagicPipes answers itself on a tunnel host keeps browsers to HTTPS there, as the
        // management host does. An application's own responses say what their owner chose.
        Err(mut resp) => {
            resp.headers_mut().insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(HSTS));
            resp
        }
    })
}

async fn proxy(dp: &Arc<DataPlane>, conn: &ConnInfo, mut req: Request<Incoming>) -> Result<Response<ProxyBody>, Response<ProxyBody>> {
    if req.method() == Method::CONNECT {
        return Err(error_page(ErrorCode::MethodNotAllowed, "CONNECT is not supported."));
    }
    let host = request_host(&req)
        .ok_or_else(|| error_page(ErrorCode::BadHost, "Missing or invalid Host header."))?;
    // The certificate presented was chosen by SNI; never serve another tunnel's hostname on it.
    if conn.sni.as_deref().is_some_and(|sni| sni != host) {
        return Err(error_page(ErrorCode::MisdirectedRequest, "Host does not match the TLS server name."));
    }
    let mut route = dp
        .lookup(&host)
        .ok_or_else(|| error_page(ErrorCode::TunnelNotFound, "There is no tunnel at this address."))?;
    let (admitted, changes, client_ip, trusted);
    let untrusted = TrustedProxies::default();
    match &conn.through {
        // The public path's one test (step 15d-2): a website reached only through `magicpipes up`
        // answers as an address with no tunnel, before anything else, sign-in paths included.
        None if route.up_only => return Err(error_page(ErrorCode::TunnelNotFound, "There is no tunnel at this address.")),
        None => {
            client_ip = dp.settings.trusted_proxies.client_ip(conn.peer.ip(), req.headers());
            trusted = &dp.settings.trusted_proxies;
            // Fails like an unknown hostname: a client outside the allowed networks learns nothing.
            if !route.access.allows_network(client_ip) {
                return Err(error_page(ErrorCode::TunnelNotFound, "There is no tunnel at this address."));
            }
            // MagicPipes answers its own sign-in paths, on public tunnels too: a name can turn private or
            // pass to someone else's private tunnel, and what a public application put at these paths
            // (a cached page, a service worker's script) must not be there for its sign-in.
            if req.uri().path().starts_with(crate::tunnel_auth::RESERVED_PREFIX) {
                return Err(gate::reserved(dp, req, &host).await);
            }
            (admitted, changes) = admit_public(dp, &req, &host, &mut route, client_ip).await?;
        }
        // Through `up`: the person the pass says, from the address `connect` found; no PROXY header
        // or forwarding header inside is believed. Only the website it was opened for, never
        // another host; and nothing of the sign-in, which this connection has no use for.
        Some(through) => {
            (client_ip, trusted) = (through.client, &untrusted);
            if req.uri().path().starts_with(crate::tunnel_auth::RESERVED_PREFIX) {
                return Err(error_page(ErrorCode::NotFound, "There is nothing here."));
            }
            // Subscribed before the route is looked up again, as for a private tunnel (SEC-048).
            let watching = dp.generation.subscribe();
            let table = dp.table();
            route = table.by_host.get(&host).cloned().ok_or_else(|| error_page(ErrorCode::TunnelNotFound, "There is no tunnel at this address."))?;
            let who = gate::admit_through(&table, &route, through)
                .ok_or_else(|| error_page(ErrorCode::TunnelNotFound, "There is no tunnel at this address."))?;
            if !route.cross_site && gate::from_another_site_through_up(&req) {
                return Err(error_page(
                    ErrorCode::Forbidden,
                    "This website doesn't accept requests from pages on other sites, except a link someone follows.",
                ));
            }
            (admitted, changes) = (Some(who), Some(watching));
        }
    }
    let mut admitted = admitted;

    let (route, agent) = match route.agent.clone().filter(|a| a.is_online()) {
        Some(a) => (route, a),
        // Just after a handover to a new version of the server, its machine may be on its way.
        None => match dp.wait_for_agent(&route, |dp| dp.lookup(&host)).await {
            Some(found) => found,
            None => {
                route.stats.record(Outcome::AgentOffline);
                return Err(error_page(ErrorCode::AgentOffline, "The MagicPipes agent serving this tunnel is not connected."));
            }
        },
    };

    let client = client_key(client_ip);
    let probe = take_probe_nonce(req.headers_mut());
    let upgrade = is_upgrade(req.headers());
    let client_upgrade = upgrade.then(|| hyper::upgrade::on(&mut req));
    prepare_request(&mut req, &host, conn.peer, upgrade, trusted, &dp.settings.identity_headers)?;
    // MagicPipes' own cookies are never the application's, public or private: a name can pass to
    // someone else, and a browser still sends what it was given for it.
    gate::strip_cookies(req.headers_mut());
    if let Some(a) = &admitted {
        // The application learns who is asking. Clients can't forge these: `prepare_request`
        // dropped every client-sent x-magicpipes-* header.
        let h = req.headers_mut();
        if let (Ok(email), Ok(id)) = (HeaderValue::from_str(&a.user.email), HeaderValue::from_str(&a.user_id)) {
            h.insert("x-magicpipes-user", email);
            h.insert("x-magicpipes-user-id", id);
        }
    }

    // An upgraded connection outlives this HTTP connection; it keeps the listener's limits.
    let limits = conn.limits.clone();
    let (progress, uploading) = tokio::sync::watch::channel(());
    let req = req.map(|inner| Progress { inner, progress, stats: route.stats.clone() });
    let timeout = dp.settings.upstream_response_timeout;
    let started = std::time::Instant::now();
    // A probe checks that the agent opened a stream for it, and an upgrade keeps its stream:
    // both get a connection of their own. Everything else shares pooled ones.
    let (resp, reuse) = if upgrade || probe.is_some() {
        let upstream = open_upstream(dp, &route, &agent, client).await?;
        let (mut sender, conn) = upstream_http().handshake::<_, Progress<Incoming>>(TokioIo::new(upstream))
            .await
            .map_err(|_| upstream_error(&route, UpstreamStatus::Closed))?;
        tokio::spawn(async move {
            if let Err(e) = conn.with_upgrades().await {
                tracing::debug!(error = %e, "upstream connection ended");
            }
        });
        (answer(&route, response_within(sender.send_request(req), uploading, timeout).await)?, None)
    } else {
        // A client's share is the agent's, whichever of its connections is used.
        let used = agent.pick().and_then(|s| s.client_use(client)).ok_or_else(|| refused(&route))?;
        let version = route.version;
        let (resp, sender, session) = send_shared(dp, &route, &agent, req, uploading).await?;
        (resp, Some((sender, used, version, session)))
    };
    route.stats.record(Outcome::Ok);
    route.stats.latency.record(started.elapsed());
    // Back to the pool once the response has been read to the end; a response cut short closes
    // the connection instead. The client's place is kept until then.
    let mut resp = match reuse {
        Some((mut sender, used, version, session)) => {
            let (dp, tunnel, back) = (dp.clone(), route.tunnel_id.clone(), ComingBack::new(session));
            tokio::spawn(async move {
                if sender.ready().await.is_ok() {
                    dp.pool.put(&tunnel, back.0.clone(), version, sender);
                }
                // Then wakes the requests waiting for a connection.
                drop(back);
            });
            resp.map(|inner| Sending { inner: Holding { inner, _used: Some(used) }, stats: route.stats.clone() })
        }
        None => resp.map(|inner| Sending { inner: Holding { inner, _used: None }, stats: route.stats.clone() }),
    };

    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(client_upgrade) = client_upgrade else {
            return Err(error_page(ErrorCode::BadUpstream, "Unexpected protocol switch."));
        };
        let upstream_upgrade = hyper::upgrade::on(&mut resp);
        let idle = dp.settings.websocket_idle_timeout;
        let stop = CancellationToken::new();
        // Recheck on every change to routes, users or tags, for everyone: a public tunnel can turn
        // private. Close once access is gone.
        {
            let (dp, stop, host, tunnel, admitted) = (dp.clone(), stop.clone(), host.clone(), route.tunnel_id.clone(), admitted.take());
            let through = conn.through.is_some();
            tokio::spawn(async move {
                tokio::select! {
                    _ = stop.cancelled() => {}
                    _ = revoked(&dp, &host, &tunnel, admitted.as_ref(), client_ip, through) => stop.cancel(),
                }
            });
        }
        let stats = route.stats.clone();
        tokio::spawn(async move {
            match tokio::try_join!(client_upgrade, upstream_upgrade) {
                Ok((client, upstream)) => bridge(TokioIo::new(client), TokioIo::new(upstream), Some(idle), stop.clone(), stats).await,
                Err(e) => tracing::debug!(error = %e, "upgrade failed"),
            }
            // Ends the watcher, if any.
            stop.cancel();
            drop(limits);
        });
        clean_response_headers(resp.headers_mut(), true);
    } else {
        clean_response_headers(resp.headers_mut(), false);
    }
    if resp.headers().contains_key(header::SET_COOKIE) {
        // MagicPipes' own cookies on this host are the server's alone, public or private.
        gate::drop_our_set_cookies(resp.headers_mut());
        if !dp.settings.shared_domains.is_empty() {
            gate::keep_cookies_to_the_tunnel(resp.headers_mut(), &host, &dp.settings.shared_domains, &dp.table().below);
        }
    }
    if let Some(nonce) = probe
        && let Ok(v) = HeaderValue::from_str(&format!("{} {}", route.tunnel_id, nonce)) {
            resp.headers_mut().insert(PROBE_ACK_HEADER, v);
        }
    // A private tunnel's response ends with its visitor's access, as an upgraded connection does
    // (SEC-035, and above for a 101); a public tunnel's goes on, even if the tunnel turns private
    // meanwhile.
    Ok(match admitted.zip(changes) {
        Some((who, changes)) => {
            let through = conn.through.is_some();
            resp.map(|inner| Admitting { inner, dp: dp.clone(), host, route, who, client: client_ip, changes, through }.boxed())
        }
        None => resp.map(|inner| inner.map_err(BodyError::from).boxed()),
    })
}

/// Who a request on a public listener, from a network `route` allows, is let in as (the route is
/// looked up again for a private tunnel): nobody in particular for a public tunnel, the user a tunnel
/// cookie names for a private one, with what ends that user's response (SEC-048); or the answer
/// MagicPipes gives instead: a sign-in, or a refusal.
async fn admit_public(
    dp: &Arc<DataPlane>,
    req: &Request<Incoming>,
    host: &str,
    route: &mut Arc<Route>,
    client_ip: IpAddr,
) -> Result<(Option<gate::Admitted>, Option<tokio::sync::watch::Receiver<u64>>), Response<ProxyBody>> {
    // Public tunnels admit anyone; private ones a signed-in user who may connect.
    if route.access.admits(&Principal::Anonymous, client_ip) {
        return Ok((None, None));
    }
    // Subscribed, then the route looked up again and that one admitted: a publish since is
    // either in the route checked or seen by the response's first frame, never missed between
    // the lookup and the response head (SEC-048). Only private tunnels pay for it.
    let changes = dp.generation.subscribe();
    *route = dp
        .lookup(host)
        .filter(|r| r.access.allows_network(client_ip) && !r.up_only)
        .ok_or_else(|| error_page(ErrorCode::TunnelNotFound, "There is no tunnel at this address."))?;
    if route.access.admits(&Principal::Anonymous, client_ip) {
        return Ok((None, None));
    }
    let admitted = gate::check(dp, req, host, route)?;
    // The edge rule (SEC-013): a page on a sibling tunnel or another site can make
    // the visitor's browser send this with their cookie, so an unsafe method or a
    // WebSocket from another origin is refused, unless the tunnel allows it.
    if !route.cross_site && gate::from_another_origin(req) {
        return Err(error_page(
            ErrorCode::Forbidden,
            "This tunnel doesn't accept changes or WebSockets from pages on other sites or other tunnels.",
        ));
    }
    Ok((Some(admitted), Some(changes)))
}

/// A private tunnel's response body, which ends (cutting the connection) at the first frame after
/// its visitor may no longer use the tunnel: a publish that no longer admits them, or the expiry of
/// the cookie they asked with. Checked as frames pass, so it needs no task or timer: a response
/// that finishes at once costs a clock read per frame, and the table only after a publish. One the
/// application has stopped sending ends at its next frame, or at `body_idle_timeout_secs`.
struct Admitting<B> {
    inner: B,
    dp: Arc<DataPlane>,
    host: String,
    route: Arc<Route>,
    who: gate::Admitted,
    client: IpAddr,
    changes: tokio::sync::watch::Receiver<u64>,
    /// It came through `magicpipes up` ([`gate::still_admitted`]).
    through: bool,
}

impl<B> Admitting<B> {
    fn still_admitted(&mut self) -> bool {
        // As `tunnel_auth` takes the cookie: through its last second.
        if magicpipes_core::unix_now() > self.who.expires_at {
            return false;
        }
        if !self.changes.has_changed().unwrap_or(true) {
            return true;
        }
        self.changes.mark_unchanged();
        gate::still_admitted(&self.dp.table(), &self.host, &self.route.tunnel_id, Some(&self.who), self.client, self.through)
    }
}

impl<B> hyper::body::Body for Admitting<B>
where
    B: hyper::body::Body + Unpin,
    B::Error: Into<BodyError>,
{
    type Data = B::Data;
    type Error = BodyError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(_))) = &polled
            && !self.still_admitted()
        {
            tracing::debug!(tunnel = %self.route.tunnel_id, user = %self.who.user_id, "ending a response its visitor may no longer have");
            return std::task::Poll::Ready(Some(Err("the visitor's access to the tunnel ended".into())));
        }
        polled.map(|f| f.map(|r| r.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Returns once a long-lived connection may no longer use the tunnel it was opened to: at once if
/// its access is gone, or when the tunnel cookie it was opened with expires (SEC-032). A removed
/// tunnel's agent ends the connection itself, with a last word for the visitor if it has one (a
/// web terminal's), so that gets a moment first.
async fn revoked(dp: &DataPlane, host: &str, tunnel: &str, who: Option<&gate::Admitted>, client: IpAddr, through: bool) {
    match who {
        Some(a) => {
            tokio::select! {
                _ = access_gone(dp, host, tunnel, who, client, through) => {}
                _ = super::terminal::until(a.expires_at) => {}
            }
        }
        None => access_gone(dp, host, tunnel, who, client, through).await,
    }
}

async fn access_gone(dp: &DataPlane, host: &str, tunnel: &str, who: Option<&gate::Admitted>, client: IpAddr, through: bool) {
    let mut changes = dp.generation.subscribe();
    loop {
        let table = dp.table();
        if !gate::still_admitted(&table, host, tunnel, who, client, through) {
            if table.by_host.get(host).is_none_or(|r| r.tunnel_id != tunnel) {
                tokio::time::sleep(REMOVAL_GRACE).await;
            }
            return;
        }
        if changes.changed().await.is_err() {
            return;
        }
    }
}

type Sent = Option<Result<Response<Incoming>, hyper::Error>>;

/// The response, or the error page for a failed or timed-out request.
fn answer(route: &Route, sent: Sent) -> Result<Response<Incoming>, Response<ProxyBody>> {
    match sent {
        Some(Ok(resp)) => Ok(resp),
        // The application answered, with a head larger than what is kept for one (`CONN_BUFFER`,
        // about 64 KiB to 100 KiB): its own fault, like its own 500s, so it isn't counted as
        // "couldn't reach app", and the page says what happened (LR-51).
        Some(Err(e)) if e.is_parse_too_large() => {
            route.stats.record(Outcome::Ok);
            Err(error_page(ErrorCode::UpstreamError, "The local application answered with more headers than can be passed on."))
        }
        Some(Err(e)) => {
            let status = find_status(&e).unwrap_or(UpstreamStatus::Closed);
            Err(upstream_error(route, status))
        }
        None => {
            route.stats.record(Outcome::TimedOut);
            Err(error_page(ErrorCode::UpstreamTimeout, "The local application did not respond in time."))
        }
    }
}

/// Turned away for want of room: counted on the tunnel, not as a request.
fn refused(route: &Route) -> Response<ProxyBody> {
    route.stats.refuse();
    busy()
}

fn busy() -> Response<ProxyBody> {
    error_page(ErrorCode::AgentBusy, "This tunnel is handling too many connections. Try again shortly.")
}

/// A pooled connection whose response is under way, counted on its session as on its way back
/// ([`MuxHandle::lend`]) until dropped, whether it went back to the pool or was closed.
struct ComingBack(MuxHandle);

impl ComingBack {
    fn new(session: MuxHandle) -> Self {
        session.lend();
        Self(session)
    }
}

impl Drop for ComingBack {
    fn drop(&mut self) {
        self.0.came_back();
    }
}

/// Sends `req` over an idle pooled connection, or a new one on the agent's connection with the
/// most room, and says which session it went on. A pooled connection that the application closed
/// just as it was taken refuses the request before sending any of it; the request then goes over a
/// new connection. When the agent's streams are all in use and none is idle, it waits for a
/// connection on its way back to the pool, and takes that.
async fn send_shared(
    dp: &DataPlane,
    route: &Route,
    agent: &AgentLink,
    req: Request<Progress<Incoming>>,
    uploading: tokio::sync::watch::Receiver<()>,
) -> Result<(Response<Incoming>, SendRequest<Progress<Incoming>>, MuxHandle), Response<ProxyBody>> {
    let timeout = dp.settings.upstream_response_timeout;
    let deadline = tokio::time::Instant::now() + pool::RETURN_WAIT;
    let mut req = req;
    loop {
        let Some(session) = agent.pick() else {
            route.stats.record(Outcome::AgentOffline);
            return Err(error_page(ErrorCode::AgentOffline, "The MagicPipes agent serving this tunnel is not connected."));
        };
        let seen = session.returns();
        if let Some((mut sender, on)) = dp.pool.take(&route.tunnel_id, session, route.version) {
            match response_within(sender.try_send_request(req), uploading.clone(), timeout).await {
                Some(Ok(resp)) => return Ok((resp, sender, on)),
                Some(Err(mut e)) => match e.take_message() {
                    Some(unsent) => req = unsent,
                    None => return Err(answer(route, Some(Err(e.into_error()))).unwrap_err()),
                },
                None => return Err(answer(route, None).unwrap_err()),
            }
        }
        let Some(mut sender) = connect_shared(dp, route, session).await? else {
            // The connection with the most room is full, so all are: wait for one coming back on any.
            if session.data_streams_full() && session.wait_for_return(seen, deadline).await {
                continue;
            }
            return Err(refused(route));
        };
        let resp = answer(route, response_within(sender.send_request(req), uploading, timeout).await)?;
        return Ok((resp, sender, session.clone()));
    }
}

/// HTTP/1.1 to the agent's application over a stream. hyper reads ahead as far as its buffer goes,
/// above the stream's receive window, and its default buffer (about 400 KiB) times the 224 streams of
/// an agent connection let one agent make the server hold far more than its window (SEC-082). A
/// response's head must fit in it too.
pub(crate) fn upstream_http() -> hyper::client::conn::http1::Builder {
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(magicpipes_core::mux::COPY_BUFFER);
    builder
}

/// A new HTTP/1.1 connection over a shared stream, for the pool; `None` when the session has no
/// stream to spare. When its streams are used up, idle pooled ones on it are closed to make room.
async fn connect_shared(dp: &DataPlane, route: &Route, session: &MuxHandle) -> Result<Option<SendRequest<Progress<Incoming>>>, Response<ProxyBody>> {
    let fail = || {
        route.stats.record(Outcome::AgentOffline);
        error_page(ErrorCode::AgentUnavailable, "Could not open a stream to the MagicPipes agent.")
    };
    let open = dp.settings.stream_open_timeout;
    let mut stream = match dp.with_room(session, || session.open_shared(open)).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
        Err(_) => return Err(fail()),
    };
    proto::write_frame(&mut stream, &ServerOpen::Data { tunnel_id: route.tunnel_id.clone(), peer: None })
        .await
        .map_err(|_| fail())?;
    let (sender, conn) = upstream_http().handshake::<_, Progress<Incoming>>(TokioIo::new(StatusPrefixed::new(stream)))
        .await
        .map_err(|_| upstream_error(route, UpstreamStatus::Closed))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            tracing::debug!(error = %e, "upstream connection ended");
        }
    });
    Ok(Some(sender))
}

/// A response body that keeps the client's place in the agent's budget until it is done.
struct Holding<B> {
    inner: B,
    /// `None` on a connection of the request's own (an upgrade or a probe).
    _used: Option<ClientUse>,
}

impl<B: hyper::body::Body + Unpin> hyper::body::Body for Holding<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// A response body that counts the bytes it passes on to the visitor.
struct Sending<B> {
    inner: B,
    stats: Arc<super::RouteStats>,
}

impl<B: hyper::body::Body + Unpin> hyper::body::Body for Sending<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            self.stats.bytes_out.fetch_add(bytes::Buf::remaining(data) as u64, std::sync::atomic::Ordering::Relaxed);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// A request body that reports each chunk it passes on, so a long upload counts as progress, and
/// counts its bytes.
pub(super) struct Progress<B> {
    inner: B,
    progress: tokio::sync::watch::Sender<()>,
    stats: Arc<super::RouteStats>,
}

impl<B: hyper::body::Body + Unpin> hyper::body::Body for Progress<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(Ok(frame))) = &polled {
            self.progress.send_replace(());
            if let Some(data) = frame.data_ref() {
                self.stats.bytes_in.fetch_add(bytes::Buf::remaining(data) as u64, std::sync::atomic::Ordering::Relaxed);
            }
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Waits for the response head, allowing `timeout` without progress: each request body chunk
/// starts the wait again, so an upload can take as long as it needs while it keeps moving, and
/// the application then has `timeout` to start answering. `None` when the time ran out.
async fn response_within<F: std::future::Future>(send: F, mut uploading: tokio::sync::watch::Receiver<()>, timeout: std::time::Duration) -> Option<F::Output> {
    tokio::pin!(send);
    let mut body_open = true;
    loop {
        let step = async {
            if body_open {
                tokio::select! {
                    r = &mut send => return Some(r),
                    // An error means the body is finished (and dropped): only the answer is left.
                    changed = uploading.changed() => body_open = changed.is_ok(),
                }
                None
            } else {
                Some((&mut send).await)
            }
        };
        match tokio::time::timeout(timeout, step).await {
            Ok(Some(r)) => return Some(r),
            Ok(None) => {}
            Err(_) => return None,
        }
    }
}

async fn open_upstream(dp: &DataPlane, route: &Route, agent: &AgentLink, client: IpAddr) -> Result<StatusPrefixed<magicpipes_core::mux::MuxStream>, Response<ProxyBody>> {
    let fail = || {
        route.stats.record(Outcome::AgentOffline);
        error_page(ErrorCode::AgentUnavailable, "Could not open a stream to the MagicPipes agent.")
    };
    let timeout = dp.settings.stream_open_timeout;
    let mut stream = match dp.with_room_or_wait(agent, move |session| async move { session.open_data(timeout, client).await }).await {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Err(refused(route)),
        Err(_) => return Err(fail()),
    };
    proto::write_frame(&mut stream, &ServerOpen::Data { tunnel_id: route.tunnel_id.clone(), peer: None })
        .await
        .map_err(|_| fail())?;
    Ok(StatusPrefixed::new(stream))
}

fn upstream_error(route: &Route, status: UpstreamStatus) -> Response<ProxyBody> {
    match status {
        UpstreamStatus::LocalUnreachable => {
            route.stats.record(Outcome::LocalUnreachable);
            error_page(
                ErrorCode::LocalUnreachable,
                "The tunnel is connected, but the local application is not accepting connections.",
            )
        }
        UpstreamStatus::UnknownTunnel => {
            route.stats.record(Outcome::AgentOffline);
            error_page(ErrorCode::TunnelInactive, "The agent no longer serves this tunnel.")
        }
        _ => {
            route.stats.record(Outcome::LocalUnreachable);
            error_page(
                ErrorCode::UpstreamError,
                "The local application closed the connection without a valid response.",
            )
        }
    }
}

/// Lowercased host without port, from `Host` (or the authority of an absolute-form URI, which
/// must then match `Host`). Absolute-form URIs naming other hosts are rejected: no open proxy.
fn request_host(req: &Request<Incoming>) -> Option<String> {
    let header = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(strip_port);
    let uri_host = req.uri().host().map(|h| h.to_ascii_lowercase());
    match (header, uri_host) {
        (Some(h), Some(u)) if h != u => None,
        (Some(h), _) => Some(h),
        (None, u) => u,
    }
    .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'))
}

fn strip_port(h: &str) -> String {
    let h = h.trim();
    let host = match h.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => h,
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn take_probe_nonce(headers: &mut HeaderMap) -> Option<String> {
    let nonce = headers.get(PROBE_HEADER).and_then(|v| v.to_str().ok()).map(str::to_string);
    nonce.filter(|n| !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn connection_has(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|t| t.trim().eq_ignore_ascii_case(token))
}

pub(super) fn is_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(header::UPGRADE) && connection_has(headers, "upgrade")
}

/// Whether a client's header `name` is one only the server may send an application: MagicPipes'
/// own, or an authenticating proxy's `identity` headers; or a spelling of one of those or of a
/// forwarding header with `_` for `-` (SEC-028), which servers that map both to one variable
/// (`HTTP_X_FORWARDED_PREFIX`) read as the real one. An identity header's name is compared with
/// `_` read as `-` on both sides, since one may be configured with either (SEC-045). Other names
/// with `_` pass, as applications use them (`api_key`).
fn only_the_servers(name: &str, identity: &[HeaderName]) -> bool {
    if name.starts_with("x-magicpipes-") || identity.iter().any(|h| same_when_dashed(h.as_str(), name)) {
        return true;
    }
    if !name.contains('_') {
        return false;
    }
    let dashed = name.replace('_', "-");
    dashed.starts_with("x-magicpipes-") || crate::forwarded::is_forwarding(&dashed) || identity.iter().any(|h| h.as_str() == dashed)
}

/// Whether two header names are the same with every `_` read as `-`.
fn same_when_dashed(a: &str, b: &str) -> bool {
    let dash = |c: u8| if c == b'_' { b'-' } else { c };
    a.len() == b.len() && a.bytes().zip(b.bytes()).all(|(x, y)| dash(x) == dash(y))
}

/// Removes hop-by-hop and MagicPipes headers and adds forwarding headers.
fn prepare_request(
    req: &mut Request<Incoming>,
    host: &str,
    peer: SocketAddr,
    upgrade: bool,
    trusted: &TrustedProxies,
    identity: &[HeaderName],
) -> Result<(), Response<ProxyBody>> {
    // Absolute-form -> origin-form.
    if req.uri().authority().is_some() {
        let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
        *req.uri_mut() = pq.parse::<Uri>().map_err(|_| error_page(ErrorCode::BadUri, "Invalid request URI."))?;
    }
    let headers = req.headers_mut();
    let upgrade_value = headers.get(header::UPGRADE).cloned();
    strip_hop_by_hop(headers);
    let mp: Vec<HeaderName> = headers.keys().filter(|k| only_the_servers(k.as_str(), identity)).cloned().collect();
    for k in mp {
        headers.remove(k);
    }
    if upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        if let Some(v) = upgrade_value {
            headers.insert(header::UPGRADE, v);
        }
    }
    trusted.rewrite(peer.ip(), headers);
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if let Ok(v) = HeaderValue::from_str(host) {
        headers.insert("x-forwarded-host", v);
    }
    Ok(())
}

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<String> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect();
    for name in listed {
        if let Ok(h) = HeaderName::from_bytes(name.as_bytes()) {
            headers.remove(h);
        }
    }
    for h in HOP_BY_HOP {
        headers.remove(h);
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
}

fn clean_response_headers(headers: &mut HeaderMap, switching: bool) {
    let upgrade_value = headers.get(header::UPGRADE).cloned();
    strip_hop_by_hop(headers);
    let mp: Vec<HeaderName> = headers.keys().filter(|k| k.as_str().starts_with("x-magicpipes-")).cloned().collect();
    for k in mp {
        headers.remove(k);
    }
    if switching {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        if let Some(v) = upgrade_value {
            headers.insert(header::UPGRADE, v);
        }
    }
}

/// A response generated by MagicPipes (never by the application); tagged with `x-magicpipes-error`.
/// `message` is text, escaped here whatever it holds (SEC-025).
pub fn error_page(code: ErrorCode, message: &str) -> Response<ProxyBody> {
    let message = crate::mgmt::esc(message);
    let status = StatusCode::from_u16(code.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    // The management UI's palette, without the rest of its styles: these pages can be requested by anyone.
    let body = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>{status}</title><style>
{PALETTE}body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px 16px;box-sizing:border-box;background:var(--bg);color:var(--ink);font:15px/1.55 ui-sans-serif,-apple-system,"Helvetica Neue",sans-serif}}
main{{width:min(520px,100%)}}.code{{margin:0;font:400 clamp(72px,18vw,112px)/1 ui-serif,"New York",Georgia,serif;letter-spacing:-.04em;color:var(--accent)}}
p{{margin:18px 0 0;font-size:19px}}.meta{{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);font-size:13.5px;color:var(--muted);display:flex;justify-content:space-between;gap:12px}}
code{{font:12.5px ui-monospace,"SF Mono",Menlo,monospace}}</style></head>
<body><main><h1 class="code">{}</h1><p>{message}</p><div class="meta"><span>MagicPipes</span><code>{code}</code></div></main></body></html>"#,
        status.as_u16()
    );
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .header(ERROR_HEADER, code.as_str())
        .body(Full::new(Bytes::from(body)).map_err(|never| match never {}).boxed())
        .expect("static response is valid")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    /// LR-51: an application's response head too large for the buffer is told apart from a
    /// connection the application closed, by the error hyper gives (`is_parse_too_large`), and a
    /// head that fits is not.
    #[tokio::test]
    async fn a_response_head_too_large_is_told_apart() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (kib, too_large) in [(8usize, false), (200, true)] {
            let (client, mut app) = tokio::io::duplex(1 << 20);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = app.read(&mut buf).await;
                let cookies: String = (0..kib).map(|i| format!("set-cookie: c{i}={}\r\n", "x".repeat(1000))).collect();
                let _ = app.write_all(format!("HTTP/1.1 200 OK\r\n{cookies}content-length: 0\r\n\r\n").as_bytes()).await;
                let _ = app.read(&mut buf).await;
            });
            let (mut sender, conn) = super::upstream_http().handshake::<_, http_body_util::Empty<bytes::Bytes>>(hyper_util::rt::TokioIo::new(client)).await.unwrap();
            tokio::spawn(conn);
            let sent = sender.send_request(http::Request::get("/").body(http_body_util::Empty::new()).unwrap()).await;
            assert_eq!(sent.as_ref().err().is_some_and(|e| e.is_parse_too_large()), too_large, "{kib} KiB: {:?}", sent.map(|r| r.status()));
        }
    }

    use http_body_util::BodyExt;
    use magicpipes_core::error::ErrorCode;

    use super::{error_page, only_the_servers, response_within};

    /// SEC-028. Spellings with `_` of what the server strips or sets never reach an application;
    /// other names with `_`, and lookalikes with `-`, do.
    #[test]
    fn underscore_spellings_of_the_servers_headers_are_dropped() {
        let identity = [http::HeaderName::from_static("remote-user")];
        for name in ["x-magicpipes-user", "x_magicpipes_user", "x_magicpipes-user_id", "x_forwarded_for", "x_forwarded_prefix", "x_real_ip", "x_original_url", "true_client_ip", "remote-user", "remote_user"] {
            assert!(only_the_servers(name, &identity), "{name}");
        }
        for name in ["api_key", "x_theirs", "x-forwarded", "x-real-ipx", "remote_user_name", "accept", "x-theirs"] {
            assert!(!only_the_servers(name, &identity), "{name}");
        }
    }

    /// LR-27, SEC-028's other half. An authenticating proxy's identity header configured with `_`
    /// in its name (`user_header = "X_Auth_User"`, which `HeaderName` keeps as `x_auth_user`) is
    /// the server's alone in its `-` spelling too: an application that maps both to one variable
    /// (`HTTP_X_AUTH_USER`) would read a client's `X-Auth-User` as the proxy's. The control: the
    /// configured spelling itself is dropped.
    #[test]
    fn an_identity_header_with_underscores_is_dropped_in_every_spelling() {
        let identity = [http::HeaderName::from_bytes(b"X_Auth_User").unwrap()];
        assert!(only_the_servers("x_auth_user", &identity), "the control");
        assert!(only_the_servers("x-auth-user", &identity), "x-auth-user reaches the application");
    }

    /// SEC-025. The error page escapes its message, whatever a caller puts in it (an address, a
    /// host); the control: plain text reads as it was.
    #[tokio::test]
    async fn the_error_page_escapes_its_message() {
        let text = |message: &str| {
            let resp = error_page(ErrorCode::Forbidden, message);
            async move { String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap() }
        };
        let page = text(r#"You're signed in as <img src=x onerror=alert(1)>"&'@example.com."#).await;
        assert!(page.contains("<p>You&#39;re signed in as &lt;img src=x onerror=alert(1)&gt;&quot;&amp;&#39;@example.com.</p>"), "{page}");
        assert!(!page.contains("<img"));
        assert!(text("There is no tunnel at this address.").await.contains("<p>There is no tunnel at this address.</p>"));
    }

    /// On tokio's paused clock: the times below are exact, however slow the machine.
    #[tokio::test(start_paused = true)]
    async fn uploads_count_as_progress() {
        let timeout = Duration::from_millis(200);
        // The answer comes 600 ms in, after an upload that kept sending until 450 ms.
        let (tx, rx) = tokio::sync::watch::channel(());
        tokio::spawn(async move {
            for _ in 0..9 {
                tokio::time::sleep(Duration::from_millis(50)).await;
                tx.send_replace(());
            }
        });
        let answer = async {
            tokio::time::sleep(Duration::from_millis(600)).await;
            "ok"
        };
        assert_eq!(response_within(answer, rx, timeout).await, Some("ok"));

        // No upload and no answer: the wait ends after the timeout.
        let (_tx, rx) = tokio::sync::watch::channel(());
        assert_eq!(response_within(std::future::pending::<()>(), rx, timeout).await, None);
        // The body is finished: the application has the timeout to answer, no more.
        let (tx, rx) = tokio::sync::watch::channel(());
        drop(tx);
        let late = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
        };
        assert_eq!(response_within(late, rx, timeout).await, None);
    }
}
