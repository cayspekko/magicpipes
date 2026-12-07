//! Management listener: JSON API, server-rendered UI and the agent endpoint.
//!
//! Authentication boundaries:
//! * `/api/v1/*` (except enroll/agent connect): `Authorization: Bearer <admin token or a user's
//!   API token>`.
//! * `/metrics`: the same bearer token, or a UI session; administrators only.
//! * UI pages: session cookie created by logging in with an email and password, an emailed link, an
//!   OpenID Connect provider, an authenticating proxy or an admin token; state-changing forms carry
//!   a per-session CSRF token.
//!
//! What each caller may do is decided by `authz::authorize`, in the control plane.
//! * `/api/v1/enroll`: a single-use enrollment token in the body.
//! * `/api/v1/agent/connect`: `Authorization: Bearer <agent token>`.

mod accounts;
mod apps;
mod api;
mod certificates;
mod chart;
mod codes;
mod desktop;
mod email;
mod extract;
mod health;
mod html;
pub(crate) use html::esc;
mod icons;
mod machine;
mod notify;
mod novnc;
mod oidc;
mod picker;
mod proxy_auth;
mod settings;
mod ssh;
mod terminal;
mod ui;
mod upgrades;

use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use hyper::body::Incoming;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use tower::ServiceExt;

use crate::control::ControlPlane;
use crate::forwarded::{TrustedProxies, client_key};
use crate::listen::{ConnInfo, ListenOpts, Site, Stop, serve};

/// Remote address of the management connection, inserted into request extensions.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

/// The client's address: the peer, or what a trusted proxy reported (`trusted_proxies`).
#[derive(Clone, Copy, Debug)]
pub struct ClientIp(pub IpAddr);

#[derive(Clone)]
pub struct AppState {
    pub control: Arc<ControlPlane>,
    limiter: Arc<FailureLimiter>,
}

/// Why a presented credential was refused.
pub enum Rejected<E> {
    Invalid(E),
    /// Too many failed attempts from this client.
    RateLimited,
}

impl AppState {
    /// Should a password login from this client be refused before it is checked?
    fn password_blocked(&self, client: Option<IpAddr>) -> bool {
        self.limiter.over_limit(client)
    }

    /// The one sequence for every presented credential. A valid one is accepted even from a
    /// rate-limited client, so nobody can lock an administrator out; an invalid one counts
    /// against the client, which is refused once it is over the limit.
    fn check_credential<T, E>(&self, checked: Result<T, E>, client: Option<IpAddr>) -> Result<T, Rejected<E>> {
        match checked {
            Ok(v) => Ok(v),
            Err(_) if self.limiter.reject(client) => Err(Rejected::RateLimited),
            Err(e) => Err(Rejected::Invalid(e)),
        }
    }
}

pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

pub fn router(control: Arc<ControlPlane>) -> Router {
    let state = AppState { control, limiter: Arc::new(FailureLimiter::default()) };
    let mut router = Router::new();
    for (path, body, kind) in ui::ICONS {
        router = router.route(path, get(move || async move { ui::icon(body, kind) }));
    }
    router
        .route("/", get(apps::index))
        .route("/tunnels", get(ui::index))
        .route("/login", get(ui::login_form).post(ui::login))
        .route("/login/email", get(email::ask_form).post(email::ask))
        .route("/login/link", get(email::link_form).post(email::use_link))
        .route("/login/code", get(codes::code_form).post(codes::use_code))
        .route("/invite", get(email::invitation_form).post(email::open_invitation))
        .route("/invite/accept", post(email::accept_invitation))
        .route("/invite/provider/{id}", post(email::invitation_provider))
        .route("/logout", post(ui::logout))
        .route("/signed-out", get(ui::signed_out))
        .route("/machines", get(ui::machines))
        .route("/machines/{id}", get(machine::machine))
        .route("/health", get(health::health))
        .route("/tunnels/released", get(ui::released_names).post(ui::release_name))
        .route("/tunnels/{id}", get(ui::tunnel_detail))
        .route("/tunnels/{id}/delete", post(ui::delete_tunnel))
        .route("/tunnels/{id}/appearance", post(apps::save_appearance))
        .route("/tunnels/{id}/host-key/forget", post(terminal::forget_host_key))
        .route("/terminal/{name}", get(terminal::page))
        .route("/terminal/{name}/ws", get(terminal::socket))
        .route("/desktop/{name}", get(desktop::page))
        .route("/desktop/{name}/ws", get(desktop::socket))
        .route("/assets/desktop/{version}/{file}", get(desktop::asset))
        .route("/assets/vnc/{version}/{*path}", get(desktop::vnc_asset))
        .route("/assets/terminal/{file}", get(terminal::asset))
        .route("/agents/{id}/revoke", post(ui::revoke_agent))
        .route("/agents/{id}/replicas", post(ui::agent_replicas))
        .route("/agents/{id}/upgrade", post(upgrades::upgrade_agent))
        .route("/agents/{id}/tags", get(ui::agent_tags_page).post(ui::agent_tags))
        .route("/tags", get(accounts::tags).post(accounts::create_tag))
        .route("/tags/delete", post(accounts::delete_tag))
        .route("/tags/access", post(accounts::tag_access))
        .route("/tags/rules", post(accounts::create_tag_rule))
        .route("/tags/rules/{id}/delete", post(accounts::delete_tag_rule))
        .route("/tags/rules/{id}/unbind", post(accounts::unbind_tag_rule))
        .route("/hostnames", get(accounts::hostnames).post(accounts::create_hostname))
        .route("/hostnames/delete", post(accounts::delete_hostname))
        .route("/enrollments", post(ui::create_enrollment))
        .route("/password", get(accounts::password_form).post(accounts::change_password))
        .route("/account", get(accounts::account))
        .route("/account/codes", get(codes::codes).post(codes::turn_on))
        .route("/account/codes/recovery", post(codes::new_recovery_codes))
        .route("/account/codes/off", post(codes::turn_off))
        .route("/account/tokens", post(accounts::create_token))
        .route("/account/tokens/{id}/delete", post(accounts::delete_token))
        .route("/account/logout-everywhere", post(accounts::logout_everywhere))
        .route("/account/ssh-keys", post(ssh::add_key))
        .route("/account/ssh-keys/{id}/delete", post(ssh::delete_key))
        .route("/account/address", post(email::request_confirmation))
        .route("/account/alerts", post(notify::save_alert_email))
        .route("/account/address/confirm", get(email::confirm_form).post(email::confirm))
        .route("/users", get(accounts::users).post(accounts::create_user))
        .route("/invitations/{id}/resend", post(accounts::resend_invitation))
        .route("/invitations/{id}/revoke", post(accounts::revoke_invitation))
        .route("/users/{id}", post(accounts::update_user))
        .route("/users/{id}/tags", get(accounts::user_tags_page).post(accounts::user_tags))
        .route("/users/{id}/access", get(accounts::user_access_page).post(accounts::user_access))
        .route("/audit", get(accounts::audit))
        .route("/settings", get(settings::settings))
        .route("/settings/export", get(settings::export))
        .route("/settings/upgrade", get(upgrades::progress).post(upgrades::upgrade))
        .route("/settings/sign-in", post(settings::save_rules))
        .route("/settings/providers/new", get(settings::new_provider).post(settings::create_provider))
        .route("/settings/providers/{id}", get(settings::edit_provider).post(settings::update_provider))
        .route("/settings/providers/{id}/delete", post(settings::delete_provider))
        .route("/settings/email", get(email::email_form).post(email::save_email))
        .route("/settings/email/delete", post(email::delete_email))
        .route("/settings/email/test", post(email::test_email))
        .route("/settings/webhooks", post(notify::create_webhook))
        .route("/settings/webhooks/new", get(notify::new_webhook))
        .route("/settings/webhooks/{id}/delete", post(notify::delete_webhook))
        .route("/settings/webhooks/{id}/test", post(notify::test_webhook))
        .route("/settings/certificates/new", get(certificates::new_certificate).post(certificates::add_certificate))
        .route("/settings/certificates/{id}/delete", post(certificates::delete_certificate))
        .route("/ca/{file}", get(certificates::download_authority))
        .route("/cli", get(accounts::device).post(accounts::answer_device))
        .route("/auth/tunnel", get(accounts::auth_tunnel))
        .route("/auth/oidc/{id}", get(oidc::start))
        .route("/auth/oidc/{id}/callback", get(oidc::callback))
        .route("/ui.js", get(ui::script))

        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(api::metrics))
        .route("/api/v1/status", get(api::status))
        .route("/api/v1/tunnels", get(api::list_tunnels))
        .route("/api/v1/shared", get(api::shared_tunnels))
        .route("/api/v1/tunnels/{id}", get(api::get_tunnel).patch(api::change_tunnel).delete(api::delete_tunnel))
        .route("/api/v1/apps", get(api::list_apps))
        .route("/api/v1/probes", post(api::report_probes))
        .route("/api/v1/agents", get(api::list_agents))
        .route("/api/v1/agents/{id}", axum::routing::delete(api::revoke_agent).patch(api::update_agent))
        .route("/api/v1/agents/{id}/upgrade", post(upgrades::api_upgrade_agent))
        .route("/api/v1/server/upgrade", get(upgrades::api_status).post(upgrades::api_upgrade))
        .route("/api/v1/tags", get(api::list_tags).post(api::create_tag))
        .route("/api/v1/tags/{name}", axum::routing::delete(api::delete_tag).patch(api::update_tag))
        .route("/api/v1/tag-rules", get(api::list_tag_rules).post(api::create_tag_rule))
        .route("/api/v1/tag-rules/{id}", axum::routing::delete(api::delete_tag_rule))
        .route("/api/v1/tag-rules/{id}/binding", axum::routing::delete(api::unbind_tag_rule))
        .route("/api/v1/hostnames", get(api::list_hostnames).post(api::create_hostname))
        .route("/api/v1/hostnames/{hostname}", axum::routing::delete(api::delete_hostname))
        .route("/api/v1/held-names", get(api::list_held_names))
        .route("/api/v1/held-names/{name}", axum::routing::delete(api::release_name))
        .route("/api/v1/enrollments", post(api::create_enrollment))
        .route("/api/v1/me", get(api::me))
        .route("/api/v1/users", get(api::list_users).post(api::create_user))
        .route("/api/v1/users/{id}", get(api::get_user).patch(api::update_user))
        .route("/api/v1/users/{id}/password", post(api::reset_password).delete(api::remove_password))
        .route("/api/v1/users/{id}/tokens", axum::routing::delete(api::revoke_user_tokens))
        .route("/api/v1/users/{id}/access", get(api::user_access))
        .route("/api/v1/users/{id}/ssh-keys/{key}", axum::routing::delete(api::delete_user_ssh_key))
        .route("/api/v1/invitations", get(api::list_invitations).post(api::create_invitation))
        .route("/api/v1/invitations/{id}", axum::routing::delete(api::delete_invitation))
        .route("/api/v1/invitations/{id}/resend", post(api::resend_invitation))
        .route("/api/v1/tokens", get(api::list_tokens).post(api::create_token))
        .route("/api/v1/tokens/{id}", axum::routing::delete(api::delete_token))
        .route("/api/v1/ssh-keys", get(api::list_ssh_keys).post(api::add_ssh_key))
        .route("/api/v1/ssh-keys/{id}", axum::routing::delete(api::delete_ssh_key))
        .route("/api/v1/ssh-ca", get(api::ssh_ca))
        .route("/api/v1/authorities", get(api::list_authorities))
        .route("/api/v1/audit", get(api::audit))
        .route("/api/v1/enroll", post(api::enroll))
        .route("/api/v1/device", post(api::start_device))
        .route("/api/v1/device/poll", post(api::poll_device))
        .route("/api/v1/passes", post(api::create_pass))
        .route("/api/v1/passes/device", post(api::start_pass_sign_in))
        .route("/api/v1/connect/{name}", get(api::connect))
        .route(magicpipes_core::proto::AGENT_CONNECT_PATH, get(crate::gateway::connect))
        .fallback(ui::not_found)
        .layer(axum::middleware::from_fn_with_state(state.clone(), proxy_auth::identify))
        .layer(axum::middleware::from_fn(request_deadline))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::from_fn_with_state(state.clone(), require_host))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(state)
}

/// Management requests and forms are small.
const MAX_BODY: usize = 64 * 1024;
/// Time allowed for a whole request, body included. hyper only bounds the headers, so without
/// this a client that announces a body and never sends it would hold a connection forever.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// How long a management connection may go with no byte moving while it is still HTTP: longer than
/// [`REQUEST_TIMEOUT`], so a slow handler's answer still goes out, and the same as the wait for a
/// request's head.
const ANSWER_STALLED: Duration = Duration::from_secs(30);

/// How long a request here may be under way before, when every place is taken and none is idle, it
/// is closed to make room for a newcomer. An attacker who wants every place must then start a request
/// on each faster than this, not once a deadline: 1,024 places in 2 s is 512 new requests a second.
const BUSY_GIVES_WAY: Duration = Duration::from_secs(2);

/// Applies [`REQUEST_TIMEOUT`] to every request except the agent upgrade, which is long-lived.
async fn request_deadline(req: Request, next: Next) -> axum::response::Response {
    if req.uri().path() == magicpipes_core::proto::AGENT_CONNECT_PATH {
        return next.run(req).await;
    }
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (StatusCode::REQUEST_TIMEOUT, [(header::CONNECTION, "close")], "Request timed out.\n").into_response(),
    }
}

/// Requests must name the management hostname (the TLS layer already refuses other SNI names;
/// this also covers a mismatched Host header on a valid connection).
async fn require_host(State(app): State<AppState>, req: Request, next: Next) -> axum::response::Response {
    let host = req.uri().authority().map(|a| a.host().to_string()).or_else(|| {
        let h = req.headers().get(header::HOST)?.to_str().ok()?;
        h.parse::<http::uri::Authority>().ok().map(|a| a.host().to_string())
    });
    let expected = &app.control.config().management.hostname;
    if host.is_some_and(|h| h.trim_end_matches('.').eq_ignore_ascii_case(expected)) {
        next.run(req).await
    } else {
        (StatusCode::MISDIRECTED_REQUEST, "This server's management interface is not served at this address.\n").into_response()
    }
}

async fn security_headers(mut resp: axum::response::Response) -> axum::response::Response {
    let h = resp.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::STRICT_TRANSPORT_SECURITY, HeaderValue::from_static(crate::data::proxy::HSTS));
    h.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    // The terminal page sets its own, which also allows its WebSocket, fonts and stylesheet.
    h.entry(header::CONTENT_SECURITY_POLICY).or_insert(HeaderValue::from_static(
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'",
    ));
    resp
}

pub async fn serve_mgmt(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    control: Arc<ControlPlane>,
    control_rt: tokio::runtime::Handle,
    stop: Stop,
    tracker: TaskTracker,
) {
    let site = site(control, control_rt);
    serve(listener, Some(acceptor), site.opts, stop, tracker, site.make_service).await
}

/// The management host as a listener serves it: on one of its own ([`serve_mgmt`]), or as the
/// public listener's second site, chosen by TLS SNI (`management.listen` = `public.https_listen`).
pub fn site(control: Arc<ControlPlane>, control_rt: tokio::runtime::Handle) -> Site<impl Fn(ConnInfo) -> Requests + Send + Sync + 'static> {
    let cfg = control.config();
    let trusted = cfg.trusted_proxies();
    let opts = ListenOpts {
        name: "management",
        max_connections: cfg.management.max_connections.max(1),
        max_per_client: cfg.management.max_connections_per_client.max(1),
        header_read_timeout: Duration::from_secs(30),
        trusted_proxies: trusted.clone(),
        proxy_protocol: cfg.management.proxy_protocol,
        // Requests here have their own deadline (`REQUEST_TIMEOUT`), and agents' sessions, terminals
        // and desktops stop being HTTP once upgraded; this bounds the rest, an answer its client
        // doesn't read, so a request under way can't keep its place without end (SEC-077).
        idle_timeout: Some(ANSWER_STALLED),
        // Nothing here takes long: a page or an API call, then an upgrade for agents, terminals and
        // desktops, which leaves this count. So a request still under way after this, a body or an
        // answer trickling, is closed for a newcomer when places run short (SEC-077).
        busy_gives_way_after: Some(BUSY_GIVES_WAY),
    };
    let host = cfg.management.hostname.clone();
    let app = router(control);
    let make_service = move |conn: ConnInfo| Requests { app: app.clone(), peer: conn.peer, trusted: trusted.clone(), control_rt: control_rt.clone() };
    Site { host, opts, make_service }
}

/// One management connection's requests.
pub struct Requests {
    app: Router,
    peer: SocketAddr,
    trusted: TrustedProxies,
    control_rt: tokio::runtime::Handle,
}

impl hyper::service::Service<http::Request<Incoming>> for Requests {
    type Response = axum::response::Response;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<axum::response::Response, Infallible>> + Send>>;

    fn call(&self, mut req: http::Request<Incoming>) -> Self::Future {
        let client = self.trusted.client_ip(self.peer.ip(), req.headers());
        req.extensions_mut().insert(PeerAddr(self.peer));
        req.extensions_mut().insert(ClientIp(client));
        // The connection stays on the traffic threads, with every agent's session. Handlers
        // block on the database, so they run on the control plane's threads.
        let handler = AbortOnDropHandle::new(self.control_rt.spawn(self.app.clone().oneshot(req)));
        Box::pin(async move {
            Ok(match handler.await {
                Ok(resp) => resp.unwrap_or_else(|e| match e {}),
                Err(e) => {
                    tracing::error!(error = %e, "a management request failed");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            })
        })
    }
}

// ---- UI sessions -------------------------------------------------------------------------

/// `__Host-`: browsers only accept it from this exact host, Secure, with `Path=/` and no
/// `Domain`, so content on a tunnel subdomain cannot set or shadow it. Sessions live in the
/// database (`control::users`).
pub const SESSION_COOKIE: &str = crate::tunnel_auth::SESSION_COOKIE;

// ---- brute-force limiter -----------------------------------------------------------------

const MAX_FAILURES: u32 = 10;
const FAILURE_WINDOW: Duration = Duration::from_secs(300);
const MAX_TRACKED: usize = 10_000;

/// Buckets for the clients that don't fit in a full table of blocked ones.
const OVERFLOW_BUCKETS: usize = 4096;
/// Clients a bucket remembers failing in it, which stay blocked with it.
const REMEMBERED: usize = 16;
/// While a bucket is blocked, the clients it doesn't remember share one failed attempt this often:
/// as many as [`MAX_FAILURES`] a [`FAILURE_WINDOW`].
const BUCKET_SPACING: Duration = Duration::from_secs(FAILURE_WINDOW.as_secs() / MAX_FAILURES as u64);

/// Failed credential checks per client. Admin and API tokens carry at least 192 bits, so for
/// them this sheds load from guessing rather than protecting the secret: callers check them
/// first, and valid ones are accepted even from a blocked address, so nobody can lock an admin
/// out. Passwords are guessable, so a blocked client's password logins are refused before they
/// are hashed (`over_limit`).
///
/// As the per-account limiter does (`control::users::AccountLimiter`), a full table makes room by
/// forgetting a client that isn't blocked, never one that is (SEC-022). If every entry is blocked,
/// a client that doesn't fit is counted in one of [`OVERFLOW_BUCKETS`] buckets, chosen by a keyed
/// hash of its network (IPv4 /24, IPv6 /48), so an attacker's own addresses share few buckets. A
/// blocked bucket refuses the clients that failed in it (the last [`REMEMBERED`] of them), and
/// slows the others down rather than locking them out (SEC-057): together they get one failed
/// attempt per [`BUCKET_SPACING`], and a client that never failed may always try once that has
/// passed. What that costs honest people, while the table stays full of blocked clients (100,000
/// failures every 5 minutes): one whose bucket is blocked may wait up to 30 s to try, and is
/// refused for the rest of the bucket's 5 minutes after one failure; tokens, sessions and other
/// networks' buckets are unaffected.
#[derive(Default)]
struct FailureLimiter {
    map: Mutex<HashMap<IpAddr, (u32, Instant)>>,
    overflow: Mutex<HashMap<usize, Bucket>>,
    hasher: std::collections::hash_map::RandomState,
}

/// Whether a client entry is blocked.
fn blocked((n, since): &(u32, Instant)) -> bool {
    *n >= MAX_FAILURES && since.elapsed() < FAILURE_WINDOW
}

/// Counts a failure; `true` when the client was already over the limit.
fn count(e: &mut (u32, Instant)) -> bool {
    if e.1.elapsed() >= FAILURE_WINDOW {
        *e = (0, Instant::now());
    }
    e.0 = e.0.saturating_add(1);
    e.0 > MAX_FAILURES
}

/// The failures of clients that don't fit the table, in one bucket: counted together, with the
/// last [`REMEMBERED`] clients that made them (keyed digests of their addresses).
struct Bucket {
    failures: (u32, Instant),
    /// When a client the bucket doesn't remember may fail again while it is blocked.
    next: Instant,
    who: [u64; REMEMBERED],
    remembered: usize,
}

impl Bucket {
    fn new() -> Self {
        let now = Instant::now();
        Self { failures: (0, now), next: now, who: [0; REMEMBERED], remembered: 0 }
    }

    fn knows(&self, who: u64) -> bool {
        self.who[..self.remembered.min(REMEMBERED)].contains(&who)
    }

    /// Whether a client is refused before it is checked.
    fn refuses(&self, who: u64) -> bool {
        blocked(&self.failures) && (self.knows(who) || Instant::now() < self.next)
    }

    /// Counts a failure of `who`; `true` when it was already over the limit.
    fn count(&mut self, who: u64) -> bool {
        if self.failures.1.elapsed() >= FAILURE_WINDOW {
            *self = Self::new();
        }
        let over = self.refuses(who);
        // Only a failure that was let through spends the shared attempt: the refused ones of
        // clients already known can't keep everyone else waiting.
        if blocked(&self.failures) && !over {
            self.next = Instant::now() + BUCKET_SPACING;
        }
        self.failures.0 = self.failures.0.saturating_add(1);
        if !self.knows(who) {
            self.who[self.remembered % REMEMBERED] = who;
            self.remembered = self.remembered.wrapping_add(1);
        }
        over
    }
}

impl FailureLimiter {
    fn bucket(&self, ip: IpAddr) -> usize {
        use std::hash::BuildHasher;
        let network = match ip {
            IpAddr::V4(v4) => u128::from(u32::from(v4) & 0xffff_ff00),
            IpAddr::V6(v6) => u128::from(v6) & !((1u128 << 80) - 1),
        };
        (self.hasher.hash_one(network) % OVERFLOW_BUCKETS as u64) as usize
    }

    /// The client as a bucket remembers it.
    fn digest(&self, ip: IpAddr) -> u64 {
        use std::hash::BuildHasher;
        self.hasher.hash_one(ip)
    }

    /// Is the client over the limit? Records nothing.
    fn over_limit(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip.map(client_key) else { return false };
        if let Some(e) = self.map.lock().unwrap_or_else(PoisonError::into_inner).get(&ip) {
            return blocked(e);
        }
        self.overflow.lock().unwrap_or_else(PoisonError::into_inner).get(&self.bucket(ip)).is_some_and(|b| b.refuses(self.digest(ip)))
    }

    /// Records a failed attempt; `true` when the client was already over the limit.
    fn reject(&self, ip: Option<IpAddr>) -> bool {
        let Some(ip) = ip.map(client_key) else { return false };
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_TRACKED && !map.contains_key(&ip) {
            map.retain(|_, (_, since)| since.elapsed() < FAILURE_WINDOW);
            if map.len() >= MAX_TRACKED {
                let oldest = map.iter().filter(|(_, e)| !blocked(e)).min_by_key(|(_, (_, since))| *since).map(|(k, _)| *k);
                match oldest {
                    Some(k) => {
                        map.remove(&k);
                    }
                    None => {
                        drop(map);
                        let mut overflow = self.overflow.lock().unwrap_or_else(PoisonError::into_inner);
                        return overflow.entry(self.bucket(ip)).or_insert_with(Bucket::new).count(self.digest(ip));
                    }
                }
            }
        }
        count(map.entry(ip).or_insert((0, Instant::now())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limiter_blocks_per_client_and_per_ipv6_prefix() {
        let l = FailureLimiter::default();
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!l.reject(Some(a)));
        }
        assert!(l.over_limit(Some(a)));
        assert!(l.reject(Some(a)));
        assert!(!l.over_limit(Some("203.0.113.10".parse().unwrap())));
        assert!(!l.reject(Some("203.0.113.10".parse().unwrap())));
        for i in 0..MAX_FAILURES {
            assert!(!l.reject(Some(format!("2001:db8::{i:x}").parse().unwrap())));
        }
        assert!(l.reject(Some("2001:db8::ffff:1".parse().unwrap())), "same /64");
        assert!(!l.reject(None));
    }

    /// The route x principal matrix the trust tests send (`magicpipes-cli/tests/common/routes.rs`).
    #[allow(dead_code)]
    mod matrix {
        include!(concat!(env!("CARGO_MANIFEST_DIR"), "/../magicpipes-cli/tests/common/routes.rs"));
    }

    /// Every `(method, path)` that [`router`] declares, read from its source: the icons, each
    /// `.route(path, method(handler).method(handler))`, and the agent's upgrade.
    fn declared_routes() -> std::collections::BTreeSet<(String, String)> {
        let src = include_str!("mod.rs");
        let body = src.split("pub fn router(").nth(1).expect("router()").split("\n}\n").next().unwrap();
        let mut routes: std::collections::BTreeSet<(String, String)> = ui::ICONS.iter().map(|(p, ..)| ("GET".to_string(), p.to_string())).collect();
        for call in body.split(".route(").skip(1) {
            // The route's own arguments: up to the parenthesis that closes `.route(`.
            let mut depth = 1;
            let end = call.char_indices().find_map(|(i, c)| {
                depth += match c {
                    '(' => 1,
                    ')' => -1,
                    _ => 0,
                };
                (depth == 0).then_some(i)
            });
            let args = &call[..end.expect("a closed .route(")];
            let (path, handlers) = args.split_once(',').unwrap();
            let path = match path.trim() {
                "path" => continue, // the icons' loop, counted above
                "magicpipes_core::proto::AGENT_CONNECT_PATH" => magicpipes_core::proto::AGENT_CONNECT_PATH.to_string(),
                p => p.trim_matches('"').to_string(),
            };
            for method in ["get", "post", "put", "patch", "delete"] {
                let mentioned = handlers.match_indices(&format!("{method}(")).any(|(i, _)| {
                    i == 0 || handlers[..i].ends_with(|c: char| c == '.' || c == ':' || c.is_whitespace() || c == '(')
                });
                if mentioned {
                    routes.insert((method.to_ascii_uppercase(), path.clone()));
                }
            }
        }
        routes
    }

    /// ISO-C4: a route added without a row in the trust tests' matrix, or a row for a route that is
    /// gone, fails here.
    #[test]
    fn every_route_has_a_row_in_the_matrix() {
        let declared = declared_routes();
        assert!(declared.len() > 100, "the parse found too few routes: {declared:?}");
        assert!(declared.contains(&("DELETE".into(), "/api/v1/agents/{id}".into())) && declared.contains(&("PATCH".into(), "/api/v1/agents/{id}".into())));
        let rows: std::collections::BTreeSet<(String, String)> = matrix::ROUTES.iter().map(|r| (r.method.to_string(), r.pattern.to_string())).collect();
        assert_eq!(rows.len(), matrix::ROUTES.len(), "a route has two rows");
        let missing: Vec<_> = declared.difference(&rows).collect();
        let stale: Vec<_> = rows.difference(&declared).collect();
        assert!(missing.is_empty(), "routes without a row in magicpipes-cli/tests/common/routes.rs: {missing:?}");
        assert!(stale.is_empty(), "rows for routes the router doesn't declare: {stale:?}");
    }

    /// ISO-Q4. A client blocked for failed credentials stays blocked for its window, however many
    /// other addresses fail meanwhile: filling the table must not make room by forgetting it. The
    /// control: it is blocked before.
    #[test]
    fn a_flood_of_other_addresses_does_not_unblock_a_client() {
        let l = FailureLimiter::default();
        let blocked: IpAddr = "203.0.113.9".parse().unwrap();
        for _ in 0..=MAX_FAILURES {
            l.reject(Some(blocked));
        }
        assert!(l.over_limit(Some(blocked)), "the control");
        for i in 0..MAX_TRACKED as u32 {
            l.reject(Some(IpAddr::from((0x0a00_0000 + i).to_be_bytes())));
        }
        assert!(l.over_limit(Some(blocked)), "{MAX_TRACKED} other addresses failing once each unblocked it");
    }

    /// The table full of blocked clients: 10,000 addresses failing ten times each.
    fn full_of_blocked_clients() -> FailureLimiter {
        let l = FailureLimiter::default();
        for i in 0..MAX_TRACKED as u32 {
            for _ in 0..MAX_FAILURES {
                l.reject(Some(IpAddr::from((0x0a00_0000 + i).to_be_bytes())));
            }
        }
        l
    }

    fn same_24(a: IpAddr, b: IpAddr) -> bool {
        matches!((a, b), (IpAddr::V4(a), IpAddr::V4(b)) if u32::from(a) >> 8 == u32::from(b) >> 8)
    }

    /// ISO-Q4, L30, LR-17. While Eve keeps the client table full of blocked clients, failures from
    /// her other networks are counted in overflow buckets, and she stays blocked there (the
    /// control). An innocent client that has never failed, in another network whose /24 happens to
    /// hash to the same bucket, must not be refused its password sign-in for the rest of the
    /// bucket's 5 minutes: at most slowed down, as `AccountLimiter` does for accounts, never locked
    /// out by failures it didn't make. A second control: an innocent client whose bucket isn't
    /// blocked gets in.
    #[test]
    fn a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket() {
        let l = full_of_blocked_clients();
        let innocent: IpAddr = "198.51.100.20".parse().unwrap();
        let bucket = l.bucket(innocent);
        // Eve's networks (one address in each of ten /24s) that share the innocent client's bucket.
        let eve: Vec<IpAddr> = (0u32..)
            .map(|n| IpAddr::from((0xc000_0000 + (n << 8) + 1).to_be_bytes()))
            .filter(|ip| l.bucket(*ip) == bucket && !same_24(*ip, innocent))
            .take(MAX_FAILURES as usize)
            .collect();
        for ip in &eve {
            l.reject(Some(*ip));
        }
        assert!(eve.iter().all(|ip| l.over_limit(Some(*ip))), "the control: Eve's networks are blocked in their bucket");
        assert!(l.reject(Some(eve[0])), "the control: Eve stays blocked");
        // One address in each of many /24s: a bucket is chosen per /24, so one /24 alone may be the innocent's.
        let elsewhere = (0u8..=255).map(|n| IpAddr::from([203, 0, n, 1])).find(|ip| l.bucket(*ip) != bucket).unwrap();
        assert!(!l.over_limit(Some(elsewhere)), "the control: a client in a bucket that isn't blocked may try");
        assert!(l.map.lock().unwrap().len() <= MAX_TRACKED);
        assert!(!l.over_limit(Some(innocent)), "a client that never failed is refused its password sign-in because other networks share its bucket");
    }

    /// L34, ISO-Q6. Panics unwind, so a panic while the client limiter's lock is held poisons it.
    /// Every later credential check then has to keep answering (failing closed is fine), not panic
    /// in turn: otherwise one panic stops every password, token and code check until a restart.
    /// The control: the limiter answers before.
    #[test]
    fn a_panic_under_the_client_limiters_lock_does_not_stop_every_check() {
        let l = std::sync::Arc::new(FailureLimiter::default());
        let ip: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(!l.reject(Some(ip)) && !l.over_limit(Some(ip)), "the control");
        let held = l.clone();
        let poisoned = std::thread::spawn(move || {
            let _map = held.map.lock().unwrap();
            panic!("a deliberate panic while holding the limiter's lock");
        })
        .join();
        assert!(poisoned.is_err() && l.map.is_poisoned(), "the control: the lock is poisoned");
        let later = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (l.over_limit(Some(ip)), l.reject(Some(ip)))));
        assert!(later.is_ok(), "after one panic under the lock, every later credential check panics");
    }

    /// SEC-057's other edge: in a blocked bucket, networks it doesn't remember share one failed
    /// attempt per spacing, so fresh networks don't give an attacker more tries than the bucket had.
    #[test]
    fn fresh_networks_in_a_blocked_bucket_share_one_attempt() {
        let l = full_of_blocked_clients();
        let first = IpAddr::from([192, 0, 2, 1]);
        let bucket = l.bucket(first);
        let mut same = (0u32..).map(|n| IpAddr::from((0xc633_0000 + (n << 8) + 1).to_be_bytes())).filter(|ip| l.bucket(*ip) == bucket);
        for _ in 0..MAX_FAILURES {
            l.reject(same.next());
        }
        let (a, b) = (same.next().unwrap(), same.next().unwrap());
        assert!(!l.over_limit(Some(a)) && !l.reject(Some(a)), "a network that never failed may try");
        assert!(l.over_limit(Some(a)), "and is blocked with the bucket once it failed");
        assert!(l.over_limit(Some(b)) && l.reject(Some(b)), "the next fresh network waits its turn");
        assert!(l.overflow.lock().unwrap().len() <= OVERFLOW_BUCKETS);
    }

    /// SEC-067, ISO-Q4: in a blocked overflow bucket, Eve fails once from a fresh network the
    /// moment each shared attempt opens, so it is always spent; an innocent client of the same
    /// bucket that tries 10 s after each opening (any fixed offset) must still get in some of the
    /// time. No clock: "the spacing has passed" and "10 s later" are made by moving the bucket's
    /// `next`, as a wait would. Control: with nobody spending the attempt, the innocent client gets
    /// in at the same offset.
    #[test]
    #[ignore = "SEC-067: the blocked bucket's one attempt can be kept spent"]
    fn an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out() {
        let l = full_of_blocked_clients();
        let innocent: IpAddr = "198.51.100.20".parse().unwrap();
        let bucket = l.bucket(innocent);
        let mut eve = (0u32..).map(|n| IpAddr::from((0xc000_0000 + (n << 8) + 1).to_be_bytes())).filter(|ip| l.bucket(*ip) == bucket && !same_24(*ip, innocent));
        for _ in 0..MAX_FAILURES {
            l.reject(eve.next());
        }
        let shift = |by: Duration| {
            let mut overflow = l.overflow.lock().unwrap();
            let b = overflow.get_mut(&bucket).unwrap();
            assert!(blocked(&b.failures), "the bucket is blocked");
            b.next = b.next.checked_sub(by).unwrap();
        };
        // As if the spacing passed, then 10 s more.
        let open = || shift(BUCKET_SPACING);
        let offset = Duration::from_secs(10);

        open();
        shift(offset);
        assert!(!l.over_limit(Some(innocent)), "the control: with nobody spending it, the attempt is the innocent client's");

        let mut got_in = 0;
        for _ in 0..60 {
            open();
            assert!(!l.reject(eve.next()), "a fresh network of Eve's fails the moment the attempt opens");
            shift(offset);
            if !l.over_limit(Some(innocent)) {
                got_in += 1;
            }
        }
        assert!(got_in > 0, "in 60 openings (30 minutes) the innocent client never got to try");
    }

    #[test]
    fn limiter_memory_is_bounded() {
        let l = FailureLimiter::default();
        for i in 0..(MAX_TRACKED as u32 + 50) {
            l.reject(Some(IpAddr::from(i.to_be_bytes())));
        }
        assert!(l.map.lock().unwrap().len() <= MAX_TRACKED);
    }
}
