//! Signing in to private tunnels on their own hostnames (see [`crate::tunnel_auth`]).
//!
//! For a private route, [`reserved`] answers the `/.magicpipes/` paths itself, and [`check`]
//! admits a request whose tunnel cookie names a user who may connect now, and otherwise sends a
//! browser to sign in (or answers `401 unauthenticated` to anything that isn't a browser
//! navigation). A signed-in user without access gets `403 forbidden`. Nothing here touches the
//! database.

#![allow(clippy::result_large_err)] // responses are returned by value, as in `proxy`

use std::net::IpAddr;

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::ERROR_HEADER;
use magicpipes_core::{secret, unix_now, url};

use super::proxy::{ProxyBody, error_page};
use super::{DataPlane, Route, RouteTable, TunnelUser};
use crate::authz::{self, Action, Principal, Resource};
use crate::tunnel_auth::{
    CALLBACK_PATH, CALLBACK_SCRIPT_PATH, CLEARED_COOKIE, LOGOUT_PATH, MANAGEMENT_COOKIES, RESERVED_PREFIX, STATE_COOKIE, TUNNEL_COOKIE, cookie, outlives, safe_path, token_safe,
    tunnel_scope,
};

/// Largest body the code exchange accepts.
const MAX_EXCHANGE_BODY: usize = 4096;
const EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// How long a browser remembers that its storage for a tunnel was cleared: the longest a browser
/// keeps a cookie (400 days, RFC 6265bis).
const CLEARED_TTL_SECS: i64 = 400 * 24 * 3600;

/// The state cookie of one sign-in attempt. Each attempt has its own, so tabs that sign in at
/// the same time don't overwrite each other's.
fn state_cookie(nonce: &str) -> String {
    format!("{STATE_COOKIE}{nonce}")
}

/// Whether `kv` (`name=value…`) is one of MagicPipes' own cookies: the tunnel's, its sign-in
/// attempts', the cleared marker's, or the management host's. Browsers trim the name.
fn ours(kv: &[u8]) -> bool {
    let name = kv.split(|b| *b == b'=').next().unwrap_or_default().trim_ascii();
    [TUNNEL_COOKIE, CLEARED_COOKIE].iter().chain(&MANAGEMENT_COOKIES).any(|n| name == n.as_bytes()) || name.starts_with(STATE_COOKIE.as_bytes())
}

/// Removes MagicPipes' own cookies before a request reaches the tunnel's application: the tunnel's,
/// its sign-in attempts', and the management host's, which a browser keeps there but another client
/// may send anyway. A request without any keeps its headers as they came. Works on bytes: another
/// cookie that isn't valid text must not hide ours.
pub(super) fn strip_cookies(headers: &mut HeaderMap) {
    let cookies = |h: &HeaderMap| -> Vec<Vec<u8>> {
        h.get_all(header::COOKIE).iter().flat_map(|v| v.as_bytes().split(|b| *b == b';')).map(|kv| kv.trim_ascii().to_vec()).collect()
    };
    let all = cookies(headers);
    if !all.iter().any(|kv| ours(kv)) {
        return;
    }
    let kept: Vec<Vec<u8>> = all.into_iter().filter(|kv| !kv.is_empty() && !ours(kv)).collect();
    headers.remove(header::COOKIE);
    if !kept.is_empty()
        && let Ok(v) = HeaderValue::from_bytes(&kept.join(&b"; "[..]))
    {
        headers.insert(header::COOKIE, v);
    }
}

/// Drops the `Set-Cookie`s of an application's response that would set, replace or clear one of
/// MagicPipes' own cookies on the tunnel's host (SEC-019): a sign-in state for a nonce it chose, a
/// tunnel cookie of its owner's, the visitor's sign-out. A nameless cookie whose value looks like
/// a `__Host-` one is dropped too, since an older browser sends it back as `name=value`.
pub(super) fn drop_our_set_cookies(headers: &mut HeaderMap) {
    let ours_set = |c: &HeaderValue| {
        let pair = c.as_bytes().split(|b| *b == b';').next().unwrap_or_default().trim_ascii();
        // Without a name (`=v` or `v`), the value is what a browser sends back.
        let value = match pair.splitn(2, |b| *b == b'=').collect::<Vec<_>>().as_slice() {
            [name, _] if !name.trim_ascii().is_empty() => return ours(pair),
            [_, value] => value.trim_ascii(),
            _ => pair,
        };
        ours(value) || value.get(..7).is_some_and(|p| p.eq_ignore_ascii_case(b"__Host-"))
    };
    if !headers.get_all(header::SET_COOKIE).iter().any(ours_set) {
        return;
    }
    let kept: Vec<HeaderValue> = headers.get_all(header::SET_COOKIE).iter().filter(|c| !ours_set(c)).cloned().collect();
    headers.remove(header::SET_COOKIE);
    for cookie in kept {
        headers.append(header::SET_COOKIE, cookie);
    }
}

/// Takes `Domain` off an application's cookies where it would reach beyond its own tunnel at `host`:
/// to other tunnels and the management host (`shared`), or to another hostname below the domain it
/// names (`below`, from the route table: another member's custom hostname under this tunnel's
/// name, say). The cookie then belongs to the tunnel's hostname. A custom hostname's own domain, or
/// its own hostname, is left alone when nothing else is below it.
pub(super) fn keep_cookies_to_the_tunnel(headers: &mut HeaderMap, host: &str, shared: &[String], below: &std::collections::HashMap<String, u32>) {
    if shared.is_empty() || !headers.contains_key(header::SET_COOKIE) {
        return;
    }
    // Other hostnames below `domain` than this tunnel's own.
    let others_below = |domain: &str| {
        let own = u32::from(host.len() > domain.len() && host.ends_with(domain) && host.as_bytes().get(host.len() - domain.len() - 1) == Some(&b'.'));
        below.get(domain).is_some_and(|n| *n > own)
    };
    let reaches = |domain: &str| shared.iter().any(|h| *h == domain || h.ends_with(&format!(".{domain}"))) || others_below(domain);
    let cleaned: Vec<HeaderValue> = headers.get_all(header::SET_COOKIE).iter().map(|c| without_shared_domain(c, &reaches)).collect();
    headers.remove(header::SET_COOKIE);
    for cookie in cleaned {
        headers.append(header::SET_COOKIE, cookie);
    }
}

fn without_shared_domain(cookie: &HeaderValue, reaches: &dyn Fn(&str) -> bool) -> HeaderValue {
    let reaches_shared = |attribute: &[u8]| {
        let mut parts = attribute.splitn(2, |b| *b == b'=');
        let (Some(name), Some(value)) = (parts.next(), parts.next()) else { return false };
        if !name.trim_ascii().eq_ignore_ascii_case(b"domain") {
            return false;
        }
        let value = String::from_utf8_lossy(value).trim().trim_matches('.').to_ascii_lowercase();
        !value.is_empty() && reaches(&value)
    };
    // The first part is the cookie's name and value, even if it's called `domain`.
    let parts: Vec<&[u8]> = cookie.as_bytes().split(|b| *b == b';').collect();
    if !parts.iter().skip(1).any(|a| reaches_shared(a)) {
        return cookie.clone();
    }
    let kept: Vec<&[u8]> = parts.iter().enumerate().filter(|(i, a)| *i == 0 || !reaches_shared(a)).map(|(_, a)| a.trim_ascii()).collect();
    HeaderValue::from_bytes(&kept.join(&b"; "[..])).unwrap_or_else(|_| cookie.clone())
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| url::decode_form(v))
}

fn set_cookie(resp: &mut Response<ProxyBody>, name: &str, value: &str, max_age: i64) {
    let c = format!("{name}={value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={max_age}");
    if let Ok(v) = HeaderValue::from_str(&c) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

/// The sign-in redirect of a private tunnel. Unless `cleared`, it also ends what the origin holds in
/// the browser (`Clear-Site-Data`): service workers, storage and cache that the hostname's previous
/// holder, or the tunnel's application while it was public, left there could otherwise answer the
/// sign-in's callback and read its code. `cleared` is a browser that has already signed in to this
/// tunnel (not to an earlier one on the name), after a redirect like this: its storage is the
/// tunnel's own application's, which keeps it.
fn redirect(to: &str, cleared: bool) -> Response<ProxyBody> {
    let mut b = Response::builder().status(StatusCode::SEE_OTHER).header(header::LOCATION, to).header(header::CACHE_CONTROL, "no-store");
    if !cleared {
        b = b.header("clear-site-data", r#""cache", "storage""#);
    }
    b.header(ERROR_HEADER, ErrorCode::Unauthenticated.as_str())
        .body(Full::new(Bytes::new()).map_err(|never| match never {}).boxed())
        .unwrap_or_else(|_| error_page(ErrorCode::BadUri, "Invalid address."))
}

/// A browser navigating to a page, which can be sent to sign in; anything else gets a 401. A browser
/// says what a request is for (`Sec-Fetch-*`), and a page's script can't claim a top-level
/// navigation: so a script (or a service worker's) `fetch` never gets a sign-in started.
fn is_navigation(req: &Request<Incoming>) -> bool {
    let h = req.headers();
    let accept = h.get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let fetch = |name: &str, want: &str| h.get(name).is_none_or(|v| v.as_bytes().eq_ignore_ascii_case(want.as_bytes()));
    matches!(*req.method(), Method::GET | Method::HEAD) && accept.contains("text/html") && fetch("sec-fetch-mode", "navigate") && fetch("sec-fetch-dest", "document")
}

/// A request admitted to a private tunnel: the user, and when their cookie was issued and expires.
pub(super) struct Admitted {
    pub user: TunnelUser,
    pub user_id: String,
    pub issued_at: i64,
    /// A connection upgraded with the cookie ends then (SEC-032).
    pub expires_at: i64,
}

/// The user a request's tunnel cookie stands for, if it is valid and current, and whether it was
/// issued for this tunnel. One from the name's earlier tunnel admits nobody (SEC-027); it only says
/// who is asking, to someone who may not use this one.
fn cookie_user<'a>(dp: &DataPlane, table: &'a RouteTable, headers: &HeaderMap, host: &str, tunnel_id: &str) -> Option<(&'a TunnelUser, crate::tunnel_auth::Claims, bool)> {
    let (claims, this_tunnel) = dp.signer().verify_cookie_on_host(cookie(headers, TUNNEL_COOKIE)?, host, tunnel_id)?;
    let user = table.users.get(&claims.user_id).filter(|u| outlives(claims.issued_at, u.valid_after))?;
    Some((user, claims, this_tunnel))
}

fn may_connect(route: &Route, user: &TunnelUser) -> bool {
    authz::authorize(&user.principal, Action::Connect, Resource::Tunnel(&route.access.authz))
}

/// Whether a long-lived connection to `tunnel` may go on in the current table: `who` is the user
/// admitted to it, or `None` for an anonymous client of a public tunnel. `through`: it came through
/// `magicpipes up` (step 15d-2). A website that turned reached only through `up` ends what was opened
/// on a public listener, and one that stopped being so ends what came through `up`.
pub(super) fn still_admitted(table: &RouteTable, host: &str, tunnel: &str, who: Option<&Admitted>, client: IpAddr, through: bool) -> bool {
    let Some(route) = table.by_host.get(host).filter(|r| r.tunnel_id == tunnel && r.up_only == through) else { return false };
    match who {
        None => route.access.admits(&Principal::Anonymous, client),
        Some(a) => table.users.get(&a.user_id).is_some_and(|user| outlives(a.issued_at, user.valid_after) && may_connect(route, user)),
    }
}

/// Outcome for a request to a private tunnel: who it is forwarded as, or the response MagicPipes
/// gives instead.
pub(super) fn check(dp: &DataPlane, req: &Request<Incoming>, host: &str, route: &Route) -> Result<Admitted, Response<ProxyBody>> {
    let table = dp.table();
    // A cookie from the name's earlier tunnel, of someone who may use this one: they sign in to it,
    // which is what clears what the earlier holder left in the browser.
    if let Some((user, claims, this_tunnel)) = cookie_user(dp, &table, req.headers(), host, &route.tunnel_id).filter(|(u, _, this)| *this || !may_connect(route, u)) {
        if this_tunnel && may_connect(route, user) {
            return Ok(Admitted { user: user.clone(), user_id: claims.user_id, issued_at: claims.issued_at, expires_at: claims.expires_at });
        }
        // A cookie from the name's earlier tunnel names nobody here: whatever the name's new holder
        // left on the origin (a service worker) could read the page (SEC-038).
        let msg = if this_tunnel {
            format!("You're signed in as {}, but you don't have access to {host}. Ask its owner or an administrator.", user.email)
        } else {
            format!("You don't have access to {host}. Ask its owner or an administrator.")
        };
        let mut resp = error_page(ErrorCode::Forbidden, &msg);
        // A way to sign in as someone else.
        set_cookie(&mut resp, TUNNEL_COOKIE, "", 0);
        return Err(resp);
    }
    let signer = dp.signer();
    let cleared = cookie(req.headers(), CLEARED_COOKIE).is_some_and(|v| secret::constant_time_eq(v.as_bytes(), signer.cleared(host, &route.tunnel_id).as_bytes()));
    // A browser updating a service worker it holds for this address, before it ever signed in to
    // this tunnel: the worker isn't this tunnel's (it came from the name's previous holder, or from
    // the application while it was public). It gets one that removes itself.
    if !cleared && req.headers().contains_key("service-worker") {
        return Err(worker_that_leaves());
    }
    if !is_navigation(req) {
        return Err(error_page(ErrorCode::Unauthenticated, "Sign in to use this tunnel."));
    }
    let nonce = secret::random_string(24);
    let back = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let to = format!(
        "{}/auth/tunnel?host={}&state={nonce}&return={}",
        dp.settings.management_url,
        url::encode(host),
        url::encode(back)
    );
    let mut resp = redirect(&to, cleared);
    set_cookie(&mut resp, &state_cookie(&nonce), &signer.state(host, &nonce), 600);
    Err(resp)
}

/// The `/.magicpipes/` paths of a tunnel host, public or private, which MagicPipes answers itself:
///
/// * `GET /.magicpipes/callback#code=…&return=…`: where the management host sends a browser
///   after sign-in. The code is in the fragment, so it never reaches a server, a log or the
///   history; the page's script clears it and posts it back to this host.
/// * `POST /.magicpipes/callback`: exchanges the code for the tunnel cookie.
/// * `/.magicpipes/logout`: forgets the tunnel cookie.
pub(super) async fn reserved(dp: &DataPlane, req: Request<Incoming>, host: &str) -> Response<ProxyBody> {
    // Nothing here is a service worker's script, whatever scope a page asks for.
    if req.headers().contains_key("service-worker") {
        return error_page(ErrorCode::NotFound, "There is nothing here.");
    }
    match (req.method().clone(), req.uri().path()) {
        (Method::GET | Method::HEAD, CALLBACK_PATH) => callback_page(),
        (Method::GET | Method::HEAD, CALLBACK_SCRIPT_PATH) => callback_script(),
        (Method::POST, CALLBACK_PATH) => exchange(dp, req, host).await,
        // Signing out takes a POST from the tunnel's own page (SEC-021); anything else, from
        // another tunnel or site, a link or another method, gets a page with the button instead.
        (Method::POST, LOGOUT_PATH) if from_own_page(&req) => {
            let mut resp = error_page(ErrorCode::Unauthenticated, "You are signed out of this tunnel.");
            *resp.status_mut() = StatusCode::OK;
            set_cookie(&mut resp, TUNNEL_COOKIE, "", 0);
            resp
        }
        (_, LOGOUT_PATH) => logout_page(host),
        (_, path) => {
            debug_assert!(path.starts_with(RESERVED_PREFIX));
            error_page(ErrorCode::NotFound, "There is nothing here.")
        }
    }
}

/// Whether a request comes from a page of the tunnel's own origin: a browser says so
/// (`Sec-Fetch-Site: same-origin`), or one without Fetch Metadata (Safari before 16.4) sends its
/// page's `Origin`, which must be this one: another tunnel's, another site's or `null` (a
/// sandboxed frame) isn't (SEC-033). A client that isn't a browser says neither.
fn from_own_page<B>(req: &Request<B>) -> bool {
    let headers = req.headers();
    if let Some(site) = headers.get("sec-fetch-site") {
        return site.as_bytes().eq_ignore_ascii_case(b"same-origin");
    }
    let Some(origin) = headers.get(header::ORIGIN) else { return true };
    let authority = req.uri().authority().map(|a| a.as_str()).or_else(|| headers.get(header::HOST).and_then(|h| h.to_str().ok()));
    authority.is_some_and(|a| origin.as_bytes().strip_prefix(b"https://").is_some_and(|o| o.eq_ignore_ascii_case(a.as_bytes())))
}

/// The edge rule's test (SEC-013): a request with an unsafe method (anything but `GET`, `HEAD`,
/// `OPTIONS` and `TRACE`) or a WebSocket handshake that a browser sent from a page of another
/// origin. Fetch Metadata decides when it's there: `same-site` (a sibling tunnel's page, since
/// every tunnel shares the base domain) and `cross-site` are another origin; `same-origin` and
/// `none` (the person's own action) aren't. Without it, an `Origin` other than the tunnel's own
/// (another tunnel's, another site's, `null`) is. A client that isn't a browser says neither.
pub(super) fn from_another_origin<B>(req: &Request<B>) -> bool {
    let unsafe_method = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE);
    if !unsafe_method && !super::proxy::is_upgrade(req.headers()) {
        return false;
    }
    if let Some(site) = req.headers().get("sec-fetch-site") {
        let site = site.as_bytes();
        return site.eq_ignore_ascii_case(b"same-site") || site.eq_ignore_ascii_case(b"cross-site");
    }
    !from_own_page(req)
}

/// For a website reached only through `magicpipes up` (step 15d-2), what the edge rule refuses
/// ([`from_another_origin`]), and in addition any request a page of another origin made that isn't a
/// top-level navigation. Every request on such a connection is the person's, whichever page caused
/// it, so this does what `SameSite=Lax` does for a cookie: another site can link to the website but
/// not load its pages, images or data in the background. Fetch Metadata decides when it's there:
/// `same-origin` and `none` pass, and any other `Sec-Fetch-Site` only for a `GET` or `HEAD` that
/// navigates to a document (`Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document`; not a frame or
/// an embedded object). Without it (a browser too old for it, or a program that isn't a browser),
/// only the edge rule's `Origin` test applies.
pub(super) fn from_another_site_through_up<B>(req: &Request<B>) -> bool {
    if from_another_origin(req) {
        return true;
    }
    let h = req.headers();
    let Some(site) = h.get("sec-fetch-site").map(|v| v.as_bytes()) else { return false };
    if site.eq_ignore_ascii_case(b"same-origin") || site.eq_ignore_ascii_case(b"none") {
        return false;
    }
    let says = |name: &str, want: &[u8]| h.get(name).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(want));
    !(matches!(*req.method(), Method::GET | Method::HEAD) && says("sec-fetch-mode", b"navigate") && says("sec-fetch-dest", b"document"))
}

/// A request on a connection through `magicpipes up` to a website (step 15d-2): admitted from the
/// pass the connection was opened with instead of a cookie, against the current table: the route
/// is still the tunnel it was opened for and still only through `up`, the pass hasn't expired, its
/// person may still sign in (no "sign out everywhere" since it was issued) and may connect.
pub(super) fn admit_through(table: &RouteTable, route: &Route, t: &super::connect::Through) -> Option<Admitted> {
    if route.tunnel_id != t.tunnel_id || !route.up_only || unix_now() > t.person.expires_at {
        return None;
    }
    let user = table.users.get(&t.person.user_id).filter(|u| outlives(t.person.issued_at, u.valid_after))?;
    route.access.admits(&user.principal, t.client).then(|| Admitted {
        user: user.clone(),
        user_id: t.person.user_id.clone(),
        issued_at: t.person.issued_at,
        expires_at: t.person.expires_at,
    })
}

/// What `/.magicpipes/logout` shows to anything but a POST from the tunnel's own page: a button
/// that signs out, and no change.
fn logout_page(host: &str) -> Response<ProxyBody> {
    const HEAD: &str = concat!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>Sign out</title><style>"#,
        magicpipes_core::theme_palette!(),
        r#"body{margin:0;min-height:100vh;display:grid;grid-template-columns:minmax(0,1fr);place-items:center;background:var(--bg);color:var(--ink);font:15px/1.55 var(--sans)}main{box-sizing:border-box;width:min(30em,100%);padding:24px 16px;overflow-wrap:anywhere}h1{font-size:19px;font-weight:500}button{font:500 15px/1 var(--sans);padding:12px 18px;min-height:44px;border-radius:10px;border:1px solid var(--ink);background:var(--ink);color:var(--bg);cursor:pointer}button:focus-visible{outline:2px solid var(--accent);outline-offset:2px}</style></head>"#,
    );
    let body = format!(
        r#"{HEAD}
<body><main><h1>Sign out of {}?</h1><form method="post" action="/.magicpipes/logout"><button type="submit">Sign out</button></form></main></body></html>"#,
        crate::mgmt::esc(host)
    );
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        // Not `no-referrer`: with it, a browser sends `Origin: null` with the form, which
        // `from_own_page` refuses when there's no Fetch Metadata to go by.
        .header(header::REFERRER_POLICY, "same-origin")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        )
        .body(Full::new(Bytes::from(body)).map_err(|never| match never {}).boxed())
        .unwrap_or_else(|_| error_page(ErrorCode::Internal, "Something went wrong."))
}

/// A service worker script that replaces the one a browser asked to update, then unregisters
/// itself and reloads the pages it held, so they come from the server again.
fn worker_that_leaves() -> Response<ProxyBody> {
    let mut resp = own_page(
        "text/javascript; charset=utf-8",
        r#"self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil((async () => {
  await self.registration.unregister();
  for (const c of await self.clients.matchAll({ type: "window" })) c.navigate(c.url);
})()));
"#,
    );
    resp.headers_mut().insert(ERROR_HEADER, HeaderValue::from_static(ErrorCode::Unauthenticated.as_str()));
    resp
}

/// Our own pages on a tunnel host: only our script, and requests back to this host.
fn own_page(content_type: &'static str, body: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        .body(Full::new(Bytes::from_static(body.as_bytes())).map_err(|never| match never {}).boxed())
        .unwrap_or_else(|_| error_page(ErrorCode::Internal, "Something went wrong."))
}

fn callback_page() -> Response<ProxyBody> {
    own_page(
        "text/html; charset=utf-8",
        concat!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>Signing in…</title><script src="/.magicpipes/callback.js" defer></script><style>"#,
            magicpipes_core::theme_palette!(),
            r#"body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:15px/1.55 var(--sans)}main{padding:24px 16px;max-width:30em}</style></head>
<body><main><p id="msg">Signing you in…</p><noscript><p>Signing in to a private tunnel needs JavaScript.</p></noscript></main></body></html>"#,
        ),
    )
}

fn callback_script() -> Response<ProxyBody> {
    own_page(
        "text/javascript; charset=utf-8",
        r#"(() => {
  const params = new URLSearchParams(location.hash.slice(1));
  // The code is single-use; keep it out of the history either way.
  history.replaceState(null, "", location.pathname);
  const say = (m) => { document.getElementById("msg").textContent = m; };
  const again = "This sign-in link is invalid or has expired. Open the tunnel's address again.";
  if (!params.get("code")) { say(again); return; }
  fetch("/.magicpipes/callback", {
    method: "POST",
    credentials: "same-origin",
    body: new URLSearchParams({ code: params.get("code"), return: params.get("return") || "/" }),
  })
    .then(async (r) => {
      const d = await r.json().catch(() => ({}));
      if (r.ok && typeof d.to === "string" && d.to.startsWith("/")) location.replace(d.to);
      else say((d.error && d.error.message) || again);
    })
    .catch(() => say("Couldn't finish signing in. Reload the page to try again."));
})();
"#,
    )
}

fn json(status: StatusCode, value: &serde_json::Value) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(value.to_string())).map_err(|never| match never {}).boxed())
        .unwrap_or_else(|_| error_page(ErrorCode::Internal, "Something went wrong."))
}

/// `POST /.magicpipes/callback` with `code` and `return`: the browser that started the sign-in
/// (its state cookie matches the code's nonce) gets the tunnel cookie, once.
async fn exchange(dp: &DataPlane, req: Request<Incoming>, host: &str) -> Response<ProxyBody> {
    let bad = |message: &str| {
        let mut resp = json(StatusCode::UNAUTHORIZED, &serde_json::json!({ "error": { "code": ErrorCode::Unauthenticated.as_str(), "message": message } }));
        if let Ok(v) = HeaderValue::from_str(ErrorCode::Unauthenticated.as_str()) {
            resp.headers_mut().insert(ERROR_HEADER, v);
        }
        resp
    };
    let expired = "This sign-in link is invalid or has expired. Open the tunnel's address again.";
    let headers = req.headers().clone();
    let body = http_body_util::Limited::new(req.into_body(), MAX_EXCHANGE_BODY);
    let body = match tokio::time::timeout(EXCHANGE_TIMEOUT, body.collect()).await {
        Ok(Ok(b)) => b.to_bytes(),
        _ => return bad("The sign-in request was incomplete. Reload the page to try again."),
    };
    let form = String::from_utf8_lossy(&body);
    // A code for the tunnel that holds the name now, not one issued for an earlier one (SEC-027).
    let Some(route) = dp.lookup(host) else { return bad(expired) };
    let scope = tunnel_scope(host, &route.tunnel_id);
    let Some(claims) = query_param(&form, "code").and_then(|c| dp.signer().verify_code(&c, &scope)) else { return bad(expired) };
    let state = state_cookie(&claims.nonce);
    // The state cookie this host set in its own sign-in redirect, not one a page or an application
    // set for a nonce it chose (SEC-019).
    let made_here = |v: &str| secret::constant_time_eq(v.as_bytes(), dp.signer().state(host, &claims.nonce).as_bytes());
    let started_here = token_safe(&claims.nonce) && cookie(&headers, &state).is_some_and(made_here);
    // Only the browser that started the sign-in may finish it, and only once.
    if !started_here || claims.issued_at > unix_now() + 5 {
        return bad(expired);
    }
    // A code from before the user's sessions ended (sign out everywhere, a password change) ends
    // with them, as cookies do.
    let Some(valid_after) = dp.table().users.get(&claims.user_id).map(|u| u.valid_after).filter(|v| outlives(claims.issued_at, *v)) else {
        return bad(expired);
    };
    if !dp.use_code(&claims.user_id, &claims.nonce) {
        return bad(expired);
    }
    let back = query_param(&form, "return");
    let mut resp = json(StatusCode::OK, &serde_json::json!({ "to": safe_path(back.as_deref()).unwrap_or("/") }));
    let ttl = dp.settings.tunnel_cookie_ttl_secs;
    set_cookie(&mut resp, TUNNEL_COOKIE, &dp.signer().cookie_after(&claims.user_id, &scope, ttl, valid_after), ttl);
    set_cookie(&mut resp, &state, "", 0);
    set_cookie(&mut resp, CLEARED_COOKIE, &dp.signer().cleared(host, &route.tunnel_id), CLEARED_TTL_SECS);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_and_query_values() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; __Host-mp_tunnel=secret; b=2"));
        h.append(header::COOKIE, HeaderValue::from_static("__Host-mp_state_n1=1; __Host-mp_state_n2=1"));
        assert_eq!(cookie(&h, TUNNEL_COOKIE), Some("secret"));
        strip_cookies(&mut h);
        assert_eq!(h.get(header::COOKIE).unwrap(), "a=1; b=2");
        let mut only_ours = HeaderMap::new();
        only_ours.insert(header::COOKIE, HeaderValue::from_static("__Host-mp_tunnel=x"));
        strip_cookies(&mut only_ours);
        assert!(only_ours.get(header::COOKIE).is_none());
        // Another cookie that isn't valid text doesn't hide ours, and stays as it was.
        let mut odd = HeaderMap::new();
        odd.insert(header::COOKIE, HeaderValue::from_bytes(b"caf\xc3\xa9=1; __Host-mp_tunnel=secret").unwrap());
        strip_cookies(&mut odd);
        assert_eq!(odd.get(header::COOKIE).unwrap().as_bytes(), b"caf\xc3\xa9=1");
        // The management host's, too (SEC-006); a lookalike stays.
        let mut mgmt = HeaderMap::new();
        mgmt.insert(header::COOKIE, HeaderValue::from_static("__Host-mp_session=s; a=1; __Host-mp_code=c; __Host-mp_oidc=o; __Host-mp_sessionx=2"));
        strip_cookies(&mut mgmt);
        assert_eq!(mgmt.get(header::COOKIE).unwrap(), "a=1; __Host-mp_sessionx=2");
        // Without any of ours, a request's cookies are left exactly as they came.
        let mut theirs = HeaderMap::new();
        theirs.append(header::COOKIE, HeaderValue::from_static("a=1"));
        theirs.append(header::COOKIE, HeaderValue::from_static("__Host-mp_tunnel_x=2;b=3"));
        strip_cookies(&mut theirs);
        assert_eq!(theirs.get_all(header::COOKIE).iter().count(), 2);

        assert_eq!(query_param("x=1&return=%2Fa%3Fb%3Dc", "return").as_deref(), Some("/a?b=c"));
    }

    /// SEC-019. An application never sets, replaces or clears MagicPipes' own cookies on its host,
    /// however it spells the name; a nameless cookie that a browser would send back as one of ours
    /// goes too. Its own cookies, lookalikes included, stay.
    #[test]
    fn an_application_cannot_set_our_cookies() {
        let set = |cookies: &[&'static str]| {
            let mut h = HeaderMap::new();
            for c in cookies {
                h.append(header::SET_COOKIE, HeaderValue::from_static(c));
            }
            drop_our_set_cookies(&mut h);
            h.get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        let dropped = [
            "__Host-mp_tunnel=x; Path=/; Secure",
            "__Host-mp_tunnel=; Max-Age=0",
            " __Host-mp_tunnel =x",
            "__Host-mp_state_n1=1; Max-Age=31536000",
            "__Host-mp_state_=1",
            "__Host-mp_cleared=x",
            "__Host-mp_session=x",
            "__Host-mp_code=x",
            "__Host-mp_oidc=x",
            "=__Host-mp_tunnel=x",
            "__Host-mp_tunnel",
            "= __host-anything=x",
        ];
        for c in dropped {
            assert_eq!(set(&[c]), Vec::<String>::new(), "{c:?}");
        }
        let kept = ["theirs=1; Path=/", "__Host-mp_tunnelx=1", "__Host-theirs=1; Path=/; Secure", "mp_tunnel=1", "a=__Host-mp_tunnel=x", "plain"];
        for c in kept {
            assert_eq!(set(&[c]), [c], "{c:?}");
        }
        assert_eq!(set(&["a=1", "__Host-mp_tunnel=x", "b=2"]), ["a=1", "b=2"]);
    }

    /// SEC-019. A sign-in's state cookie is one only this server makes, for that host and nonce.
    #[test]
    fn a_state_is_bound_to_its_host_nonce_and_key() {
        let s = crate::tunnel_auth::Signer::for_tests();
        let v = s.state("app.t.test", "n1");
        assert_eq!(v, s.state("APP.t.test", "n1"));
        assert_ne!(v, s.state("app.t.test", "n2"));
        assert_ne!(v, s.state("other.t.test", "n1"));
        assert_ne!(v, crate::tunnel_auth::Signer::for_tests().state("app.t.test", "n1"));
        assert_ne!(s.cleared("app.t.test", "tn_a"), s.cleared("app.t.test", "tn_b"), "a new tunnel on the name");
        assert_ne!(s.cleared("app.t.test", "n1"), v, "a marker is not a state");
    }

    #[test]
    fn cookies_stay_on_their_tunnel() {
        let shared = ["t.example.com".to_string(), "example.com".to_string()];
        let clean = |cookie: &'static str| {
            let mut h = HeaderMap::new();
            h.append(header::SET_COOKIE, HeaderValue::from_static(cookie));
            keep_cookies_to_the_tunnel(&mut h, "app.t.example.com", &shared, &Default::default());
            h.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string()
        };
        // The base domain, the management host, and anything above them.
        assert_eq!(clean("a=1; Path=/; Domain=t.example.com; HttpOnly"), "a=1; Path=/; HttpOnly");
        assert_eq!(clean("a=1; domain=.T.Example.Com"), "a=1");
        assert_eq!(clean("a=1;DOMAIN = example.com ;Secure"), "a=1; Secure");
        assert_eq!(clean("a=1; Domain=com"), "a=1");
        // Its own hostname, or a custom hostname's own domain, reach nothing shared.
        for kept in ["a=1; Domain=app.t.example.com", "a=1; Domain=shop.example.org", "a=1; Path=/", "domain=example.com"] {
            assert_eq!(clean(kept), kept);
        }

        // Several cookies stay several.
        let mut h = HeaderMap::new();
        h.append(header::SET_COOKIE, HeaderValue::from_static("a=1; Domain=example.com"));
        h.append(header::SET_COOKIE, HeaderValue::from_static("b=2"));
        keep_cookies_to_the_tunnel(&mut h, "app.t.example.com", &shared, &Default::default());
        assert_eq!(h.get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>(), ["a=1", "b=2"]);

        // SEC-017: a domain with another hostname below it, whether it is the tunnel's own name or a
        // custom hostname's domain; one with only the tunnel itself below is kept.
        let mut table = super::super::RouteTable::default();
        table.count_below(["app.t.example.com", "qshop.app.t.example.com", "shop.example.org", "*.dev.example.net"]);
        let below = |table: &super::super::RouteTable, host: &str, cookie: &'static str| {
            let mut h = HeaderMap::new();
            h.append(header::SET_COOKIE, HeaderValue::from_static(cookie));
            keep_cookies_to_the_tunnel(&mut h, host, &shared, &table.below);
            h.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string()
        };
        assert_eq!(below(&table, "app.t.example.com", "a=1; Domain=APP.t.example.com."), "a=1");
        assert_eq!(below(&table, "qshop.app.t.example.com", "a=1; Domain=qshop.app.t.example.com"), "a=1; Domain=qshop.app.t.example.com");
        assert_eq!(below(&table, "shop.example.org", "a=1; Domain=example.org"), "a=1; Domain=example.org");
        assert_eq!(below(&table, "dev.example.net", "a=1; Domain=dev.example.net"), "a=1", "a wildcard's names may come");
        table.count_below(["blog.example.org"]);
        assert_eq!(below(&table, "shop.example.org", "a=1; Domain=example.org; Secure"), "a=1; Secure");

        // `public.allow_cookie_domain`.
        let mut h = HeaderMap::new();
        h.append(header::SET_COOKIE, HeaderValue::from_static("a=1; Domain=example.com"));
        keep_cookies_to_the_tunnel(&mut h, "app.t.example.com", &[], &Default::default());
        assert_eq!(h.get(header::SET_COOKIE).unwrap(), "a=1; Domain=example.com");
    }

    /// SEC-033. Without Fetch Metadata, a sign-out counts only from this tunnel's own origin, or
    /// from a client that sends no `Origin`; with it, only `same-origin`.
    #[test]
    fn a_sign_out_comes_from_the_tunnels_own_page() {
        let post = |headers: &[(&'static str, &'static str)]| {
            let mut b = Request::builder().method(Method::POST).uri("/.magicpipes/logout").header(header::HOST, "wiki.t.test:8443");
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            from_own_page(&b.body(()).unwrap())
        };
        assert!(post(&[]), "not a browser");
        assert!(post(&[("origin", "https://wiki.t.test:8443")]));
        assert!(post(&[("origin", "https://WIKI.t.test:8443")]));
        assert!(post(&[("sec-fetch-site", "same-origin"), ("origin", "https://wiki.t.test:8443")]));
        for bad in ["https://evil.t.test:8443", "https://wiki.t.test", "http://wiki.t.test:8443", "null", "https://wiki.t.test:8443.evil.example", ""] {
            assert!(!post(&[("origin", bad)]), "{bad:?}");
        }
        assert!(!post(&[("sec-fetch-site", "same-site"), ("origin", "https://wiki.t.test:8443")]), "Fetch Metadata decides when it's there");
    }

    /// SEC-013, the edge rule's test: unsafe methods and WebSocket handshakes from another origin,
    /// by Fetch Metadata when there is some, else by `Origin`; safe methods and clients that say
    /// neither never count.
    #[test]
    fn the_edge_rule_counts_unsafe_requests_and_websockets_from_other_origins() {
        let req = |method: Method, headers: &[(&'static str, &'static str)]| {
            let mut b = Request::builder().method(method).uri("/x").header(header::HOST, "wiki.t.test:8443");
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            from_another_origin(&b.body(()).unwrap())
        };
        let ws = [("connection", "keep-alive, Upgrade"), ("upgrade", "websocket")];
        for m in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE, Method::from_bytes(b"PROPFIND").unwrap()] {
            assert!(req(m.clone(), &[("sec-fetch-site", "same-site")]) && req(m.clone(), &[("sec-fetch-site", "Cross-Site")]), "{m}");
            assert!(req(m.clone(), &[("origin", "https://evil.t.test:8443")]) && req(m.clone(), &[("origin", "null")]), "{m}");
            assert!(!req(m.clone(), &[]) && !req(m.clone(), &[("origin", "https://wiki.t.test:8443")]), "{m}");
            assert!(!req(m.clone(), &[("sec-fetch-site", "same-origin"), ("origin", "null")]), "{m}: a page with no-referrer");
            assert!(!req(m.clone(), &[("sec-fetch-site", "none")]), "{m}: the person's own action");
        }
        assert!(req(Method::GET, &[ws[0], ws[1], ("sec-fetch-site", "same-site")]));
        assert!(req(Method::GET, &[ws[0], ws[1], ("origin", "https://evil.example")]));
        assert!(!req(Method::GET, &[ws[0], ws[1], ("origin", "https://wiki.t.test:8443")]));
        for m in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(!req(m.clone(), &[("sec-fetch-site", "cross-site"), ("origin", "https://evil.example")]), "{m}");
        }
    }

    /// Step 15d-2's rule for a website reached only through `up`: another site may link to it, and
    /// nothing else. The table of cases, with Fetch Metadata and without.
    #[test]
    fn a_website_through_up_takes_only_navigations_from_other_sites() {
        let req = |method: Method, headers: &[(&'static str, &'static str)]| {
            let mut b = Request::builder().method(method).uri("/x").header(header::HOST, "wiki.home.example");
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            from_another_site_through_up(&b.body(()).unwrap())
        };
        let nav = |site: &'static str, dest: &'static str| [("sec-fetch-site", site), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", dest)];
        let ws = [("connection", "Upgrade"), ("upgrade", "websocket")];
        // (refused, method, headers, what)
        type Case<'a> = (bool, Method, &'a [(&'static str, &'static str)], &'a str);
        let cases: &[Case] = &[
            (false, Method::GET, &[("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")], "its own page's fetch"),
            (false, Method::POST, &[("sec-fetch-site", "same-origin")], "its own page's form"),
            (false, Method::GET, &nav("none", "document"), "the person typing the address"),
            (false, Method::POST, &[("sec-fetch-site", "none")], "the person's own action"),
            (false, Method::GET, &nav("cross-site", "document"), "a link on another site"),
            (false, Method::HEAD, &nav("same-site", "document"), "a link on a sibling"),
            (false, Method::GET, &nav("Cross-Site", "Document"), "in any case"),
            (true, Method::POST, &nav("cross-site", "document"), "another site's form, a navigation though it is"),
            (true, Method::GET, &nav("cross-site", "iframe"), "another site's frame"),
            (true, Method::GET, &nav("cross-site", "frame"), "another site's old frame"),
            (true, Method::GET, &[("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "embed")], "an embed"),
            (true, Method::GET, &[("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate"), ("sec-fetch-dest", "object")], "an object"),
            (true, Method::GET, &[("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "image")], "an image"),
            (true, Method::GET, &[("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "no-cors"), ("sec-fetch-dest", "script")], "a script"),
            (true, Method::GET, &[("sec-fetch-site", "same-site"), ("sec-fetch-mode", "cors"), ("sec-fetch-dest", "empty")], "a sibling's fetch"),
            (true, Method::GET, &[("sec-fetch-site", "cross-site")], "a cross-site request that says nothing else"),
            (true, Method::GET, &[("sec-fetch-site", "cross-site"), ("sec-fetch-dest", "document")], "a document that isn't navigated to"),
            (true, Method::GET, &[ws[0], ws[1], ("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "websocket"), ("sec-fetch-dest", "websocket")], "another site's WebSocket"),
            (false, Method::GET, &[ws[0], ws[1], ("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "websocket")], "its own WebSocket"),
            // Without Fetch Metadata: the edge rule's `Origin` test, for unsafe methods and upgrades.
            (true, Method::POST, &[("origin", "https://evil.example")], "an old browser's cross-site form"),
            (true, Method::GET, &[ws[0], ws[1], ("origin", "https://evil.example")], "an old browser's cross-site WebSocket"),
            (false, Method::POST, &[("origin", "https://wiki.home.example")], "an old browser's own form"),
            (false, Method::GET, &[("origin", "https://evil.example")], "a GET without Fetch Metadata"),
            (false, Method::POST, &[], "a program that isn't a browser"),
        ];
        for (refused, method, headers, what) in cases {
            assert_eq!(req(method.clone(), headers), *refused, "{what}");
        }
    }

    #[test]
    fn one_user_cannot_use_up_sign_ins() {
        let cfg: crate::config::Config =
            toml::from_str("base_domain = \"t.test\"\n[management]\nhostname = \"m.t.test\"\n[tls]\nmode = \"dev-ca\"").unwrap();
        let settings = super::super::ProxySettings::from_config(&cfg, crate::tunnel_auth::Signer::for_tests());
        let dp = DataPlane::new(settings, tokio_util::sync::CancellationToken::new());
        assert!(dp.use_code("us_a", "n0"));
        assert!(!dp.use_code("us_a", "n0"), "a code works once");
        let mut taken = 1;
        while dp.use_code("us_a", &format!("n{taken}")) {
            taken += 1;
        }
        assert!(taken < 100, "each user has a bounded share");
        assert!(dp.use_code("us_b", "n0"), "others still sign in");
    }

    /// ISO-Q4: the `use_code` table (`data/mod.rs`). Holding codes of 10,000 users within a code's
    /// lifetime fills it, and then a sign-in of a user it doesn't hold is refused (fails closed)
    /// while the users it holds still sign in; its size stays bounded. Filling it takes 10,000 real
    /// accounts each signing in to a private tunnel within `CODE_TTL_SECS`, since codes are signed
    /// for real users: no anonymous client can. This pins today's edge (passes).
    #[test]
    fn the_used_code_table_is_bounded_and_full_refuses_only_newcomers() {
        let cfg: crate::config::Config =
            toml::from_str("base_domain = \"t.test\"\n[management]\nhostname = \"m.t.test\"\n[tls]\nmode = \"dev-ca\"").unwrap();
        let settings = super::super::ProxySettings::from_config(&cfg, crate::tunnel_auth::Signer::for_tests());
        let dp = DataPlane::new(settings, tokio_util::sync::CancellationToken::new());
        assert!(dp.use_code("us_newcomer_control", "n0"), "the control: a sign-in goes through");
        for i in 1..10_000 {
            assert!(dp.use_code(&format!("us_{i}"), "n0"));
        }
        assert!(dp.use_code("us_1", "n1"), "a user the table holds still signs in");
        assert!(!dp.use_code("us_newcomer", "n0"), "a full table refuses a user it doesn't hold");
        assert_eq!(dp.used_codes.lock().unwrap().len(), 10_000, "bounded");
    }
}
