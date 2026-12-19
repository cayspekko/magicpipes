//! Versioned JSON management API (`/api/v1`).

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use http::request::Parts;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::{self, CONNECT_PROTOCOL, EnrollRequest, ErrorBody, PROTOCOL_HEADER, PROTOCOL_VERSION};
use serde::Deserialize;
use serde_json::json;

use super::{AppState, ClientIp, Rejected, SESSION_COOKIE, bearer_token};
use crate::authz::{Principal, Role};
use crate::control::{DEVICE_LOGIN_TTL, DevicePoll, EnrollmentOptions, Purpose};
use crate::data::connect::{MAX_PER_PERSON, Refused};

/// An API error; its HTTP status follows from the code.
pub struct ApiError(pub(super) ErrorBody);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = ErrorCode::parse(&self.0.code).map_or(500, ErrorCode::http_status);
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(json!({ "error": self.0 }))).into_response()
    }
}

fn api_err(code: ErrorCode, msg: &str) -> ApiError {
    ApiError(ErrorBody::new(code, msg))
}

fn rate_limited() -> ApiError {
    api_err(ErrorCode::RateLimited, "too many failed attempts")
}

fn unauthorized() -> ApiError {
    api_err(ErrorCode::Unauthorized, "a valid bearer token (admin token or API token) is required")
}

fn forbidden() -> ApiError {
    api_err(ErrorCode::Forbidden, "only administrators can do this")
}

impl ApiError {
    pub(super) fn forbidden() -> Self {
        forbidden()
    }

    pub(super) fn not_found(what: &str) -> Self {
        api_err(ErrorCode::NotFound, what)
    }
}

fn no_user() -> ApiError {
    api_err(ErrorCode::NotFound, "no such user")
}

/// Extractor: who the bearer token stands for, an admin token or a user's API token.
pub struct Caller(pub(super) Principal);

impl FromRequestParts<AppState> for Caller {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppState) -> Result<Self, Self::Rejection> {
        let who = bearer_token(&parts.headers).and_then(|t| app.control.bearer(t)).ok_or(());
        match app.check_credential(who, parts.extensions.get::<ClientIp>().map(|c| c.0)) {
            Ok(who) => Ok(Caller(who)),
            Err(Rejected::RateLimited) => Err(rate_limited()),
            Err(Rejected::Invalid(())) => Err(unauthorized()),
        }
    }
}

/// Extractor for `/metrics`: a bearer token as for the API, or else a signed-in browser, so an
/// administrator can look at what Prometheus is given.
pub struct Reader(Principal);

impl FromRequestParts<AppState> for Reader {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppState) -> Result<Self, Self::Rejection> {
        if bearer_token(&parts.headers).is_none()
            && let Some(s) = crate::tunnel_auth::cookie(&parts.headers, SESSION_COOKIE).and_then(|c| app.control.session(c))
            && !s.user.as_ref().is_some_and(|u| u.must_change_password)
        {
            return Ok(Reader(s.who));
        }
        Caller::from_request_parts(parts, app).await.map(|Caller(who)| Reader(who))
    }
}

/// Metrics in Prometheus' text format, for administrators.
pub async fn metrics(Reader(who): Reader, State(app): State<AppState>) -> Result<Response, ApiError> {
    let text = app.control.metrics(&who).ok_or_else(forbidden)?;
    let headers = [(http::header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8"), (http::header::CACHE_CONTROL, "no-store")];
    Ok((headers, text).into_response())
}

pub async fn status(Caller(who): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    app.control.status(&who).map(Json).ok_or_else(forbidden)
}

pub async fn list_tunnels(Caller(who): Caller, State(app): State<AppState>) -> impl IntoResponse {
    Json(json!({ "tunnels": app.control.tunnels(&who) }))
}

#[derive(Deserialize)]
pub struct ProbeReport {
    results: Vec<crate::control::outside::ProbeResult>,
}

/// What `magicpipes probe` found from outside. Results for tunnels the caller doesn't manage are
/// left out, and `kept` says how many counted.
pub async fn report_probes(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<ProbeReport>) -> Result<impl IntoResponse, ApiError> {
    let kept = app.control.report_outside(&who, req.results).map_err(ApiError)?;
    Ok(Json(json!({ "kept": kept })))
}

/// Tunnels you can reach but don't manage.
pub async fn shared_tunnels(Caller(who): Caller, State(app): State<AppState>) -> impl IntoResponse {
    Json(json!({ "tunnels": app.control.shared(&who) }))
}

pub async fn get_tunnel(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    app.control
        .tunnel(&who, &id)
        .map(Json)
        .ok_or_else(|| api_err(ErrorCode::NotFound, "no such tunnel"))
}

/// A field that's either left out (`None`), `null` (`Some(None)`) or a value.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

/// What `PATCH /api/v1/tunnels/{id}` changes: how the tunnel looks in Apps. A field left out
/// stays as it is; `null` or `""` clears it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelChanges {
    #[serde(default, deserialize_with = "present")]
    title: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    description: Option<Option<String>>,
}

pub async fn change_tunnel(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>, Json(req): Json<TunnelChanges>) -> Result<impl IntoResponse, ApiError> {
    let t = app.control.tunnel(&who, &id).ok_or_else(|| api_err(ErrorCode::NotFound, "no such tunnel"))?;
    let title = req.title.unwrap_or(t.title);
    let description = req.description.unwrap_or(t.description);
    match app.control.set_tunnel_appearance(&who, &t.id, title.as_deref(), description.as_deref()) {
        Ok(true) => app.control.tunnel(&who, &t.id).map(|t| Json(json!({ "tunnel": t }))).ok_or_else(|| api_err(ErrorCode::NotFound, "no such tunnel")),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such tunnel")),
        Err(e) => Err(ApiError(e)),
    }
}

/// Everything the caller may open, as Apps shows it, and the domain their names are under. Takes
/// an admin token, an API token, or a connect pass checked as a connection's is (`magicpipes up`
/// lists what it reaches with it). Every answer, refusals too, says the server's protocol version
/// ([`PROTOCOL_HEADER`]), so a client holding only a pass can tell a server that lists apps for
/// one (protocol 15) from an older one, which answers without it. What it says of each app depends
/// on the protocol the client says ([`crate::control::apps::for_protocol`]).
pub async fn list_apps(State(app): State<AppState>, parts: Parts) -> Response {
    let token = bearer_token(&parts.headers);
    let who = token.and_then(|t| app.control.bearer(t).or_else(|| app.control.pass_principal(t))).ok_or(());
    let mut resp = match app.check_credential(who, parts.extensions.get::<ClientIp>().map(|c| c.0)) {
        Ok(who) => {
            let base_domain = &app.control.config().base_domain;
            let mut apps = app.control.apps(&who);
            let protocol = proto::peer_protocol(parts.headers.get(PROTOCOL_HEADER).and_then(|v| v.to_str().ok()));
            crate::control::apps::for_protocol(&mut apps, protocol, base_domain);
            let mut v = json!({ "domain": base_domain, "apps": apps });
            // Whom the list is for (15c, `up`'s status), from the published table; none for the admin token.
            if let Principal::User { id, .. } = &who
                && let Some(email) = app.control.data_plane().email_of(id)
            {
                v["as"] = json!(email);
            }
            Json(v).into_response()
        }
        Err(Rejected::RateLimited) => rate_limited().into_response(),
        Err(Rejected::Invalid(())) => {
            api_err(ErrorCode::Unauthorized, "a valid bearer token (admin token, API token or connect pass) is required").into_response()
        }
    };
    resp.headers_mut().insert(PROTOCOL_HEADER, http::HeaderValue::from(PROTOCOL_VERSION));
    resp
}

/// Idempotent: deleting a missing tunnel returns 404 but changes nothing.
pub async fn delete_tunnel(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    let id = app.control.tunnel(&who, &id).map(|t| t.id).unwrap_or(id);
    match app.control.delete_tunnel(&who, &id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such tunnel")),
        Err(e) => Err(ApiError(e)),
    }
}

pub async fn list_agents(Caller(who): Caller, State(app): State<AppState>) -> impl IntoResponse {
    Json(json!({ "agents": app.control.agents(&who) }))
}

/// Revokes an agent's credential and deletes its tunnels. Missing agents return 404.
pub async fn revoke_agent(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.revoke_agent(&who, &id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such agent")),
        Err(e) => Err(ApiError(e)),
    }
}

#[derive(Deserialize, Default)]
pub struct NewEnrollment {
    /// The user the agent will belong to; omitted: a service agent (administrators), or
    /// yourself (members).
    owner_user_id: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    allow_public: Option<bool>,
    default_private: Option<bool>,
}

/// The body is optional: without one, a service agent with today's defaults.
pub async fn create_enrollment(
    Caller(who): Caller,
    State(app): State<AppState>,
    body: Option<Json<NewEnrollment>>,
) -> Result<impl IntoResponse, ApiError> {
    let b = body.map(|Json(b)| b).unwrap_or_default();
    let opts = EnrollmentOptions {
        owner_user_id: b.owner_user_id,
        tags: b.tags,
        allow_public: b.allow_public,
        default_private: b.default_private,
    };
    let token = app.control.create_enrollment(&who, opts).map_err(ApiError)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "enrollment_token": token,
            "expires_in_secs": app.control.config().agents.enrollment_ttl_secs,
        })),
    ))
}

pub async fn enroll(
    State(app): State<AppState>,
    client: Option<axum::Extension<ClientIp>>,
    Json(req): Json<EnrollRequest>,
) -> Result<impl IntoResponse, ApiError> {
    match app.control.enroll(&req) {
        Err(e) if e.is(ErrorCode::Internal) => Err(ApiError(e)),
        checked => match app.check_credential(checked, client.map(|c| c.0.0)) {
            Ok(r) => Ok((StatusCode::CREATED, Json(r))),
            Err(Rejected::RateLimited) => Err(rate_limited()),
            Err(Rejected::Invalid(e)) => Err(ApiError(e)),
        },
    }
}

// ---- accounts --------------------------------------------------------------------------------

/// Who the token stands for.
pub async fn me(Caller(who): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    match &who {
        Principal::User { id, .. } => {
            let user = app.control.user(&who, id).ok_or_else(unauthorized)?;
            Ok(Json(json!({ "kind": "user", "user": user })))
        }
        _ => Ok(Json(json!({ "kind": "admin_token" }))),
    }
}

pub async fn list_users(Caller(who): Caller, State(app): State<AppState>) -> impl IntoResponse {
    Json(json!({ "users": app.control.users(&who) }))
}

pub async fn get_user(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    app.control.user(&who, &id).map(Json).ok_or_else(no_user)
}

fn parse_role(role: Option<&str>) -> Result<Option<Role>, ApiError> {
    role.map(|r| Role::parse(r).ok_or_else(|| api_err(ErrorCode::InvalidRequest, "role must be \"admin\" or \"member\""))).transpose()
}

#[derive(Deserialize)]
pub struct NewUser {
    email: String,
    #[serde(default)]
    display_name: String,
    role: Option<String>,
    /// Omitted: the server generates one and returns it once.
    password: Option<String>,
    /// `"password"` (the default) or `"sso"`: no password at all, for someone who will only sign in
    /// through single sign-on.
    sign_in: Option<String>,
}

/// Creates a password account, which the user must change at first sign-in, or one for single
/// sign-on only.
pub async fn create_user(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<NewUser>) -> Result<impl IntoResponse, ApiError> {
    let role = parse_role(req.role.as_deref())?.unwrap_or(Role::Member);
    match req.sign_in.as_deref() {
        None | Some("password") => {}
        Some("sso") if req.password.is_some() => return Err(api_err(ErrorCode::InvalidRequest, "an account for single sign-on only has no password")),
        Some("sso") => {
            let user = app.control.create_sso_only_user(&who, &req.email, &req.display_name, role).map_err(ApiError)?;
            return Ok((StatusCode::CREATED, Json(json!({ "user": user }))));
        }
        Some(_) => return Err(api_err(ErrorCode::InvalidRequest, "sign_in must be \"password\" or \"sso\"")),
    }
    let (user, generated) =
        app.control.create_user(&who, &req.email, &req.display_name, role, req.password.as_deref()).await.map_err(ApiError)?;
    let mut body = json!({ "user": user });
    if let Some(p) = generated {
        body["password"] = json!(p);
    }
    Ok((StatusCode::CREATED, Json(body)))
}

pub async fn list_invitations(Caller(who): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let invitations = app.control.invitations(&who).map_err(ApiError)?;
    Ok(Json(json!({ "invitations": invitations })))
}

#[derive(Deserialize)]
pub struct NewInvitation {
    email: String,
    #[serde(default)]
    display_name: String,
    role: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

pub async fn create_invitation(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<NewInvitation>) -> Result<impl IntoResponse, ApiError> {
    let role = parse_role(req.role.as_deref())?.unwrap_or(Role::Member);
    let invitation = app.control.invite(&who, &req.email, &req.display_name, role, &req.tags).await.map_err(ApiError)?;
    Ok((StatusCode::CREATED, Json(json!({ "invitation": invitation }))))
}

fn no_invitation() -> ApiError {
    api_err(ErrorCode::NotFound, "no such invitation")
}

pub async fn resend_invitation(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    let invitation = app.control.resend_invitation(&who, &id).await.map_err(ApiError)?.ok_or_else(no_invitation)?;
    Ok(Json(json!({ "invitation": invitation })))
}

pub async fn delete_invitation(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.revoke_invitation(&who, &id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(no_invitation()),
        Err(e) => Err(ApiError(e)),
    }
}

#[derive(Deserialize)]
pub struct UserChange {
    role: Option<String>,
    disabled: Option<bool>,
    /// Replaces the user's tags (the personal tag stays).
    tags: Option<Vec<String>>,
}

pub async fn update_user(
    Caller(who): Caller,
    State(app): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<UserChange>,
) -> Result<impl IntoResponse, ApiError> {
    let role = parse_role(req.role.as_deref())?;
    if let Some(tags) = &req.tags {
        app.control.set_user_tags(&who, &id, tags).map_err(ApiError)?;
    }
    if role.is_none() && req.disabled.is_none() {
        return app.control.user(&who, &id).map(Json).ok_or_else(no_user);
    }
    app.control.update_user(&who, &id, role, req.disabled).map(Json).map_err(ApiError)
}

/// Sets a generated password, returned once; the user must change it at the next login. With it,
/// what a reset leaves for review: the user's SSH keys and machines, each with when it was added.
pub async fn reset_password(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    let reset = app.control.reset_password(&who, &id).await.map_err(ApiError)?;
    let left = app.control.left_after_reset(&who, &id).map_err(ApiError)?;
    Ok(Json(json!({
        "password": reset.password,
        "enrollment_tokens_deleted": reset.enrollment_tokens_deleted,
        "ssh_keys": left.ssh_keys,
        "machines": left.machines,
    })))
}

/// A user's SSH keys and machines, for an administrator.
pub async fn user_access(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    app.control.left_after_reset(&who, &id).map(Json).map_err(ApiError)
}

/// Deletes one of a user's SSH keys, for an administrator.
pub async fn delete_user_ssh_key(Caller(who): Caller, State(app): State<AppState>, Path((id, key)): Path<(String, String)>) -> Result<StatusCode, ApiError> {
    match app.control.delete_ssh_key_of(&who, &id, &key) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such SSH key")),
        Err(e) => Err(ApiError(e)),
    }
}

/// Takes a user's password away, so they sign in only through single sign-on.
pub async fn remove_password(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    let user = app.control.remove_password(&who, &id).map_err(ApiError)?;
    Ok(Json(json!({ "user": user })))
}

/// Revokes all of a user's API tokens.
pub async fn revoke_user_tokens(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<impl IntoResponse, ApiError> {
    let revoked = app.control.revoke_tokens(&who, &id).map_err(ApiError)?;
    Ok(Json(json!({ "revoked": revoked })))
}

pub async fn list_tokens(Caller(who): Caller, State(app): State<AppState>) -> impl IntoResponse {
    Json(json!({ "tokens": app.control.tokens(&who) }))
}

#[derive(Deserialize)]
pub struct NewToken {
    name: String,
    expires_in_days: Option<u32>,
}

/// Creates an API token for the calling user; the secret is returned once.
pub async fn create_token(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<NewToken>) -> Result<impl IntoResponse, ApiError> {
    let (token, secret) = app.control.create_token(&who, &req.name, req.expires_in_days).map_err(ApiError)?;
    Ok((StatusCode::CREATED, Json(json!({ "api_token": token, "token": secret }))))
}

pub async fn delete_token(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.delete_token(&who, &id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such API token")),
        Err(e) => Err(ApiError(e)),
    }
}

pub async fn list_ssh_keys(Caller(who): Caller, State(app): State<AppState>) -> impl IntoResponse {
    Json(json!({ "ssh_keys": app.control.ssh_keys(&who) }))
}

/// The certificate authority browser terminals use, for sshd's `TrustedUserCAKeys`.
pub async fn ssh_ca(Caller(_): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let key = app.control.ssh_ca().ok_or_else(|| api_err(ErrorCode::SshDisabled, "this server has no SSH gateway"))?;
    Ok(Json(json!({ "public_key": key.trim() })))
}

/// The certificate authorities this server issues certificates from, with their certificates.
pub async fn list_authorities(Caller(_): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(json!({ "authorities": app.control.authorities() })))
}

#[derive(Deserialize)]
pub struct NewSshKey {
    #[serde(default)]
    name: String,
    public_key: String,
}

/// Adds a public key for the SSH gateway to the calling user.
pub async fn add_ssh_key(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<NewSshKey>) -> Result<impl IntoResponse, ApiError> {
    let key = app.control.add_ssh_key(&who, &req.name, &req.public_key).map_err(ApiError)?;
    Ok((StatusCode::CREATED, Json(json!({ "ssh_key": key }))))
}

pub async fn delete_ssh_key(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.delete_ssh_key(&who, &id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such SSH key")),
        Err(e) => Err(ApiError(e)),
    }
}

#[derive(Deserialize)]
pub struct AuditQuery {
    limit: Option<u32>,
}

/// The newest audit log entries first (default 100, at most 1000).
pub async fn audit(Caller(who): Caller, State(app): State<AppState>, Query(q): Query<AuditQuery>) -> Result<impl IntoResponse, ApiError> {
    let entries = app.control.audit_entries(&who, q.limit.unwrap_or(100)).map_err(ApiError)?;
    Ok(Json(json!({ "entries": entries })))
}

// ---- hostnames -------------------------------------------------------------------------------

/// Administrators see every hostname, others those assigned to them or their machines.
pub async fn list_hostnames(Caller(who): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    Ok(Json(json!({ "hostnames": app.control.hostnames(&who) })))
}

#[derive(Deserialize)]
pub struct NewHostname {
    hostname: String,
    /// Exactly one: the user whose machines may serve it, or a service agent.
    owner_user_id: Option<String>,
    agent_id: Option<String>,
    /// Reached only through `magicpipes up`; set now or never.
    #[serde(default)]
    private: bool,
}

pub async fn create_hostname(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<NewHostname>) -> Result<impl IntoResponse, ApiError> {
    let h = app.control.create_hostname(&who, &req.hostname, req.owner_user_id.as_deref(), req.agent_id.as_deref(), req.private).map_err(ApiError)?;
    Ok((StatusCode::CREATED, Json(h)))
}

pub async fn delete_hostname(Caller(who): Caller, State(app): State<AppState>, Path(hostname): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.delete_hostname(&who, &hostname) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such hostname")),
        Err(e) => Err(ApiError(e)),
    }
}

/// The names of removed tunnels that are kept for whoever had them (administrators): the latest
/// removed, and how many there are in all.
pub async fn list_held_names(Caller(who): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let (held, total) = app.control.held_names(&who).map_err(ApiError)?;
    Ok(Json(json!({ "held_names": held, "total": total })))
}

/// Releases a kept name, so that anyone may take it (administrators).
pub async fn release_name(Caller(who): Caller, State(app): State<AppState>, Path(name): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.release_name(&who, &name) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such held name")),
        Err(e) => Err(ApiError(e)),
    }
}

// ---- tags ------------------------------------------------------------------------------------

pub async fn list_tags(Caller(who): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    if !who.is_admin() {
        return Err(forbidden());
    }
    Ok(Json(json!({ "tags": app.control.tags(&who) })))
}

#[derive(Deserialize)]
pub struct NewTag {
    name: String,
    #[serde(default)]
    description: String,
    /// Default: it grants access.
    access: Option<bool>,
}

pub async fn create_tag(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<NewTag>) -> Result<impl IntoResponse, ApiError> {
    let tag = app.control.create_tag(&who, &req.name, &req.description, req.access.unwrap_or(true)).map_err(ApiError)?;
    Ok((StatusCode::CREATED, Json(tag)))
}

/// Every tag rule, and the sources a new one can name (administrators).
pub async fn list_tag_rules(Caller(who): Caller, State(app): State<AppState>) -> Result<impl IntoResponse, ApiError> {
    let rules = app.control.tag_rules(&who).map_err(ApiError)?;
    Ok(Json(json!({ "rules": rules, "sources": app.control.rule_sources() })))
}

#[derive(Deserialize)]
pub struct NewTagRule {
    source: String,
    #[serde(default)]
    claim: String,
    value: String,
    tag: String,
}

pub async fn create_tag_rule(Caller(who): Caller, State(app): State<AppState>, Json(req): Json<NewTagRule>) -> Result<impl IntoResponse, ApiError> {
    let rule = app.control.create_tag_rule(&who, &req.source, &req.claim, &req.value, &req.tag).map_err(ApiError)?;
    Ok((StatusCode::CREATED, Json(json!({ "rule": rule }))))
}

pub async fn delete_tag_rule(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.delete_tag_rule(&who, &id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such rule")),
        Err(e) => Err(ApiError(e)),
    }
}

/// Undoes a GitHub rule's binding (SEC-037).
pub async fn unbind_tag_rule(Caller(who): Caller, State(app): State<AppState>, Path(id): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.unbind_tag_rule(&who, &id) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such rule")),
        Err(e) => Err(ApiError(e)),
    }
}

#[derive(Deserialize)]
pub struct TagChange {
    access: bool,
}

pub async fn update_tag(
    Caller(who): Caller,
    State(app): State<AppState>,
    Path(name): Path<String>,
    Json(req): Json<TagChange>,
) -> Result<impl IntoResponse, ApiError> {
    if !app.control.set_tag_access(&who, &name, req.access).map_err(ApiError)? {
        return Err(api_err(ErrorCode::NotFound, "no such tag"));
    }
    let tag = app.control.tags(&who).into_iter().find(|t| t.name == name.trim().to_ascii_lowercase());
    tag.map(Json).ok_or_else(|| api_err(ErrorCode::NotFound, "no such tag"))
}

pub async fn delete_tag(Caller(who): Caller, State(app): State<AppState>, Path(name): Path<String>) -> Result<StatusCode, ApiError> {
    match app.control.delete_tag(&who, &name) {
        Ok(true) => Ok(StatusCode::NO_CONTENT),
        Ok(false) => Err(api_err(ErrorCode::NotFound, "no such tag")),
        Err(e) => Err(ApiError(e)),
    }
}

#[derive(Deserialize)]
pub struct AgentChange {
    /// Replaces a service agent's tags (administrators only).
    tags: Option<Vec<String>>,
    /// Several runs of it serve at once (replicas), or one replaces another.
    replicas: Option<bool>,
}

pub async fn update_agent(
    Caller(who): Caller,
    State(app): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<AgentChange>,
) -> Result<impl IntoResponse, ApiError> {
    if let Some(tags) = &req.tags {
        app.control.set_agent_tags(&who, &id, tags).map_err(ApiError)?;
    }
    if let Some(on) = req.replicas
        && !app.control.set_agent_replicas(&who, &id, on).map_err(ApiError)?
    {
        return Err(api_err(ErrorCode::NotFound, "no such agent"));
    }
    let agent = app.control.agents(&who).into_iter().find(|a| a.id == id).ok_or_else(|| api_err(ErrorCode::NotFound, "no such agent"))?;
    Ok(Json(agent))
}

// ---- `magicpipes login` approved in the browser ------------------------------------------------

#[derive(Deserialize)]
pub struct DeviceStart {
    agent_name: String,
}

/// Starts a browser-approved login. The CLI shows `user_code`, opens `/cli?code=<user_code>`
/// and polls with the secret `device_code`.
pub async fn start_device(
    State(app): State<AppState>,
    client: Option<axum::Extension<ClientIp>>,
    Json(req): Json<DeviceStart>,
) -> Result<impl IntoResponse, ApiError> {
    start_sign_in(&app, client, &req.agent_name, Purpose::Enroll)
}

fn start_sign_in(app: &AppState, client: Option<axum::Extension<ClientIp>>, machine: &str, purpose: Purpose) -> Result<impl IntoResponse + use<>, ApiError> {
    let ip = client.map(|c| c.0.0).unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    let (device_code, user_code) = app.control.start_device_login(machine, ip, purpose).map_err(ApiError)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "device_code": device_code,
            "user_code": user_code,
            "expires_in_secs": DEVICE_LOGIN_TTL.as_secs(),
            "interval_secs": 2,
        })),
    ))
}

#[derive(Deserialize)]
pub struct DevicePollRequest {
    device_code: String,
}

/// `{"status": "pending" | "approved" | "denied" | "expired"}`; `approved` carries the
/// `enrollment_token` (`login`) or the `pass` and its `expires_at` (`connect`), handed out once.
pub async fn poll_device(State(app): State<AppState>, Json(req): Json<DevicePollRequest>) -> impl IntoResponse {
    Json(match app.control.poll_device_login(&req.device_code) {
        DevicePoll::Pending => json!({ "status": "pending" }),
        DevicePoll::Approved(g) if g.purpose == Purpose::Connect => json!({ "status": "approved", "pass": g.secret, "expires_at": g.expires_at }),
        DevicePoll::Approved(g) => json!({ "status": "approved", "enrollment_token": g.secret }),
        DevicePoll::Denied => json!({ "status": "denied" }),
        DevicePoll::Gone => json!({ "status": "expired" }),
    })
}

// ---- `magicpipes connect` ---------------------------------------------------------------------

#[derive(Deserialize)]
pub struct PassSignIn {
    machine: String,
}

/// Starts a sign-in for a connect pass, approved in a browser on any device, as for `login`.
pub async fn start_pass_sign_in(
    State(app): State<AppState>,
    client: Option<axum::Extension<ClientIp>>,
    Json(req): Json<PassSignIn>,
) -> Result<impl IntoResponse, ApiError> {
    start_sign_in(&app, client, &req.machine, Purpose::Connect)
}

/// A connect pass for the person whose API token this is, for scripts: 8 hours, or until the
/// token expires if that is sooner.
pub async fn create_pass(Caller(who): Caller, State(app): State<AppState>, headers: http::HeaderMap) -> Result<impl IntoResponse, ApiError> {
    let (pass, expires_at) = app.control.connect_pass_for_token(&who, bearer_token(&headers).unwrap_or_default()).map_err(ApiError)?;
    Ok((StatusCode::CREATED, Json(json!({ "pass": pass, "expires_at": expires_at }))))
}

/// With a connect pass: what the tunnel is, or, with `Upgrade: magicpipes-connect/1`, a
/// connection to it (`data::connect`). Every tunnel the person can't reach is "not found".
pub async fn connect(State(app): State<AppState>, Path(name): Path<String>, mut req: axum::extract::Request) -> Response {
    let client = req.extensions().get::<ClientIp>().map(|c| c.0);
    let dp = app.control.data_plane();
    let person = bearer_token(req.headers()).and_then(|t| dp.connect_person(t)).ok_or(());
    let person = match app.check_credential(person, client) {
        Ok(p) => p,
        Err(Rejected::RateLimited) => return rate_limited().into_response(),
        Err(Rejected::Invalid(())) => {
            let message = "your connect pass is missing, has expired or no longer counts; sign in again (`magicpipes up`)";
            return api_err(ErrorCode::Unauthenticated, message).into_response();
        }
    };
    let ip = client.unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    let Some(found) = dp.connect_find(&person, &name, ip) else {
        return ApiError(ErrorBody::new(ErrorCode::NotFound, format!("there is no tunnel named '{name}' that you can connect to"))).into_response();
    };
    let upgrade = req.headers().get(http::header::UPGRADE).and_then(|v| v.to_str().ok());
    if !upgrade.is_some_and(|v| v.eq_ignore_ascii_case(CONNECT_PROTOCOL)) {
        return Json(json!({ "name": found.name, "kind": found.kind, "online": found.online() })).into_response();
    }
    let Some(on_upgrade) = req.extensions_mut().remove::<hyper::upgrade::OnUpgrade>() else {
        return (StatusCode::BAD_REQUEST, "connection is not upgradable\n").into_response();
    };
    let name = found.name.clone();
    // A website reached only through `up`: the server serves it on this connection itself, as the
    // public listener would, and opens no agent stream until its requests do.
    if found.is_website() {
        let website = match dp.connect_website(person, found, ip) {
            Ok(w) => w,
            Err(Refused::Busy) => {
                let message = format!("you have {MAX_PER_PERSON} connections open to private apps, or the server is at its limit");
                return ApiError(ErrorBody::new(ErrorCode::Busy, message)).into_response();
            }
            Err(_) => return ApiError(ErrorBody::new(ErrorCode::AgentUnavailable, format!("{name} can't be served right now"))).into_response(),
        };
        dp.serve_website_after(async move { on_upgrade.await.ok().map(hyper_util::rt::TokioIo::new) }, website);
        return switching_protocols();
    }
    let opened = match dp.connect_open(person, found, ip).await {
        Ok(o) => o,
        Err(why) => {
            let (code, message) = match why {
                Refused::Busy => (ErrorCode::Busy, format!("you have {MAX_PER_PERSON} connections open to private apps, or the server is at its limit")),
                Refused::Offline => (ErrorCode::AgentOffline, format!("the machine serving {name} is offline")),
                Refused::LocalUnreachable => (ErrorCode::LocalUnreachable, format!("the machine serving {name} couldn't reach the service behind it")),
            };
            return ApiError(ErrorBody::new(code, message)).into_response();
        }
    };
    // A connection is traffic: it belongs on the traffic threads, with the agent's stream.
    dp.clone().on_traffic_threads(move || {
        tokio::spawn(async move {
            let Ok(upgraded) = on_upgrade.await else { return };
            dp.connect_run(hyper_util::rt::TokioIo::new(upgraded), opened).await;
        })
    });
    switching_protocols()
}

/// `101`, to [`CONNECT_PROTOCOL`].
fn switching_protocols() -> Response {
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = resp.headers_mut();
    h.insert(http::header::CONNECTION, http::HeaderValue::from_static("upgrade"));
    h.insert(http::header::UPGRADE, http::HeaderValue::from_static(CONNECT_PROTOCOL));
    resp
}
