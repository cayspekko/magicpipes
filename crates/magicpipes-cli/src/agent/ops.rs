//! Agent operations behind the IPC API. `add` implements the readiness state machine:
//!
//! ```text
//! LOCAL_OK -> AGENT_CONNECTED -> ROUTE_REGISTERED -> TLS_READY -> PROBING -> READY
//!     \______________\________________\_______________\____________\-> FAILED(step, code)
//! ```
//!
//! Port tunnels (`tcp`, `udp`) replace the last two steps: the server checks the path to the
//! local service (CHECKED), then, for TCP, this machine connects to the public port. That last
//! probe only warns when it fails, since some networks cannot reach their own public address.
//!
//! Every step is bounded by the request's overall deadline. On failure a tunnel created by this
//! request is unregistered again; pre-existing tunnels are left untouched.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use magicpipes_core::cidr;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::level::Level;
use magicpipes_core::proto::{self, CertState, Kind, RegisterTunnel, Request as Rpc, Response as RpcResponse, TunnelInfo, Visibility};
use rustls::ClientConfig;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::declared::Declarations;
use super::local_tls;
use super::probe;
use super::serve;
use super::session::{ConnState, RpcError, Session};
use super::shell;
use super::tunnels::{Registration, Tunnels};
use super::unix;
use crate::ipc::{AddRequest, ErrorInfo, IpcEvent, Step, StepState};
use crate::platform;
use crate::state::{LocalTunnel, Target, WebApp, address, target_url};

pub struct Agent {
    /// The machine's connection to its server; `None` in an agent of a machine not enrolled, which
    /// only reaches apps (`magicpipes up`) and publishes nothing.
    session: Option<Arc<Session>>,
    pub tunnels: Arc<Tunnels>,
    pub shutdown: CancellationToken,
    tls: Arc<ClientConfig>,
    inflight: AtomicUsize,
    started_at: i64,
    /// What a background agent can hand to a new one taking over (`takeover`).
    #[cfg(unix)]
    pub handing: std::sync::OnceLock<super::takeover::Handing>,
    /// Started by a command, in the background, rather than with `agent run`.
    pub detached: std::sync::atomic::AtomicBool,
    /// Reaching apps from this computer (`magicpipes up`): nothing until the first `up`.
    pub reach: Arc<crate::up::Reach>,
    /// Commands connected now, so an agent with nothing to do knows it's not wanted.
    pub commands: AtomicUsize,
}

struct Events<'a>(&'a mpsc::Sender<IpcEvent>);

impl Events<'_> {
    async fn step(&self, step: Step, state: StepState) {
        let _ = self.0.send(IpcEvent::Step { step, state }).await;
    }
}

struct InflightGuard<'a>(&'a AtomicUsize);
impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Agent {
    pub fn new(session: Option<Arc<Session>>, tunnels: Arc<Tunnels>, tls: Arc<ClientConfig>, shutdown: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            session,
            tunnels,
            shutdown,
            tls,
            inflight: AtomicUsize::new(0),
            started_at: magicpipes_core::unix_now(),
            #[cfg(unix)]
            handing: std::sync::OnceLock::new(),
            detached: std::sync::atomic::AtomicBool::new(false),
            reach: Arc::default(),
            commands: AtomicUsize::new(0),
        })
    }

    /// The connection to the server, or `not_logged_in` on a machine not enrolled.
    pub fn session(&self) -> Result<&Arc<Session>, ErrorInfo> {
        self.session.as_ref().ok_or_else(|| {
            ErrorInfo::new(ErrorCode::NotLoggedIn, "this machine is not enrolled; run `magicpipes login --server https://<server>`, then run the command again")
        })
    }

    /// Whether it serves the machine's own tunnels: not on a machine not enrolled.
    pub fn enrolled(&self) -> bool {
        self.session.is_some()
    }

    pub async fn add(&self, req: AddRequest, tx: &mpsc::Sender<IpcEvent>) -> Result<Value, ErrorInfo> {
        self.session()?;
        self.inflight.fetch_add(1, Ordering::SeqCst);
        let _guard = InflightGuard(&self.inflight);
        let ev = Events(tx);
        let deadline = Instant::now() + Duration::from_secs(req.timeout_secs.clamp(5, 900));
        let remaining = || deadline.saturating_duration_since(Instant::now());

        // 1. Local service.
        ev.step(Step::Local, StepState::Running).await;
        let target = match local_target(&req).await {
            Ok(t) => t,
            Err(e) => {
                ev.step(Step::Local, StepState::Failed).await;
                return Err(e.at(Step::Local));
            }
        };
        ev.step(Step::Local, StepState::Done).await;
        // The certificate kept for this app before, to say so when another replaces it.
        let kept = match &target {
            Target::Port { https: Some(_), .. } => self
                .tunnels
                .find(|t| t.kind.is_http() && t.target.same_destination(&target))
                .and_then(|t| match t.target {
                    Target::Port { https, .. } => https,
                    _ => None,
                }),
            _ => None,
        };
        // And the host key kept for this machine before.
        let kept_host_key = match &target {
            Target::Web { host_key: Some(_), .. } => {
                // The tunnel this one replaces, if it is named; else any for the same machine.
                let same = |t: &LocalTunnel| t.kind.is_http() && t.target.same_destination(&target);
                let named = req.name.as_ref().and_then(|name| self.tunnels.find(|t| &t.name == name && same(t)));
                named.or_else(|| self.tunnels.find(same)).and_then(|t| match t.target {
                    Target::Web { host_key, .. } => host_key,
                    _ => None,
                })
            }
            _ => None,
        };

        // 2. Server session.
        ev.step(Step::Connect, StepState::Running).await;
        if let Err(msg) = self.session()?.wait_connected(remaining().min(Duration::from_secs(20))).await {
            ev.step(Step::Connect, StepState::Failed).await;
            let code = if matches!(self.session()?.state(), ConnState::Unauthorized(_)) { ErrorCode::Unauthorized } else { ErrorCode::ServerUnreachable };
            return Err(ErrorInfo::new(code, msg).at(Step::Connect));
        }
        ev.step(Step::Connect, StepState::Done).await;

        // 3. Registration (find-or-create, serialized).
        ev.step(Step::Register, StepState::Running).await;
        let (tunnel, created, authority, up_only) = match self.register(&req, target).await {
            Ok(v) => v,
            Err(e) => {
                ev.step(Step::Register, StepState::Failed).await;
                return Err(e.at(Step::Register));
            }
        };
        ev.step(Step::Register, StepState::Done).await;

        let result = match tunnel.kind {
            Kind::Http if req.no_verify => {
                ev.step(Step::Tls, StepState::Skipped).await;
                ev.step(Step::Probe, StepState::Skipped).await;
                Ok(None)
            }
            Kind::Http => self.verify(&tunnel, &req, &ev, deadline, authority.as_ref()).await.map(|()| None),
            _ => self.verify_port(&tunnel, &ev, deadline).await,
        };
        let reachable = match result {
            Ok(r) => r,
            Err(e) => {
                if created {
                    self.forget(&tunnel).await;
                    tracing::info!(tunnel = %tunnel.name, "removed tunnel after failed readiness check");
                }
                return Err(e);
            }
        };
        tracing::info!(tunnel = %tunnel.name, url = %tunnel.public_url, "tunnel ready");
        let mut out = json!({
            "id": tunnel.id,
            "name": tunnel.name,
            "kind": tunnel.kind,
            "public_url": tunnel.public_url,
            // Where it is: for a desktop, `magicpipes up` puts it there at its usual port.
            "hostname": tunnel.hostname,
            "target": tunnel.describe(),
            "share_url": tunnel.share_url(),
            "status": "ready",
            "background": true,
            "created": created,
            // Public, protected or private (decision 11); absent when the server predates private
            // tunnels (then it is public).
            "visibility": tunnel.level().map(Level::as_str),
        });
        if let Target::Port { https: Some(pin), .. } = &tunnel.target {
            out["local_certificate"] = json!(pin);
            if let Some(old) = kept.filter(|old| old != pin) {
                out["replaced_certificate"] = json!(old);
            }
        }
        if let Target::Web { web: WebApp::Ssh, host_key: Some(key), .. } = &tunnel.target {
            out["host_key"] = json!(key);
            if let Some(old) = kept_host_key.filter(|old| old != key) {
                out["replaced_host_key"] = json!(old);
            }
            // What an account on the machine trusts to let this page's people log in: made before
            // the tunnel was registered (`local_target`), read here.
            if let Ok(Ok(line)) = tokio::task::spawn_blocking(|| super::web::ssh::authority().and_then(|ca| super::web::ssh::authority_line(&ca))).await {
                out["ssh_ca"] = json!(line);
            }
        }
        // Only through `magicpipes up` (a website, step 15d-2; a machine kept private, protocol 18):
        // private, and opened at its address there.
        if up_only {
            out["up_only"] = json!(true);
        }
        if tunnel.visibility == Some(Visibility::Private) {
            out["tags"] = json!(tunnel.tags);
            out["access"] = json!(tunnel.access);
            out["owner_tag"] = json!(tunnel.owner_tag);
        }
        if let Some(port) = tunnel.public_port {
            out["public_port"] = json!(port);
            out["allow"] = json!(tunnel.allow);
        }
        if let Some((domain, _)) = &authority {
            out["authority"] = json!(domain);
        }
        match tunnel.kind {
            // A private one has no public port to reach.
            Kind::Tcp if tunnel.public_port.is_none() => {}
            Kind::Tcp => out["reachable"] = json!(reachable),
            // A datagram service cannot be checked end to end (it need not answer anything).
            Kind::Udp => out["verified"] = json!(false),
            Kind::Http if req.no_verify => out["verified"] = json!(false),
            Kind::Http | Kind::Ssh | Kind::Rdp | Kind::Vnc => {}
        }
        Ok(out)
    }

    /// Unregisters a tunnel this request created and forgets it locally.
    async fn forget(&self, tunnel: &LocalTunnel) {
        if let Some(session) = &self.session {
            let _ = session.rpc(&Rpc::Unregister { id: tunnel.id.clone() }, Duration::from_secs(10)).await;
        }
        self.tunnels.remove(&tunnel.id);
    }

    /// Also returns the domain and certificate of the server's CA that issues its certificate,
    /// if one does, and whether it is a website or a machine kept reached only through `magicpipes up`.
    async fn register(&self, req: &AddRequest, mut target: Target) -> Result<(LocalTunnel, bool, Option<(String, String)>, bool), ErrorInfo> {
        // Serializes the find-or-register step so concurrent `add`s of one port don't duplicate,
        // and keeps it apart from restoring tunnels after a reconnect.
        let _lock = self.session()?.register_lock.lock().await;
        let name = match &req.name {
            Some(n) => Some(magicpipes_core::names::validate(n).map_err(|m| ErrorInfo::new(ErrorCode::InvalidName, m))?),
            None => None,
        };
        let hostname = req.hostname.as_deref().map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase());
        let existing = match (&name, &hostname) {
            (Some(n), _) => self.tunnels.find(|t| &t.name == n),
            (None, Some(h)) => self.tunnels.find(|t| t.custom_hostname && &t.hostname == h),
            (None, None) => self.tunnels.find(|t| t.kind == req.kind && t.target.same_destination(&target) && !t.custom_hostname),
        };
        if let Some(t) = &existing
            && (t.kind != req.kind || !t.target.same_destination(&target))
        {
            return Err(ErrorInfo::new(
                ErrorCode::NameConflict,
                format!("tunnel '{}' already forwards to {}; remove it first or pick another --name", t.name, t.describe()),
            ));
        }
        if let (Some(t), Some(h)) = (&existing, &hostname)
            && &t.hostname != h
        {
            return Err(ErrorInfo::new(
                ErrorCode::NameConflict,
                format!("tunnel '{}' is served at {}; remove it first to serve it at {h}", t.name, t.hostname),
            ));
        }
        // A page the agent serves for a machine lets people in to it: never public, and a new one
        // asked nothing is protected, whatever this machine's default is. (The page also starts
        // nothing for a request the server didn't put a person's name on: `agent::web`.)
        let web = matches!(target, Target::Web { .. });
        if web && req.visibility == Some(Visibility::Public) {
            return Err(ErrorInfo::new(ErrorCode::InvalidRequest, "a page for a machine (--web) is never public: use --protected, --private or --tag"));
        }
        // (Nor does one take the place of a public website in passing: named over one and asked
        // nothing, it is protected from then on.)
        let protected_by_default;
        let req = if web && req.visibility.is_none() && !existing.as_ref().is_some_and(|t| t.visibility == Some(Visibility::Private)) {
            protected_by_default = AddRequest { visibility: Some(Visibility::Private), ..req.clone() };
            &protected_by_default
        } else {
            req
        };
        // An older server would ignore the hostname and serve it at <name>.<base domain>.
        if hostname.is_some() && self.session()?.server_protocol().is_some_and(|v| v < 4) {
            return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "the server does not support custom hostnames; it needs a newer magicpipesd"));
        }
        // An older server refuses a hostname for anything but a website, or, before protocol 4,
        // ignores it.
        if hostname.is_some() && !req.kind.is_http() && self.session()?.server_protocol().is_some_and(|v| v < proto::PRIVATE_NAMES_PROTOCOL) {
            return Err(ErrorInfo::new(
                ErrorCode::ServerOutdated,
                format!("the server does not support hostnames for {} tunnels; it needs a newer magicpipesd", req.kind),
            ));
        }
        // An older server can't read this kind of tunnel at all.
        if req.kind == Kind::Ssh && self.session()?.server_protocol().is_some_and(|v| v < 5) {
            return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "the server does not support SSH tunnels; it needs a newer magicpipesd"));
        }
        if req.kind == Kind::Rdp && self.session()?.server_protocol().is_some_and(|v| v < 7) {
            return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "the server does not support RDP tunnels; it needs a newer magicpipesd"));
        }
        if req.kind == Kind::Vnc && self.session()?.server_protocol().is_some_and(|v| v < 8) {
            return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "the server does not support VNC tunnels; it needs a newer magicpipesd"));
        }
        // A writable shell keeps its key across re-adds, so links already shared keep working. A new
        // one is 33 base62 characters, 196 bits (SEC-056: at least 192).
        if let Target::Shell { writable: true, key, .. } = &mut target {
            let old = existing.as_ref().and_then(|t| match &t.target {
                Target::Shell { writable: true, key, .. } => key.clone(),
                _ => None,
            });
            *key = old.or_else(|| Some(magicpipes_core::secret::random_string(33)));
        }
        // Re-running a command must not widen access: what a re-add doesn't mention stays as it was.
        if req.keep_list
            && let (Target::Static { list, .. }, Some(Target::Static { list: kept, .. })) = (&mut target, existing.as_ref().map(|t| &t.target))
        {
            *list = *kept;
        }
        let asked: Vec<String> = cidr::parse_list(&req.allow)
            .map_err(|m| ErrorInfo::new(ErrorCode::InvalidCidr, m))?
            .iter()
            .map(ToString::to_string)
            .collect();
        let allow_list = !asked.is_empty() || req.allow_any;
        // A newer server takes private TCP and UDP tunnels, which people reach with `magicpipes up`.
        let private_ports = self.session()?.server_protocol().is_some_and(|v| v >= 6);
        if req.kind.has_port() && req.visibility == Some(Visibility::Private) && !private_ports {
            return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "the server does not support private TCP and UDP tunnels; it needs a newer magicpipesd"));
        }
        if let Some(t) = &existing
            && allow_list
            && req.visibility.is_none()
            && t.visibility == Some(Visibility::Private)
        {
            return Err(ErrorInfo::new(
                ErrorCode::InvalidRequest,
                format!("tunnel '{}' is private, so it has no public port to allow anyone in; to open one, remove it and add it again with --public", t.name),
            ));
        }
        // A port's list only narrows in place: the server keeps the stored list rather than widen
        // it (SEC-008), so say so here instead of reporting a list that isn't in force.
        if let Some(t) = &existing
            && allow_list
            && req.kind.has_port()
            && t.visibility != Some(Visibility::Private)
            && !t.allow.is_empty()
            && !cidr::parse_list(&t.allow).is_ok_and(|old| cidr::parse_list(&asked).is_ok_and(|new| cidr::narrows(&new, &old)))
        {
            let how = if asked.is_empty() { "--allow-any" } else { "the new --allow-cidr" };
            return Err(ErrorInfo::new(
                ErrorCode::InvalidRequest,
                format!(
                    "{} port tunnel '{}' admits only {}, and a re-add can only narrow that; to let more in, remove it first (`magicpipes remove {}`) and add it again with {how}",
                    req.kind,
                    t.name,
                    t.allow.join(", "),
                    t.name
                ),
            ));
        }
        let allow = match &existing {
            _ if allow_list || !req.kind.has_port() => asked,
            Some(t) => t.allow.clone(),
            // A private port has nothing to allow: people sign in instead.
            None if req.visibility == Some(Visibility::Private) => Vec::new(),
            // A newer server makes it private if this machine's tunnels are, and asks for this otherwise.
            None if req.visibility.is_none() && private_ports => Vec::new(),
            // A raw port has nothing in front of it but the service itself, so this is asked for.
            None => {
                return Err(ErrorInfo::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "this would open a {} port to the whole internet. Say who may connect with --allow-cidr <network>, or use --allow-any if anyone should",
                        req.kind
                    ),
                ));
            }
        };
        // Without --private/--public a re-add keeps the tunnel's access as the server has it (our
        // copy may name tags deleted since); a new one gets the machine's default from the server.
        // If the server lost the tunnel, it is registered again with our copy, less the personal
        // tag, which the server adds itself.
        // One kept reached only through `up` (a website, or a machine kept private) is asked for at
        // that level again, never protected.
        let kept = |t: &LocalTunnel| -> (Option<Visibility>, Vec<String>) {
            let visibility = if t.up_only { Some(Visibility::ClientOnly) } else { t.visibility };
            (visibility, t.tags.iter().filter(|tag| Some(*tag) != t.owner_tag.as_ref()).cloned().collect())
        };
        // `--protected` over a tunnel reached only through `up` would open a website to sign-ins
        // from anywhere, and a machine to the SSH gateway and the browser: never in place (the
        // server refuses it too).
        if let Some(t) = existing.as_ref().filter(|t| req.protected && t.up_only) {
            let wider = if t.kind.is_http() { "let people sign in to it from anywhere" } else { "open it to the SSH gateway or a browser again" };
            return Err(ErrorInfo::new(
                ErrorCode::InvalidRequest,
                format!(
                    "tunnel '{}' is private, reached only through magicpipes up; to {wider}, remove it first (`magicpipes remove {}`) and add it again with --protected",
                    t.name, t.name
                ),
            ));
        }
        // A `--tag` alone says nothing of the level, so a tunnel kept reached only through `up`
        // stays so; only `--protected` (refused above) would ask otherwise.
        let asked = match (req.visibility, &existing) {
            (Some(Visibility::Private), Some(t)) if t.up_only && !req.protected => Some(Visibility::ClientOnly),
            (v, _) => v,
        };
        if asked == Some(Visibility::ClientOnly) && req.kind.is_http() && self.session()?.server_protocol().is_some_and(|v| v < proto::PRIVATE_WEBSITES_PROTOCOL) {
            return Err(ErrorInfo::new(
                ErrorCode::ServerOutdated,
                "the server does not support websites reached only through magicpipes up (--private); it needs a newer magicpipesd, or use --protected",
            ));
        }
        // A server before this would refuse the word for a machine, or before 17 not read it.
        // (Asked for, or one kept so and asked nothing: an older server answers that with words about
        // sign-ins.)
        let wants_up_only = asked == Some(Visibility::ClientOnly) || (asked.is_none() && existing.as_ref().is_some_and(|t| t.up_only));
        if wants_up_only && req.kind.is_machine() && self.session()?.server_protocol().is_some_and(|v| v < proto::PRIVATE_MACHINES_PROTOCOL) {
            let what = if req.kind == Kind::Ssh { "SSH machines" } else { "desktops" };
            return Err(ErrorInfo::new(
                ErrorCode::ServerOutdated,
                format!(
                    "the server does not support {what} reached only through magicpipes up (--private) under its own domain; it needs a newer magicpipesd, or use --protected, or --hostname with a name under a private hostname"
                ),
            ));
        }
        let (visibility, tags) = match asked {
            Some(v) => (Some(v), req.tags.clone()),
            // An allow-list is for a public port. Saying so tells a newer server `--allow-any` (an
            // empty list) from no list at all, which makes a new tunnel private where this machine's
            // are, and keeps an existing port's list.
            None if req.kind.has_port() && allow_list && private_ports => (Some(Visibility::Public), Vec::new()),
            None => (None, Vec::new()),
        };
        let expect_private = match (req.visibility, &existing) {
            (Some(v), _) => v.is_private(),
            (None, Some(t)) => t.visibility == Some(Visibility::Private),
            (None, None) => false,
        };
        // Reached only through `up`: asked for, or an existing tunnel kept so and asked nothing.
        let expect_up_only = match (asked, &existing) {
            (Some(v), _) => v == Visibility::ClientOnly,
            (None, Some(t)) => t.up_only,
            (None, None) => false,
        };
        // An older server makes every tunnel public, so `--public` gets what it asks for there.
        let needs_v3 = req.visibility == Some(Visibility::Private) || !req.tags.is_empty();
        if needs_v3 && self.session()?.server_protocol().is_some_and(|v| v < 3) {
            return Err(ErrorInfo::new(ErrorCode::ServerOutdated, "the server does not support private tunnels; it needs a newer magicpipesd"));
        }
        let mut rpc_req = RegisterTunnel {
            id: existing.as_ref().map(|t| t.id.clone()),
            name: existing.as_ref().map(|t| t.name.clone()).or(name.clone()),
            target: target.server_description(req.kind),
            kind: req.kind,
            remote_port: req.remote_port,
            allow: allow.clone(),
            visibility,
            tags,
            hostname: hostname.clone(),
            // `add` says it all again: checks on unless `--no-check`, at `--probe-path`.
            checks: Some(!req.no_check),
            check_path: req.kind.is_http().then(|| if req.probe_path.starts_with('/') { req.probe_path.clone() } else { format!("/{}", req.probe_path) }),
            // And the edge rule: on unless `--allow-cross-site` (SEC-013).
            cross_site: req.kind.is_http().then_some(req.allow_cross_site),
        };
        let info: TunnelInfo = loop {
            match self.session()?.rpc(&Rpc::Register(rpc_req.clone()), Duration::from_secs(15)).await {
                Ok(RpcResponse::Tunnel(info)) => break info,
                Err(RpcError::Server(e)) if e.is(ErrorCode::NotFound) && rpc_req.id.is_some() => {
                    // Deleted on the server while we still had it: forget it and register anew,
                    // with the access it had.
                    if let Some(id) = rpc_req.id.take() {
                        self.tunnels.remove(&id);
                    }
                    rpc_req.name = name.clone();
                    if let (None, Some(t)) = (rpc_req.visibility, &existing) {
                        (rpc_req.visibility, rpc_req.tags) = kept(t);
                    }
                }
                Err(RpcError::Server(e)) => return Err(ErrorInfo::wire(&e.code, e.message)),
                Err(e) => return Err(ErrorInfo::new(ErrorCode::ServerUnreachable, e.to_string())),
                Ok(other) => return Err(ErrorInfo::new(ErrorCode::Protocol, format!("unexpected response {other:?}"))),
            }
        };
        // What an older server did differently from what was asked, without saying so.
        let differs = if info.kind != req.kind {
            // It predates port tunnels: it ignores `kind` and registers an HTTP tunnel.
            Some(format!("the server does not support {} tunnels; it needs a newer magicpipesd", req.kind))
        } else if hostname.as_ref().is_some_and(|h| *h != info.hostname) {
            Some("the server did not serve the tunnel at the hostname asked for; it needs a newer magicpipesd".to_string())
        } else if (expect_private || rpc_req.visibility.is_some_and(Visibility::is_private)) && !info.visibility.is_some_and(Visibility::is_private) {
            // It predates private tunnels, so this one came out public: never leave that.
            Some("the server does not support private tunnels; it needs a newer magicpipesd".to_string())
        } else if (expect_up_only || rpc_req.visibility == Some(Visibility::ClientOnly)) && info.visibility != Some(Visibility::ClientOnly) {
            // Nor a website meant only for `up` left open to sign-ins from anywhere, or a machine
            // to the SSH gateway and the browser.
            Some("the server did not keep the tunnel reached only through magicpipes up; it needs a newer magicpipesd".to_string())
        } else {
            None
        };
        // The readiness probe connects where `public_url` says, so the server names a tunnel there,
        // never an address (SEC-049): only the tunnel's own hostname will do.
        let kept_hostname = existing.as_ref().filter(|t| t.custom_hostname).map(|t| t.hostname.as_str());
        let (custom, base_domain) = (hostname.as_deref().or(kept_hostname), &self.session()?.config().base_domain);
        // Reached only through `up`, as the server keeps it: a website, or (protocol 18) an SSH
        // machine or a desktop under the server's own domain. A website so is opened at 443 on the
        // computer reaching it, whatever port the server's own listener uses.
        let up_only = info.visibility == Some(Visibility::ClientOnly);
        let public_port = self.session()?.public_port().filter(|_| !up_only);
        let foreign = req.kind.is_http().then(|| foreign_address(&info, custom, base_domain, public_port)).flatten();
        // `--protected` on a private name: the server keeps every website there reached only
        // through `up`, whatever was asked, so it is refused here, with the reason. (A machine there
        // is answered `private`, and the command refuses --protected with a --hostname itself.)
        let narrowed = (req.protected && up_only && info.kind.is_http()).then(|| {
            format!(
                "{} is on a private hostname, so it is private: people reach it only with magicpipes up. Leave out --protected, or use a hostname that isn't private",
                info.hostname
            )
        });
        if let Some(message) = differs.as_ref().or(foreign.as_ref()).or(narrowed.as_ref()) {
            if info.created {
                let _ = self.session()?.rpc(&Rpc::Unregister { id: info.id.clone() }, Duration::from_secs(10)).await;
            }
            let code = match () {
                _ if differs.is_some() => ErrorCode::ServerOutdated,
                _ if foreign.is_some() => ErrorCode::Protocol,
                _ => ErrorCode::InvalidRequest,
            };
            return Err(ErrorInfo::new(code, message.clone()));
        }
        let authority = info.authority.clone().zip(info.authority_ca.clone());
        let tunnel = LocalTunnel {
            created_at: existing.as_ref().map(|t| t.created_at).unwrap_or_else(magicpipes_core::unix_now),
            id: info.id,
            name: info.name,
            hostname: info.hostname,
            public_url: info.public_url,
            target,
            kind: info.kind,
            public_port: info.public_port,
            allow,
            visibility: info.visibility.map(Visibility::kept),
            tags: info.tags,
            access: info.access,
            custom_hostname: hostname.is_some() || existing.as_ref().is_some_and(|t| t.custom_hostname),
            owner_tag: info.owner_tag,
            replicas: info.replicas,
            up_only,
        };
        self.tunnels.upsert(tunnel.clone(), Registration::Registered);
        Ok((tunnel, info.created, authority, up_only))
    }

    /// `authority`: the server's CA that issues its certificate, which the probe trusts instead.
    async fn verify(&self, t: &LocalTunnel, req: &AddRequest, ev: &Events<'_>, deadline: Instant, authority: Option<&(String, String)>) -> Result<(), ErrorInfo> {
        let remaining = || deadline.saturating_duration_since(Instant::now());

        // 4. Certificate.
        ev.step(Step::Tls, StepState::Running).await;
        loop {
            let wait = remaining().min(Duration::from_secs(25));
            let rpc = Rpc::CertStatus { hostname: t.hostname.clone(), wait_ms: wait.as_millis() as u64 };
            match self.session()?.rpc(&rpc, wait + Duration::from_secs(10)).await {
                Ok(RpcResponse::Cert(CertState::Ready)) => break,
                Ok(RpcResponse::Cert(CertState::Failed { message })) => {
                    ev.step(Step::Tls, StepState::Failed).await;
                    return Err(ErrorInfo::new(ErrorCode::TlsFailed, format!("certificate provisioning failed: {message}")).at(Step::Tls));
                }
                Ok(RpcResponse::Cert(CertState::Pending)) if !remaining().is_zero() => continue,
                Ok(RpcResponse::Cert(CertState::Pending)) => {
                    ev.step(Step::Tls, StepState::Failed).await;
                    return Err(ErrorInfo::new(
                        ErrorCode::TlsTimeout,
                        format!(
                            "the certificate for {} is still being issued after {}s. The server keeps trying; run the command again shortly",
                            t.hostname, req.timeout_secs
                        ),
                    )
                    .at(Step::Tls));
                }
                Ok(other) => return Err(ErrorInfo::new(ErrorCode::Protocol, format!("unexpected response {other:?}")).at(Step::Tls)),
                Err(e) => {
                    ev.step(Step::Tls, StepState::Failed).await;
                    let code = match &e {
                        RpcError::Server(b) => b.code.clone(),
                        RpcError::Unavailable(_) => ErrorCode::ServerUnreachable.to_string(),
                    };
                    return Err(ErrorInfo::wire(&code, e.to_string()).at(Step::Tls));
                }
            }
        }
        ev.step(Step::Tls, StepState::Done).await;

        // 5. A private tunnel answers anonymous requests with a sign-in page, so the server checks
        // the path to the local application instead of a public request.
        if t.visibility == Some(Visibility::Private) {
            return self.verify_port(t, ev, deadline).await.map(drop);
        }

        // 5. End-to-end probe through the public HTTPS endpoint.
        ev.step(Step::Probe, StepState::Running).await;
        let tls = match authority.map(|(_, pem)| crate::https::tls_config_trusting(pem)) {
            Some(Ok(tls)) => tls,
            Some(Err(e)) => {
                ev.step(Step::Probe, StepState::Failed).await;
                return Err(ErrorInfo::new(ErrorCode::Protocol, format!("the server sent its CA's certificate in a form this can't use: {e:#}")).at(Step::Probe));
            }
            None => self.tls.clone(),
        };
        loop {
            let last = match probe::probe(t, &req.probe_path, &tls, &self.tunnels).await {
                Ok(status) => {
                    tracing::debug!(tunnel = %t.name, status, "probe succeeded");
                    break;
                }
                Err(e) => e,
            };
            if remaining() < Duration::from_millis(500) {
                ev.step(Step::Probe, StepState::Failed).await;
                return Err(ErrorInfo::new(ErrorCode::ProbeFailed, format!("public endpoint verification failed: {last}")).at(Step::Probe));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        ev.step(Step::Probe, StepState::Done).await;
        Ok(())
    }

    /// Port tunnels: the server's check of the path to the local service, then (TCP) a connection
    /// from this machine to the public port. Returns whether that connection came through.
    async fn verify_port(&self, t: &LocalTunnel, ev: &Events<'_>, deadline: Instant) -> Result<Option<bool>, ErrorInfo> {
        let remaining = || deadline.saturating_duration_since(Instant::now());
        ev.step(Step::Check, StepState::Running).await;
        match self.session()?.rpc(&Rpc::Check { id: t.id.clone() }, remaining().min(Duration::from_secs(30))).await {
            Ok(_) => ev.step(Step::Check, StepState::Done).await,
            Err(e) => {
                ev.step(Step::Check, StepState::Failed).await;
                let err = match e {
                    RpcError::Server(b) if b.is(ErrorCode::LocalUnreachable) => {
                        // A server at protocol 10 says what this agent saw; an older one doesn't.
                        let why = b.message.split_once(": ").map(|(_, why)| why.to_string());
                        let message = match why {
                            Some(why) => format!("the server reached this agent, but it couldn't reach {}: {why}", t.describe()),
                            None => format!("the server reached this agent, but {} refused the connection", t.describe()),
                        };
                        ErrorInfo::new(ErrorCode::LocalUnreachable, message)
                    }
                    RpcError::Server(b) => ErrorInfo::wire(&b.code, b.message),
                    RpcError::Unavailable(m) => ErrorInfo::new(ErrorCode::ServerUnreachable, m),
                };
                return Err(err.at(Step::Check));
            }
        }
        // A private one has no public port to try.
        if t.kind != Kind::Tcp || t.public_port.is_none() {
            return Ok(None);
        }
        ev.step(Step::Probe, StepState::Running).await;
        let reachable = match probe::tcp(t, &self.tunnels, remaining().min(Duration::from_secs(10))).await {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(tunnel = %t.name, error = %e, "public port not reachable from this machine");
                false
            }
        };
        ev.step(Step::Probe, if reachable { StepState::Done } else { StepState::Warned }).await;
        Ok(Some(reachable))
    }

    pub async fn remove(&self, selector: &str, force: bool) -> Result<Value, ErrorInfo> {
        let port = selector.parse::<u16>().ok();
        let matches: Vec<LocalTunnel> = self
            .tunnels
            .list()
            .into_iter()
            .filter(|t| {
                t.name == selector
                    || t.id == selector
                    || match &t.target {
                        Target::Port { port: p, .. } | Target::Web { port: p, .. } => port == Some(*p),
                        Target::Unix { unix } => unix.as_os_str() == selector,
                        _ => false,
                    }
            })
            .collect();
        let t = match matches.as_slice() {
            [] => return Err(ErrorInfo::new(ErrorCode::NotFound, format!("no tunnel named '{selector}'"))),
            [t] => t.clone(),
            many => match many.iter().find(|t| t.name == selector || t.id == selector) {
                Some(t) => t.clone(),
                None => {
                    let names: Vec<&str> = many.iter().map(|t| t.name.as_str()).collect();
                    return Err(ErrorInfo::new(
                        ErrorCode::NameConflict,
                        format!("several tunnels use port {selector} ({}); give the tunnel's name", names.join(", ")),
                    ));
                }
            },
        };
        if !force {
            let _ = self.session()?.wait_connected(Duration::from_secs(10)).await;
        }
        match self.session()?.rpc(&Rpc::Unregister { id: t.id.clone() }, Duration::from_secs(15)).await {
            Ok(_) => {}
            Err(e) if !force => {
                return Err(ErrorInfo::new(
                    ErrorCode::ServerUnreachable,
                    format!("could not unregister '{}' on the server: {e}. Use --force to remove it locally only", t.name),
                ));
            }
            Err(e) => tracing::warn!(tunnel = %t.name, error = %e, "removing locally only"),
        }
        self.tunnels.remove(&t.id);
        tracing::info!(tunnel = %t.name, "tunnel removed");
        Ok(json!({ "id": t.id, "name": t.name, "removed": true }))
    }

    fn connection(&self) -> (&'static str, Option<String>) {
        let Some(session) = &self.session else { return ("not_logged_in", None) };
        match session.state() {
            ConnState::Connected { handle, .. } if !handle.is_closed() => ("connected", None),
            ConnState::Connected { .. } => ("connecting", None),
            ConnState::Connecting { last_error, .. } => ("connecting", last_error),
            ConnState::Unauthorized(m) => ("unauthorized", Some(m)),
        }
    }

    /// Whether the agent serves what it should, for the readiness endpoint: connected, and every
    /// declared tunnel (without declarations, every tunnel) registered on this session. With what
    /// it's waiting for.
    pub fn readiness(&self, declared: Option<&Declarations>) -> (bool, Value) {
        let (conn, _) = self.connection();
        let snapshots = self.tunnels.snapshots();
        let mut waiting: Vec<Value> = Vec::new();
        match declared {
            Some(d) => {
                if !d.settled() {
                    waiting.push(json!({ "ingress": "not listed yet" }));
                }
                let pending = d.waiting();
                for label in d.labels() {
                    let registered = snapshots.iter().any(|s| {
                        (s.tunnel.name == label || (s.tunnel.custom_hostname && s.tunnel.hostname == label)) && s.registration == Registration::Registered
                    });
                    match pending.iter().find(|(l, _)| *l == label) {
                        Some((_, why)) => waiting.push(json!({ "tunnel": label, "error": why })),
                        None if !registered => waiting.push(json!({ "tunnel": label })),
                        None => {}
                    }
                }
            }
            None => waiting.extend(snapshots.iter().filter(|s| s.registration != Registration::Registered).map(|s| json!({ "tunnel": s.tunnel.name }))),
        }
        let ready = conn == "connected" && waiting.is_empty();
        (ready, json!({ "ready": ready, "connection": conn, "waiting": waiting }))
    }

    /// For a take-over: connected, and every tunnel either registered on this session or turned
    /// down by the server (as the agent before it may have had it too). What it still waits for.
    #[cfg(unix)]
    pub fn settled(&self) -> Result<(), Value> {
        let (conn, _) = self.connection();
        // Not enrolled: nothing to register, and no server to connect to.
        if self.session.is_none() {
            return Ok(());
        }
        let pending: Vec<Value> = self.tunnels.snapshots().iter().filter(|s| s.registration == Registration::Pending).map(|s| json!(s.tunnel.name)).collect();
        if conn == "connected" && pending.is_empty() { Ok(()) } else { Err(json!({ "connection": conn, "pending": pending })) }
    }

    pub fn list(&self) -> Value {
        let (conn, _) = self.connection();
        let tunnels: Vec<Value> = self
            .tunnels
            .snapshots()
            .into_iter()
            .map(|s| {
                let status = match (conn, s.registration) {
                    ("connected", Registration::Registered) => "connected",
                    ("connected", Registration::Failed) => "error",
                    ("connected", Registration::Pending) | ("connecting", _) => "connecting",
                    _ => "disconnected",
                };
                json!({
                    "id": s.tunnel.id,
                    "name": s.tunnel.name,
                    "kind": s.tunnel.kind,
                    "public_url": s.tunnel.public_url,
                    "target": s.tunnel.describe(),
                    "share_url": s.tunnel.share_url(),
                    "status": status,
                    "error": s.last_error,
                    "created_at": magicpipes_core::rfc3339(s.tunnel.created_at),
                    // As in `add`: public, protected or private.
                    "visibility": s.tunnel.level().map(Level::as_str),
                    "tags": s.tunnel.tags,
                })
            })
            .collect();
        json!({ "agent_running": true, "connection": conn, "tunnels": tunnels, "up": self.up_listed() })
    }

    fn up_listed(&self) -> Value {
        self.reach.listed()
    }
    fn up_status(&self) -> Value {
        self.reach.status()
    }
    /// Whether it's reaching apps, or about to (`magicpipes up`, or `down` clearing).
    pub fn reaching(&self) -> bool {
        !self.reach.is_down()
    }

    pub fn status(&self) -> Value {
        let (conn, err) = self.connection();
        let (connected_since, reconnect_attempt, server_protocol) = match self.session.as_ref().map(|s| s.state()) {
            Some(ConnState::Connected { since, server_protocol, .. }) => (Some(magicpipes_core::rfc3339(since)), None, Some(server_protocol)),
            Some(ConnState::Connecting { attempt, .. }) => (None, Some(attempt), None),
            Some(ConnState::Unauthorized(_)) | None => (None, None, None),
        };
        let session = self.session.as_ref();
        json!({
            "agent": {
                "running": true,
                "pid": std::process::id(),
                "version": magicpipes_core::VERSION,
                "exe": magicpipes_core::upgrade::exe(),
                "detached": self.detached.load(Ordering::Relaxed),
                "allow_remote_upgrade": session.is_some_and(|s| s.config().allow_remote_upgrade),
                "ipc_version": crate::ipc::IPC_VERSION,
                "started_at": magicpipes_core::rfc3339(self.started_at),
            },
            "server": session.map(|s| s.server()),
            "connection": conn,
            "connected_since": connected_since,
            "reconnect_attempt": reconnect_attempt,
            "server_protocol": server_protocol,
            "connections": session.map_or(0, |s| s.connections()),
            "last_error": err,
            "tunnels": self.tunnels.len(),
            "up": self.up_status(),
        })
    }

    pub fn shutdown(&self, if_idle: bool) -> Result<Value, ErrorInfo> {
        // The request asking for shutdown is not itself counted as in-flight work.
        if if_idle && (self.tunnels.len() > 0 || self.inflight.load(Ordering::SeqCst) > 0 || self.reaching()) {
            return Err(ErrorInfo::new(ErrorCode::Busy, "agent has active tunnels or operations, or is reaching apps"));
        }
        self.shutdown.cancel();
        Ok(json!({ "stopping": true }))
    }
}

/// Checks the local side of an `add`: a listening port or Unix socket, a directory to serve, or a
/// program to run in a web terminal.
async fn local_target(req: &AddRequest) -> Result<Target, ErrorInfo> {
    if req.local_https && (!req.kind.is_http() || req.port.is_none() || req.serve.is_some() || req.shell.is_some() || req.unix.is_some()) {
        return Err(ErrorInfo::new(ErrorCode::InvalidRequest, "--local-https is for a web app on a local port"));
    }
    if let Some(app) = req.web {
        let plain = req.kind.is_http() && req.unix.is_none() && req.serve.is_none() && req.shell.is_none() && !req.local_https;
        let Some(port) = req.port.filter(|_| plain) else {
            return Err(ErrorInfo::new(ErrorCode::InvalidRequest, "--web serves a page for a machine's own port, as in: magicpipes add 22 --ssh --web"));
        };
        let host = resolve_local(req.host.as_deref(), port, if app == WebApp::Ssh { Kind::Ssh } else { Kind::Vnc }).await?;
        let host_key = match app {
            WebApp::Vnc => {
                if !super::web::vnc::greets(&host, port).await {
                    let at = address("vnc", &host, port);
                    return Err(ErrorInfo::new(ErrorCode::LocalUnreachable, format!("{at} did not answer as a VNC server. Is screen sharing turned on there?")));
                }
                None
            }
            WebApp::Ssh => {
                // The authority people's certificates come from, made now if this is the first such
                // tunnel: a tunnel whose page could log nobody in isn't worth registering.
                tokio::task::spawn_blocking(super::web::ssh::authority)
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|made| made)
                    .map_err(|e| ErrorInfo::new(ErrorCode::Internal, format!("the agent's SSH certificate authority can't be used: {e}")))?;
                Some(super::web::ssh::host_key(&host, port).await?)
            }
        };
        return Ok(Target::Web { web: app, host, port, host_key });
    }
    if let Some(path) = &req.unix {
        // A socket here is a stream: UDP has nothing to send datagrams to.
        if matches!(req.kind, Kind::Udp | Kind::Ssh | Kind::Rdp | Kind::Vnc) {
            return Err(ErrorInfo::new(ErrorCode::InvalidRequest, format!("--{} needs a local port", req.kind)));
        }
        cidr::parse_list(&req.allow).map_err(|m| ErrorInfo::new(ErrorCode::InvalidCidr, m))?;
        return Ok(Target::Unix { unix: unix::check(path, req.allow_sensitive_socket).await? });
    }
    if let Some(command) = &req.shell {
        let cwd = req.cwd.clone().ok_or_else(|| ErrorInfo::new(ErrorCode::InvalidRequest, "--shell needs a working directory"))?;
        shell::check(command, &cwd)?;
        let max_clients = req.max_clients.unwrap_or(shell::DEFAULT_MAX_CLIENTS);
        if max_clients == 0 {
            return Err(ErrorInfo::new(ErrorCode::InvalidRequest, "--max-clients must be at least 1"));
        }
        // The key is assigned at registration (kept from an existing tunnel when re-added).
        return Ok(Target::Shell { shell: command.clone(), cwd, writable: req.writable, key: None, max_clients });
    }
    if !req.kind.is_http() && (req.serve.is_some() || req.port.is_none()) {
        return Err(ErrorInfo::new(ErrorCode::InvalidRequest, format!("--{} needs a local port", req.kind)));
    }
    cidr::parse_list(&req.allow).map_err(|m| ErrorInfo::new(ErrorCode::InvalidCidr, m))?;
    match (&req.serve, req.port) {
        (Some(dir), _) => Ok(Target::Static { serve: serve::check_root(dir, req.allow_sensitive_root).await?, list: req.list, site: req.site }),
        // A UDP service cannot be probed: anything may or may not answer a datagram.
        (None, Some(port)) if req.kind == Kind::Udp => {
            let host = req.host.clone().unwrap_or_else(|| "127.0.0.1".into());
            check_host(&host)?;
            if port == 0 {
                return Err(ErrorInfo::new(ErrorCode::InvalidPort, "port must be between 1 and 65535"));
            }
            Ok(Target::Port { host, port, https: None })
        }
        (None, Some(port)) => {
            let host = resolve_local(req.host.as_deref(), port, req.kind).await?;
            let https = if req.local_https { Some(https_certificate(&host, port).await?) } else { None };
            Ok(Target::Port { host, port, https })
        }
        (None, None) => Err(ErrorInfo::new(ErrorCode::InvalidRequest, "give a local port, --unix <socket>, --serve <dir> or --shell")),
    }
}

/// The certificate an app that speaks HTTPS shows now, to keep (`--local-https`).
async fn https_certificate(host: &str, port: u16) -> Result<String, ErrorInfo> {
    let app = address("https", host, port);
    match tokio::time::timeout(HTTPS_HANDSHAKE, local_tls::fetch(host, port)).await {
        Ok(Ok(pin)) => Ok(pin),
        Ok(Err(e)) => Err(ErrorInfo::new(ErrorCode::LocalUnreachable, format!("{app} didn't answer with TLS ({e}); without --local-https it's reached over plain HTTP"))),
        Err(_) => Err(ErrorInfo::new(ErrorCode::LocalUnreachable, format!("{app} didn't finish a TLS handshake within {} seconds", HTTPS_HANDSHAKE.as_secs()))),
    }
}

/// How long `add` waits for an HTTPS app's handshake.
const HTTPS_HANDSHAKE: Duration = Duration::from_secs(10);

/// Why an HTTP tunnel's `public_url` isn't the tunnel's own address, if it isn't (SEC-049): it must
/// be `https://<hostname>[:port]` with nothing more, where the hostname is the custom one this
/// machine asked for (or kept), or one label under the base domain it enrolled with; and a CA the
/// server sends for the probe must be for a domain that hostname is under. The port must be
/// `public_port`, the one the server's public addresses use, once this machine has been told it
/// (at enrollment, or at its first connection to a server that says it): until then the port is
/// the answer's, as it was.
fn foreign_address(info: &TunnelInfo, custom: Option<&str>, base_domain: &str, public_port: Option<u16>) -> Option<String> {
    let host = info.hostname.to_ascii_lowercase();
    let own_name = a_domain_name(&host) && match custom {
        Some(c) => host == c.to_ascii_lowercase(),
        None => host
            .strip_suffix(&base_domain.to_ascii_lowercase())
            .and_then(|l| l.strip_suffix('.'))
            .is_some_and(|label| !label.is_empty() && !label.contains('.')),
    };
    let url = info.public_url.parse::<http::Uri>().ok();
    let own_url = url.as_ref().is_some_and(|u| {
        u.scheme_str() == Some("https")
            && u.authority().is_some_and(|a| !a.as_str().contains('@') && a.host().eq_ignore_ascii_case(&host))
            && u.path() == "/"
            && u.query().is_none()
    });
    let own_ca = match (&info.authority, &info.authority_ca) {
        (_, None) => true,
        (Some(domain), Some(_)) => host.strip_suffix(&domain.to_ascii_lowercase()).is_some_and(|l| l.ends_with('.')),
        (None, Some(_)) => false,
    };
    if !(own_name && own_url && own_ca) {
        return Some(format!(
            "the server answered with {} at {} for this tunnel, which isn't the tunnel's own address; nothing was probed",
            info.public_url, info.hostname
        ));
    }
    let port = url.as_ref().and_then(http::Uri::port_u16).unwrap_or(443);
    public_port.filter(|own| *own != port).map(|own| {
        format!(
            "the server answered with {} for this tunnel, but its public addresses use port {own} as far as this machine was told; nothing was probed. \
             If the server's port changed, delete public_port from config.json and restart the agent, or run magicpipes login again",
            info.public_url
        )
    })
}

/// True if `name` can only be a domain name, never an IP address in any form a resolver accepts
/// (`127.0.0.1`, `0x7f.1`, `2130706433`): its last label isn't all digits or a hex number, and a
/// top-level domain never is (SEC-049). Used for a server's base domain and a tunnel's hostname.
pub(crate) fn a_domain_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    let last = name.rsplit('.').next().unwrap_or_default().to_ascii_lowercase();
    let hex = last.strip_prefix("0x").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    !last.is_empty() && !last.bytes().all(|b| b.is_ascii_digit()) && !hex && name.parse::<std::net::IpAddr>().is_err()
}

fn check_host(h: &str) -> Result<(), ErrorInfo> {
    if h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b)) {
        return Err(ErrorInfo::new(ErrorCode::InvalidHost, format!("invalid host '{h}'")));
    }
    Ok(())
}

/// Finds where the local application listens: the given host, or 127.0.0.1 then ::1.
async fn resolve_local(host: Option<&str>, port: u16, kind: Kind) -> Result<String, ErrorInfo> {
    if port == 0 {
        return Err(ErrorInfo::new(ErrorCode::InvalidPort, "port must be between 1 and 65535"));
    }
    let candidates: Vec<&str> = match host {
        Some(h) => {
            check_host(h)?;
            vec![h]
        }
        None => vec!["127.0.0.1", "::1"],
    };
    for h in &candidates {
        if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), platform::connect_app(h, port)).await {
            return Ok(h.to_string());
        }
    }
    Err(ErrorInfo::new(
        ErrorCode::LocalUnreachable,
        format!(
            "nothing is accepting connections on {}. Start your application first",
            if kind.is_http() { target_url(candidates[0], port) } else { address(kind.as_str(), candidates[0], port) }
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(hostname: &str, url: &str, authority: Option<&str>) -> TunnelInfo {
        let mut v = json!({ "id": "tn", "name": "web", "hostname": hostname, "public_url": url, "created": true });
        if let Some(a) = authority {
            v["authority"] = json!(a);
            v["authority_ca"] = json!("PEM");
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn the_probe_goes_only_to_the_tunnels_own_hostname() {
        let ours = |i: &TunnelInfo, custom: Option<&str>| foreign_address(i, custom, "t.example.com", None).is_none();
        assert!(ours(&info("web.t.example.com", "https://web.t.example.com", None), None));
        assert!(ours(&info("web.t.example.com", "https://web.t.example.com:8443", None), None));
        assert!(ours(&info("shop.example.org", "https://shop.example.org", None), Some("shop.example.org")));
        assert!(ours(&info("a.exhub.internal", "https://a.exhub.internal", Some("exhub.internal")), Some("a.exhub.internal")));
        for (i, custom) in [
            (info("web.t.example.com", "https://localhost:22", None), None),
            (info("localhost", "https://localhost", None), None),
            (info("a.b.t.example.com", "https://a.b.t.example.com", None), None),
            (info("web.t.example.com", "http://web.t.example.com", None), None),
            (info("web.t.example.com", "https://x@web.t.example.com", None), None),
            (info("web.t.example.com", "https://web.t.example.com/x", None), None),
            (info("shop.example.org", "https://shop.example.org", None), None),
            (info("evil.example.org", "https://evil.example.org", None), Some("shop.example.org")),
            (info("web.t.example.com", "https://web.t.example.com", Some("other.internal")), None),
            (info("web.t.example.com", "https://web.t.example.com", Some("eb.t.example.com")), None),
        ] {
            assert!(!ours(&i, custom), "{} at {}", i.public_url, i.hostname);
        }
        // SEC-049: under a base domain like `0.0.1`, an address is one label under it.
        for (host, base) in [("127.0.0.1", "0.0.1"), ("10.0.0.1", "0.1"), ("a.0x7f", "0x7f"), ("1", "")] {
            assert!(foreign_address(&info(host, &format!("https://{host}"), None), None, base, None).is_some(), "{host} under {base}");
        }
        for (name, domain) in [("t.example.com", true), ("0.0.1", false), ("127.0.0.1", false), ("2130706433", false), ("x.0x7F", false), ("::1", false), ("a.example.0com", true), ("t.test.", true), ("", false)] {
            assert_eq!(a_domain_name(name), domain, "{name}");
        }
        assert!(!ours(&info("x.0x7f", "https://x.0x7f", None), Some("x.0x7f")), "a custom name that reads as an address");
    }

    /// `localhost` is two addresses, and an app may listen on either one alone. On Windows a refused
    /// connection takes 2 seconds to say so, as long as the whole look may take, so an app on the
    /// second address was reported as not running.
    #[tokio::test]
    async fn an_app_on_one_of_localhosts_addresses_is_found() {
        for ip in ["127.0.0.1", "::1"] {
            // A machine may have no IPv6, or a `localhost` without it.
            let Ok(app) = tokio::net::TcpListener::bind((ip, 0)).await else { continue };
            let at = app.local_addr().unwrap();
            if !tokio::net::lookup_host(("localhost", at.port())).await.unwrap().any(|a| a == at) {
                continue;
            }
            let found = resolve_local(Some("localhost"), at.port(), Kind::Http).await;
            assert!(matches!(&found, Ok(h) if h == "localhost"), "an app on {ip}: {found:?}");
        }
    }

    /// SEC-049's port (decided after the audit): once this machine has been told the port of the
    /// server's public addresses, an answer naming any other port is refused, for the tunnel's
    /// own hostname and a custom one alike. The controls: that port is accepted, written out or
    /// as HTTPS's default, and a machine not told yet takes the answer's port as before.
    #[test]
    fn the_probe_goes_only_to_the_servers_own_port_once_told() {
        let at = |url: &str, told: Option<u16>| foreign_address(&info("web.t.example.com", url, None), None, "t.example.com", told);
        assert!(at("https://web.t.example.com", Some(443)).is_none() && at("https://web.t.example.com:443", Some(443)).is_none());
        assert!(at("https://web.t.example.com:8443", Some(8443)).is_none());
        for (url, told) in [("https://web.t.example.com:22", 443), ("https://web.t.example.com:8443", 443), ("https://web.t.example.com", 8443), ("https://web.t.example.com:443", 8443)] {
            let why = at(url, Some(told)).unwrap_or_else(|| panic!("{url} was taken for port {told}"));
            assert!(why.contains(&format!("use port {told}")) && why.contains("nothing was probed"), "{why}");
        }
        assert!(at("https://web.t.example.com:22", None).is_none(), "not told yet: as before");
        let custom = info("shop.example.org", "https://shop.example.org:6379", None);
        assert!(foreign_address(&custom, Some("shop.example.org"), "t.example.com", Some(443)).is_some(), "a custom hostname at another port");
        assert!(foreign_address(&info("localhost", "https://localhost:443", None), None, "t.example.com", Some(443)).is_some(), "the right port doesn't excuse another host");
    }
}
