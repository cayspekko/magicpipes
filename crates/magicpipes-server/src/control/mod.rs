//! Control plane: identities, the tunnel registry, agent sessions and certificate readiness.
//!
//! The registry is the single source of truth. Every mutation is validated here, persisted to
//! SQLite, and then published to the data plane as a fresh immutable [`RouteTable`]. The
//! management API, the UI and the agent gateway all call these typed methods directly, and every
//! access decision goes through [`authz::authorize`].
//!
//! * `device` — `magicpipes login` approved in the browser;
//! * `directory` — owners, tags and custom hostnames, kept in memory for access decisions;
//! * `email` — invitations, sign-in links and confirming an address;
//! * `hostnames` — custom hostnames and who may serve them;
//! * `notify` — alerts by email and webhook;
//! * `oidc` — who a single sign-on signs in as;
//! * `registry` — registering, checking and removing tunnels;
//! * `rules` — tag rules: tags from what a sign-in says;
//! * `sessions` — agent sessions;
//! * `ssh` — public keys for the SSH gateway, and what it reports back;
//! * `sso` — checking single sign-ons again, and signing out at the provider;
//! * `settings` — sign-in settings and certificates made on the Settings page, and the generated
//!   configuration;
//! * `tags` — the tag registry, tag assignments and enrollment tokens;
//! * `upgrades` — the daily check for a new release;
//! * `users` — accounts, logins, UI sessions, API tokens and the audit log;
//! * `views` — what the API and the UI show;
//! * `apps` — what each person may open, for Apps, and how each tunnel looks there.

pub mod apps;
mod device;
mod directory;
mod email;
pub mod alerts;
pub mod checks;
pub mod health;
mod held;
pub mod history;
mod hostnames;
mod metrics;
mod notify;
mod oidc;
pub mod outside;
mod registry;
pub mod rules;
mod sessions;
pub use sessions::{Attached, Hello};
mod settings;
mod ssh;
mod sso;
mod tags;
mod totp;
pub mod upgrades;
mod users;
mod views;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Context;
use magicpipes_core::cidr;
use magicpipes_core::error::ErrorCode;
use magicpipes_core::mux::MuxHandle;
use magicpipes_core::proto::{self, ErrorBody, Kind};
use magicpipes_core::unix_now;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::authz::{self, Action, AgentAuthz, Principal, Resource, TunnelAuthz};
use crate::certs::CertManager;
use crate::config::Config;
use crate::data::{AccessPolicy, AgentLink, DataPlane, GatewayKey, Route, RouteStats, RouteTable, TunnelUser};
use crate::store::{Store, TunnelRow};
pub use device::{DEVICE_LOGIN_TTL, DevicePoll, Purpose};
pub use email::{AcceptError, INVITATION_DAYS, InvitationView, LinkError, OpenInvitation, SIGN_IN_LINK_MINUTES};
pub use hostnames::HostnameView;
pub use oidc::SignInError;
pub use notify::WebhookView;
pub use registry::TunnelSignIn;
pub use settings::{CertificateView, GENERATED_CONFIG, NewProvider, NewSmtp, ProviderChanges, ProviderView, SmtpView};
pub use ssh::looks_private as looks_like_private_key;
pub use tags::{EnrollmentOptions, TagView};
pub use totp::{CodeError, SignedIn, TotpSetup};
pub use users::{Login, LoginError, MIN_PASSWORD_CHARS, StillTheirs, UserView};
pub use views::{AgentView, TunnelView};

pub struct ControlPlane {
    cfg: Arc<Config>,
    store: Store,
    certs: Arc<CertManager>,
    data: Arc<DataPlane>,
    state: Mutex<State>,
    started_at: i64,
    /// Bounds concurrent password hashing (CPU and memory).
    hashing: Semaphore,
    accounts: users::AccountLimiter,
    /// Wrong sign-in codes per account.
    codes: users::AccountLimiter,
    devices: device::DeviceLogins,
    /// The configuration file's providers, read once.
    file_providers: Vec<Arc<crate::oidc::Provider>>,
    /// The configuration file's mail server, read once.
    file_mailer: Option<Arc<crate::mail::Mailer>>,
    /// Providers, sign-in rules and the mail server in effect; replaced whole when settings change.
    sign_in: RwLock<Arc<settings::SignIn>>,
    /// Puts settings changes in effect one at a time, so the last one holds.
    settings_lock: Mutex<()>,
    /// Bounds code exchanges under way with providers.
    oidc_exchanges: Semaphore,
    /// Each provider's share of them ([`oidc::ProviderPlace`]).
    oidc_per_provider: oidc::PerProvider,
    proxy_auth: Option<crate::proxy_auth::ProxyAuth>,
    mail: email::MailState,
    /// What tunnels and machines did lately ([`history`]). Never locked while taking `state`.
    history: Mutex<history::History>,
    /// Open alerts, and what the rules need between samples ([`alerts`]). Never locked while
    /// taking `state` or `history`.
    alerts: Mutex<alerts::Alerts>,
    /// Each tunnel's last check ([`checks`]).
    checks: Mutex<checks::Checks>,
    /// Each tunnel's last result from `magicpipes probe` ([`outside`]).
    outside: Mutex<outside::Outside>,
    /// Alert email waiting to go, and webhooks ([`notify`]).
    notify: notify::Notifier,
    /// The last check for a new release ([`upgrades`]).
    releases: upgrades::Releases,
    /// Where a request to hand over to a new version goes (`crate::handover`); set by `main`.
    handover: std::sync::OnceLock<tokio::sync::mpsc::Sender<crate::handover::Ask>>,
}

#[derive(Default)]
struct State {
    tunnels: HashMap<String, TunnelRecord>,
    sessions: HashMap<String, Link>,
    next_conn_id: u64,
    /// Per agent: when each of its recent tunnels needed a new certificate order.
    cert_orders: HashMap<String, Vec<Instant>>,
    /// The same per member, across their machines, kept apart so that removing a machine gives
    /// its member nothing back (SEC-080). An entry per member with an order in the last day.
    member_cert_orders: HashMap<String, Vec<Instant>>,
    /// Per agent: what it may still add, change or remove this minute ([`registry::Allowance`]).
    registrations: HashMap<String, registry::Allowance>,
    dir: directory::Directory,
    /// SSH tunnels' host keys, by tunnel id (`store::ssh_host_keys`).
    host_keys: HashMap<String, String>,
}

const CERT_ORDER_WINDOW: Duration = Duration::from_secs(24 * 3600);

struct TunnelRecord {
    row: TunnelRow,
    stats: Arc<RouteStats>,
    version: u64,
}

impl State {
    /// The run that connection `conn` of an agent belongs to serves `tunnel_id` from now on. What
    /// it served that's gone is forgotten here, which bounds the set. `true` if that changes where
    /// the tunnel's streams go, which is only beside other runs: an agent with one run gets all of
    /// its tunnels' streams anyway, so re-registering after a reconnect publishes nothing.
    /// The address the agent's connection `conn` comes from, for the audit log.
    fn run_address(&self, agent_id: &str, conn: Option<u64>) -> String {
        let lane = self.sessions.get(agent_id).and_then(|l| l.lanes().find(|s| Some(s.conn_id) == conn));
        lane.map_or_else(|| "-".to_string(), |s| s.remote.ip().to_string())
    }

    fn serving(&mut self, agent_id: &str, conn: Option<u64>, tunnel_id: &str) -> bool {
        let State { sessions, tunnels, .. } = self;
        let Some(link) = sessions.get_mut(agent_id) else { return false };
        let beside_others = link.runs.len() > 1;
        let Some(run) = link.runs.iter_mut().find(|r| r.lanes.iter().any(|s| Some(s.conn_id) == conn)) else { return false };
        run.serves.retain(|id| tunnels.contains_key(id));
        run.serves.insert(tunnel_id.to_string()) && beside_others
    }

    /// What `authorize` needs about a tunnel: its tags that grant access, and its owner.
    fn tunnel_authz(&self, t: &TunnelRecord) -> TunnelAuthz {
        let access = t.row.tags.iter().filter(|tag| self.dir.grants_access(tag)).cloned().collect();
        TunnelAuthz {
            agent_id: t.row.agent_id.clone(),
            owner_user_id: self.dir.owner(&t.row.agent_id).map(str::to_string),
            public: t.row.visibility == proto::Visibility::Public,
            access,
        }
    }

    /// Whether `who` may do `action` to the tunnel.
    fn may(&self, who: &Principal, action: Action, t: &TunnelRecord) -> bool {
        authz::authorize(who, action, Resource::Tunnel(&self.tunnel_authz(t)))
    }

    fn agent_resource<'a>(&'a self, agent_id: &'a str) -> Resource<'a> {
        Resource::Agent(AgentAuthz { id: agent_id, owner_user_id: self.dir.owner(agent_id) })
    }
}

/// One of an agent's connections.
struct Session {
    conn_id: u64,
    handle: MuxHandle,
    connected_at: i64,
    remote: SocketAddr,
    /// The agent's protocol version (`proto::PROTOCOL_VERSION`).
    protocol: u32,
    /// Its release, from protocol 12.
    version: Option<String>,
    /// Its user lets the server ask it to upgrade itself (protocol 12).
    remote_upgrade: bool,
    last_ping: Instant,
    /// The last round trip the server timed on it, in microseconds; 0 until one has been, or after
    /// one failed. See [`ControlPlane::ping_agents`].
    round_trip: Arc<AtomicU64>,
}

/// Runs of one agent that may serve at once, with replicas on (`agents.replicas`).
pub const MAX_RUNS: usize = 16;

/// An agent's connections: those of one run of it, or with replicas on, of each run serving at
/// once (at most [`MAX_RUNS`]), oldest first. Never empty: the last connection to go takes the
/// entry with it, and a run goes with its last one.
struct Link {
    runs: Vec<Run>,
}

/// One run of an agent: its connections, at most `agents.max_connections`, in the order they came.
struct Run {
    /// What its connections sent as `x-magicpipes-instance`; `None` from an agent before protocol
    /// 9, whose one connection the next always replaces.
    instance: Option<String>,
    lanes: Vec<Session>,
    /// The most connections it has held: below that, it lost some.
    peak: usize,
    /// The tunnels it registered since it connected. Beside other runs, it gets only these: a run
    /// that hasn't registered a tunnel yet doesn't serve it.
    serves: HashSet<String>,
    /// A newer run took over from it (protocol 12): it gets no new streams while another can
    /// take them, and goes when its agent closes its connections.
    leaving: bool,
}

impl Link {
    fn lanes(&self) -> impl Iterator<Item = &Session> + Clone {
        self.runs.iter().flat_map(|r| r.lanes.iter())
    }

    /// The runs a tunnel's streams go to: those that registered it, or every one when none has
    /// yet (one run, or a registration on its way). A run that's leaving gets them only when no
    /// other is there.
    fn serving<'a>(&'a self, tunnel_id: &str) -> Vec<&'a Run> {
        let staying: Vec<&Run> = self.runs.iter().filter(|r| !r.leaving).collect();
        let runs = if staying.is_empty() { self.runs.iter().collect() } else { staying };
        let serving: Vec<&Run> = runs.iter().copied().filter(|r| r.serves.contains(tunnel_id)).collect();
        if serving.is_empty() { runs } else { serving }
    }

    /// An open connection of a run serving `tunnel_id`, for a check of its app.
    fn handle_for(&self, tunnel_id: &str) -> Option<MuxHandle> {
        self.serving(tunnel_id).into_iter().flat_map(|r| r.lanes.iter()).find(|s| !s.handle.is_closed()).map(|s| s.handle.clone())
    }

    /// An open connection of the run that connection `conn` belongs to.
    fn handle_of_run(&self, conn: u64) -> Option<MuxHandle> {
        let run = self.runs.iter().find(|r| r.lanes.iter().any(|s| s.conn_id == conn))?;
        run.lanes.iter().find(|s| !s.handle.is_closed()).map(|s| s.handle.clone())
    }

    /// An open connection of each run, to tell every run about a change.
    fn handles(&self) -> Vec<MuxHandle> {
        self.runs.iter().filter_map(|r| r.lanes.iter().find(|s| !s.handle.is_closed())).map(|s| s.handle.clone()).collect()
    }

    /// Every connection, for an agent with one run.
    fn data(&self) -> AgentLink {
        AgentLink::new(self.lanes().map(|s| s.handle.clone()).collect())
    }

    /// The connections the data plane opens a tunnel's streams on: those of the runs serving it.
    fn data_for(&self, tunnel_id: &str) -> AgentLink {
        AgentLink::new(self.serving(tunnel_id).into_iter().flat_map(|r| r.lanes.iter()).map(|s| s.handle.clone()).collect())
    }

    fn close(&self) {
        for s in self.lanes() {
            s.handle.close();
        }
    }

    /// The connection up longest, for what's shown about the agent.
    fn first(&self) -> &Session {
        &self.runs[0].lanes[0]
    }

    fn is_closed(&self) -> bool {
        self.lanes().all(|s| s.handle.is_closed())
    }

    /// The connections it should have: each run's most.
    fn expected(&self) -> usize {
        self.runs.iter().map(|r| r.peak).sum()
    }
}

fn err(code: ErrorCode, msg: impl Into<String>) -> ErrorBody {
    ErrorBody::new(code, msg)
}

fn internal(e: anyhow::Error) -> ErrorBody {
    logged(err(ErrorCode::Internal, "internal server error"))(e)
}

/// For `map_err`: logs a storage error, which the caller then answers with `answer`.
fn logged<E>(answer: E) -> impl FnOnce(anyhow::Error) -> E {
    move |e| {
        tracing::error!(error = %format!("{e:#}"), "control plane storage error");
        answer
    }
}

/// For storage calls whose caller carries on without an answer: what they returned, or `None` after
/// logging why. A broken database must not just look like "no such session".
trait OrLog<T> {
    fn or_log(self) -> Option<T>;
}

impl<T> OrLog<T> for anyhow::Result<T> {
    fn or_log(self) -> Option<T> {
        self.map_err(logged(())).ok()
    }
}

impl ControlPlane {
    pub fn new(cfg: Arc<Config>, store: Store, certs: Arc<CertManager>, data: Arc<DataPlane>) -> anyhow::Result<Arc<Self>> {
        let mut state = State { dir: directory::Directory::load(&store, cfg.users.session_max_age_secs)?, host_keys: store.ssh_host_keys()?, ..State::default() };
        for row in store.tunnels()? {
            if let Some(port) = row.public_port
                && !cfg.port_range().is_some_and(|r| r.contains(port))
            {
                tracing::warn!(tunnel = %row.name, port, "the tunnel's port is outside the [ports] range; it stays closed");
            }
            state.tunnels.insert(row.id.clone(), TunnelRecord { row, stats: Arc::default(), version: 0 });
        }
        let file_providers = cfg
            .oidc
            .iter()
            .map(|p| crate::oidc::Provider::load(p).map(Arc::new).with_context(|| format!("oidc provider '{}'", p.id)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let proxy_auth = cfg.proxy_auth.as_ref().map(|p| crate::proxy_auth::ProxyAuth::load(p, cfg.trusted_proxies())).transpose().context("proxy_auth")?;
        let file_mailer = cfg.smtp.as_ref().map(|s| crate::mail::Mailer::load(s, &cfg.management.hostname).map(Arc::new)).transpose().context("smtp")?;
        let effective = settings::effective_config(&cfg, &store, &certs)?;
        let sign_in = RwLock::new(Arc::new(settings::SignIn::new(&effective, &file_providers, file_mailer.as_ref())));
        settings::write_generated(&effective);
        let oidc_exchanges = Semaphore::new(cfg.users.max_sign_in_exchanges);
        let cp = Arc::new(Self {
            cfg,
            store,
            certs,
            data,
            state: Mutex::new(state),
            started_at: unix_now(),
            hashing: Semaphore::new(users::HASH_CONCURRENCY),
            accounts: users::AccountLimiter::default(),
            codes: users::AccountLimiter::for_codes(),
            devices: device::DeviceLogins::default(),
            file_providers,
            file_mailer,
            sign_in,
            settings_lock: Mutex::new(()),
            oidc_exchanges,
            oidc_per_provider: oidc::PerProvider::default(),
            proxy_auth,
            mail: email::MailState::default(),
            history: Mutex::new(history::History::new(unix_now())),
            alerts: Mutex::new(alerts::Alerts::default()),
            checks: Mutex::new(checks::Checks::default()),
            outside: Mutex::new(outside::Outside::default()),
            notify: notify::Notifier::default(),
            releases: upgrades::Releases::default(),
            handover: std::sync::OnceLock::new(),
        });
        cp.publish(&cp.state.lock().unwrap());
        cp.load_history();
        cp.load_alerts();
        Ok(cp)
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// The data plane, which serves browser terminals once the control plane has let them in.
    pub fn data_plane(&self) -> Arc<DataPlane> {
        self.data.clone()
    }

    /// See [`DataPlane::on_traffic_threads`].
    pub fn on_traffic_threads<T>(&self, f: impl FnOnce() -> T) -> T {
        self.data.on_traffic_threads(f)
    }

    /// Starts certificate provisioning for known hostnames, the stale-session reaper, the queue of
    /// requests for sign-in links, and hourly pruning of the audit log, expired UI sessions and
    /// emailed links, and disabling accounts single sign-on has gone quiet about.
    pub fn start(self: &Arc<Self>, shutdown: CancellationToken) {
        self.ensure_certificates();
        self.start_mail_queue(shutdown.clone());
        self.start_webhooks(shutdown.clone());
        self.start_sso_rechecks(shutdown.clone());
        self.start_checks(shutdown.clone());
        self.start_gateway_reports(shutdown.clone());
        self.start_release_checks(shutdown.clone());
        let me = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            let mut pings = tokio::time::interval(sessions::PING_EVERY);
            let mut samples = tokio::time::interval(Duration::from_secs(history::SAMPLE_SECS as u64));
            samples.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut hourly = tokio::time::interval(Duration::from_secs(3600));
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => {
                        me.reap_sessions();
                        me.retry_directory();
                    }
                    _ = pings.tick() => me.ping_agents(),
                    _ = samples.tick() => me.sample(),
                    _ = hourly.tick() => {
                        me.prune();
                        me.prune_history();
                        me.disable_idle_accounts();
                    }
                }
            }
        });
    }

    /// Has a certificate on its way for every HTTP tunnel's hostname, and returns them: loaded
    /// from the cache, or ordered.
    pub fn ensure_certificates(&self) -> Vec<String> {
        let hosts: Vec<String> = self
            .state
            .lock()
            .unwrap()
            .tunnels
            .values()
            .filter(|t| t.row.kind.is_http())
            .map(|t| t.row.hostname.clone())
            .collect();
        for h in &hosts {
            self.certs.ensure(h);
        }
        hosts
    }

    /// Taking over from an older version: waits (up to `timeout`) until the certificate of each
    /// of `hosts` ([`ControlPlane::ensure_certificates`]) is ready or has failed, so no visitor
    /// meets a hostname this process has no certificate for yet.
    pub async fn certificates_settled(&self, hosts: Vec<String>, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        for h in hosts {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            self.certs.wait(&h, left).await;
        }
    }

    /// Builds the data-plane view from the registry. Must be called with the state lock held so
    /// concurrent mutations publish in order.
    fn publish(&self, st: &State) {
        let mut table = RouteTable::default();
        for u in st.dir.active_users() {
            let principal = Principal::User { id: u.id.clone(), role: u.role, tags: st.dir.user_tags(&u.id) };
            table.users.insert(u.id.clone(), TunnelUser { email: u.email.clone(), principal, valid_after: u.sessions_valid_after });
        }
        for k in st.dir.ssh_keys() {
            table.ssh_keys.insert(k.fingerprint.clone(), GatewayKey { id: k.id.clone(), user_id: k.user_id.clone() });
        }
        // One link per agent with one run, shared by its routes; beside other runs (or one taking
        // over from another), each tunnel goes to those that serve it.
        // Websites reached only through `magicpipes up`, whose certificates the public listener hides.
        let mut hidden = std::collections::HashSet::new();
        let links: HashMap<&str, AgentLink> =
            st.sessions.iter().filter(|(_, link)| link.runs.len() == 1).map(|(agent, link)| (agent.as_str(), link.data())).collect();
        for t in st.tunnels.values() {
            // A disabled owner's agents serve nothing.
            if !st.dir.agent_active(&t.row.agent_id) {
                continue;
            }
            let agent = links.get(t.row.agent_id.as_str()).cloned().or_else(|| st.sessions.get(&t.row.agent_id).map(|l| l.data_for(&t.row.id)));
            // Stored lists were validated on registration. If one no longer parses, fail closed:
            // an empty list would mean "anyone".
            let allow = match cidr::parse_list(&t.row.allow) {
                Ok(allow) => allow,
                Err(e) => {
                    tracing::error!(tunnel = %t.row.name, error = %e, "unreadable allow-list; tunnel not published");
                    continue;
                }
            };
            let access = AccessPolicy { allow, authz: st.tunnel_authz(t) };
            let host_key = st.host_keys.get(&t.row.id).cloned();
            // On a private name, or a website only through `up`: reached through the connect upgrade
            // alone.
            let up_only = st.up_only(&self.cfg.base_domain, &t.row);
            let route = Arc::new(Route { tunnel_id: t.row.id.clone(), agent, stats: t.stats.clone(), access, version: t.version, host_key, cross_site: t.row.cross_site, up_only });
            match (t.row.kind, t.row.public_port) {
                // A website only through `up` is where the public listener looks too, which answers
                // for it as for a name nobody has (`Route::up_only`), and where `connect` looks.
                (Kind::Http, _) if up_only => {
                    hidden.insert(t.row.hostname.clone());
                    table.by_connect.insert(t.row.name.clone(), (Kind::Http, route.clone()));
                    table.by_host.insert(t.row.hostname.clone(), route);
                }
                (Kind::Http, _) => {
                    table.by_host.insert(t.row.hostname.clone(), route);
                }
                // Not where the gateway and browser terminals look.
                (Kind::Ssh, _) if up_only => {
                    table.by_connect.insert(t.row.name.clone(), (Kind::Ssh, route));
                }
                (Kind::Ssh, _) => {
                    table.by_ssh.insert(t.row.name.clone(), route);
                }
                // In the browser, and through `magicpipes up` for a native client.
                (kind @ (Kind::Rdp | Kind::Vnc), _) => {
                    table.by_connect.insert(t.row.name.clone(), (kind, route));
                }
                // The [ports] range may have been narrowed or removed since: then the port stays
                // closed (the tunnel shows as offline) rather than reopening outside it.
                (kind, Some(port)) if self.cfg.port_range().is_some_and(|r| r.contains(port)) => {
                    table.by_port.insert((kind, port), route);
                }
                (_, Some(_)) => {}
                (kind, None) => {
                    table.by_connect.insert(t.row.name.clone(), (kind, route));
                }
            }
        }
        let registered = st.dir.hostnames().map(|h| h.hostname.as_str());
        table.count_below(st.tunnels.values().filter(|t| t.row.kind.is_http()).map(|t| t.row.hostname.as_str()).chain(registered));
        // Hidden first: a website turning up-only never shows its own certificate in between. And
        // the names on private registrations, before anything asks for a certificate again.
        self.certs.resolver().set_hidden(hidden);
        self.certs.set_private_names(st.tunnels.values().filter(|t| st.on_private_name(&self.cfg.base_domain, &t.row)).map(|t| t.row.hostname.clone()).collect());
        self.data.publish(table);
        let mut wanted: std::collections::HashSet<&str> =
            st.tunnels.values().filter(|t| t.row.kind.is_http()).map(|t| t.row.hostname.as_str()).collect();
        // Registered hostnames keep their certificates without a tunnel, ready for one; a
        // wildcard's names, only while a tunnel has them. A private one's names are never answered
        // publicly, so they have none.
        wanted.extend(st.dir.hostnames().filter(|h| !h.private).map(|h| h.hostname.as_str()).filter(|h| !h.starts_with("*.")));
        wanted.insert(&self.cfg.management.hostname);
        self.certs.set_wanted(&wanted);
    }

    // ---- identities ------------------------------------------------------------------------

    pub fn verify_admin(&self, token: &str) -> bool {
        self.store.verify_admin_token(token).unwrap_or_else(|e| {
            tracing::error!(error = %e, "admin token check failed");
            false
        })
    }

    pub fn authenticate_agent(&self, token: &str) -> Option<String> {
        self.store.verify_agent_token(token).unwrap_or_else(|e| {
            tracing::error!(error = %e, "agent token check failed");
            None
        })
    }

    pub fn enroll(&self, req: &proto::EnrollRequest) -> Result<proto::EnrollResponse, ErrorBody> {
        let name: String = req.agent_name.chars().filter(|c| users::shown(*c)).take(64).collect();
        let name = if name.trim().is_empty() { "agent".to_string() } else { name.trim().to_string() };
        match self.store.enroll(&req.enrollment_token, &name).map_err(internal)? {
            Some((agent_id, agent_token)) => {
                tracing::info!(agent = %agent_id, %name, "agent enrolled");
                self.refresh();
                // Beside `enrollment.create`, which says who made the token: that it was used, and for whom.
                let owner = self.state.lock().unwrap().dir.owner(&agent_id).unwrap_or("-").to_string();
                self.audit(&Principal::Agent(agent_id.clone()), "agent.enroll", &agent_id, &format!("{name} owner={owner}"));
                Ok(proto::EnrollResponse { agent_id, agent_token, base_domain: self.cfg.base_domain.clone(), public_port: Some(self.cfg.url_port()) })
            }
            None => Err(err(ErrorCode::InvalidEnrollmentToken, "enrollment token is invalid, expired or already used")),
        }
    }

    /// Revokes an agent: its credential stops working, its tunnels are deleted (new requests get
    /// 404) and its live session, if any, is closed. Returns false if the agent is unknown, or if
    /// `who` may not manage it (never revealing which).
    pub fn revoke_agent(&self, who: &Principal, agent_id: &str) -> Result<bool, ErrorBody> {
        let mut st = self.state.lock().unwrap();
        if !authz::authorize(who, Action::Manage, st.agent_resource(agent_id)) {
            return Ok(false);
        }
        // Its tunnels' names are kept for its owner; a service agent's for itself, so for nobody
        // until they are released or the hold ends.
        self.hold_names(&st, st.tunnels.values().filter(|t| t.row.agent_id == agent_id).map(|t| &t.row))?;
        if !self.store.delete_agent(agent_id).map_err(internal)? {
            return Ok(false);
        }
        st.tunnels.retain(|_, t| t.row.agent_id != agent_id);
        let link = st.sessions.remove(agent_id);
        self.publish(&st);
        drop(st);
        if let Some(link) = link {
            link.close();
        }
        tracing::info!(agent = %agent_id, by = who.actor(), "agent revoked");
        self.audit(who, "agent.revoke", agent_id, "");
        self.refresh();
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) mod tests;
