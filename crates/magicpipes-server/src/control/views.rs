//! What the management API and UI show. Every list is filtered by [`authz::authorize`].

use std::collections::HashMap;

use magicpipes_core::level::Level;
use magicpipes_core::proto::{Kind, Visibility};
use magicpipes_core::rfc3339;
use serde::Serialize;

use super::{ControlPlane, OrLog, State, TunnelRecord};
use crate::authz::{self, Action, Principal, Resource};
use crate::certs::CertStatus;
use crate::data::Outcome;

#[derive(Debug, Clone, Serialize)]
pub struct TunnelView {
    pub id: String,
    pub name: String,
    /// What Apps calls it in place of its name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The line under its title in Apps.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub hostname: String,
    pub public_url: String,
    /// Reached only through `magicpipes up` (a private name's, or a website's at that level): no
    /// browser terminal or desktop, and nothing to check from outside. In the JSON only when true,
    /// as `add --json` says it.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub up_only: bool,
    pub kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_port: Option<u16>,
    /// Port tunnels: allowed client networks; empty = anyone.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    pub target: String,
    pub agent_id: String,
    /// As stored: `private` covers protected and private ([`Self::level`]).
    #[serde(skip)]
    pub visibility: Visibility,
    /// Public, protected or private (decision 11, [`Level::of`]), as `"visibility"` in the JSON.
    #[serde(rename = "visibility")]
    pub level: &'static str,
    /// Its tags, the owner's personal tag included.
    pub tags: Vec<String>,
    /// Private tunnels: the tags that let people in (those that grant access); empty = nobody.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<String>,
    /// `connected`, `disconnected` (agent offline) or `error` (local application unreachable,
    /// too slow or failing its check, or the tunnel's port could not be opened).
    pub status: &'static str,
    /// Port tunnels: why the public port is not open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_error: Option<String>,
    /// SSH tunnels: the host key kept for the machine, once a browser terminal has seen one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_host_key: Option<String>,
    /// RDP tunnels: the SHA-256 of the machine's certificate key, kept once a browser desktop has
    /// seen it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rdp_certificate: Option<String>,
    /// `ready`, `pending` or `failed`; `none` for port tunnels.
    pub tls: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_error: Option<String>,
    /// The `[[tls.authorities]]` domain whose CA issues its certificate, if one does: devices
    /// must trust that CA.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    pub created_at: String,
    pub requests: u64,
    pub upstream_errors: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_request_at: Option<String>,
    /// Does the server check its app on its own? Off with `add --no-check`.
    pub checks: bool,
    /// HTTP tunnels: the path those checks request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check_path: Option<String>,
    /// Private HTTP tunnels: pages of other origins may send it unsafe requests and WebSockets as
    /// the visitor (`add --allow-cross-site`). Said only when true.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cross_site: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentView {
    pub id: String,
    pub name: String,
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connected_at: Option<String>,
    /// The connected agent's protocol version (1 for agents that predate the handshake).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u32>,
    /// The connected agent's release, from protocol 12.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Its user lets the server ask it to upgrade itself (protocol 12).
    pub remote_upgrade: bool,
    /// How many connections the agent holds now (0 while it's offline).
    pub connections: usize,
    /// Several runs of it may serve at once (replicas); otherwise one replaces another.
    pub replicas: bool,
    /// Runs of it connected now: more than one only with replicas.
    pub runs: usize,
    /// Where each run connects from, oldest first.
    #[serde(skip)]
    pub remote_addrs: Vec<String>,
    /// The user the agent belongs to; absent for a service agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    /// The tags it publishes with: its owner's for a personal agent, its own for a service agent.
    pub tags: Vec<String>,
    /// May its tunnels be public?
    pub allow_public: bool,
    /// Are its tunnels private unless asked otherwise?
    pub default_private: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
    pub tunnels: usize,
    pub created_at: String,
    /// `connected_at` and `last_seen_at` as Unix time, for pages.
    #[serde(skip)]
    pub connected_since: Option<i64>,
    #[serde(skip)]
    pub last_seen: Option<i64>,
}

/// A tunnel shared with someone who doesn't manage it: no target, agent or statistics.
#[derive(Debug, Clone, Serialize)]
pub struct SharedTunnelView {
    pub name: String,
    pub public_url: String,
    /// As [`TunnelView::up_only`].
    #[serde(skip)]
    pub up_only: bool,
    pub kind: Kind,
    /// As [`TunnelView::level`].
    #[serde(rename = "visibility")]
    pub level: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusView {
    pub version: &'static str,
    pub base_domain: String,
    pub management_hostname: String,
    pub started_at: String,
    pub tunnels: usize,
    pub agents_connected: usize,
}

/// See [`ControlPlane::private_reach`].
#[derive(Debug, Default)]
pub struct PrivateReach {
    pub by_tag: HashMap<String, usize>,
    pub by_agent: HashMap<String, HashMap<String, usize>>,
}

impl ControlPlane {
    /// How a tunnel is doing: `connected`, `disconnected` or `error`, and why its public port
    /// couldn't be opened, if that's the error.
    pub(super) fn condition(&self, st: &State, t: &TunnelRecord) -> (&'static str, Option<String>) {
        let connected = st.sessions.get(&t.row.agent_id).is_some_and(|l| !l.is_closed());
        let port_error = t.row.public_port.and_then(|p| self.data.bind_error(t.row.kind, p));
        // Taken while holding `state`; nothing takes `checks` and then `state`.
        let check_failed = self.checks.lock().unwrap().get(&t.row.id).is_some_and(|c| c.outcome == super::checks::Outcome::Failed);
        let status = match (connected, t.stats.last_outcome()) {
            _ if port_error.is_some() => "error",
            (false, _) => "disconnected",
            (true, Outcome::LocalUnreachable | Outcome::TimedOut) => "error",
            _ if check_failed => "error",
            (true, _) => "connected",
        };
        (status, port_error)
    }

    fn view(&self, st: &State, t: &TunnelRecord) -> TunnelView {
        let (status, port_error) = self.condition(st, t);
        let cert = if t.row.kind.is_http() { Some(self.certs.status(&t.row.hostname)) } else { None };
        let last = t.stats.last_request_at.load(std::sync::atomic::Ordering::Relaxed);
        TunnelView {
            id: t.row.id.clone(),
            name: t.row.name.clone(),
            title: t.row.title.clone(),
            description: t.row.description.clone(),
            hostname: t.row.hostname.clone(),
            public_url: self.public_url(&t.row, st.up_only(&self.cfg.base_domain, &t.row)),
            up_only: st.up_only(&self.cfg.base_domain, &t.row),
            kind: t.row.kind,
            public_port: t.row.public_port,
            allow: t.row.allow.clone(),
            target: t.row.target.clone(),
            agent_id: t.row.agent_id.clone(),
            visibility: t.row.visibility,
            level: Level::of(t.row.kind, t.row.visibility, st.up_only(&self.cfg.base_domain, &t.row)).as_str(),
            tags: t.row.tags.clone(),
            access: if t.row.visibility == Visibility::Private { st.tunnel_authz(t).access } else { Vec::new() },
            status,
            port_error,
            ssh_host_key: st.host_keys.get(&t.row.id).filter(|_| t.row.kind == Kind::Ssh).cloned(),
            rdp_certificate: st.host_keys.get(&t.row.id).filter(|_| t.row.kind == Kind::Rdp).cloned(),
            tls: cert.as_ref().map_or("none", CertStatus::label),
            tls_error: match cert {
                Some(CertStatus::Failed(m)) => Some(m),
                _ => None,
            },
            authority: if t.row.kind.is_http() { self.certs.authority_of(&t.row.hostname) } else { None },
            created_at: rfc3339(t.row.created_at),
            requests: t.stats.requests.load(std::sync::atomic::Ordering::Relaxed),
            upstream_errors: t.stats.upstream_errors.load(std::sync::atomic::Ordering::Relaxed),
            last_request_at: (last > 0).then(|| rfc3339(last)),
            checks: t.row.checks,
            check_path: t.row.kind.is_http().then(|| t.row.check_path.clone()),
            cross_site: t.row.kind.is_http() && t.row.cross_site,
        }
    }

    /// The tunnels `who` manages.
    pub fn tunnels(&self, who: &Principal) -> Vec<TunnelView> {
        let st = self.state.lock().unwrap();
        let mut v: Vec<_> = st.tunnels.values().filter(|t| st.may(who, Action::Manage, t)).map(|t| self.view(&st, t)).collect();
        v.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.name.cmp(&b.name)));
        v
    }

    /// Tunnels `who` can reach but doesn't manage: shared with one of their tags, or public.
    pub fn shared(&self, who: &Principal) -> Vec<SharedTunnelView> {
        let st = self.state.lock().unwrap();
        let mut v: Vec<SharedTunnelView> = st
            .tunnels
            .values()
            .filter(|t| st.dir.agent_active(&t.row.agent_id) && !st.may(who, Action::Manage, t) && st.may(who, Action::Discover, t))
            .map(|t| SharedTunnelView {
                name: t.row.name.clone(),
                public_url: self.public_url(&t.row, st.up_only(&self.cfg.base_domain, &t.row)),
                up_only: st.up_only(&self.cfg.base_domain, &t.row),
                kind: t.row.kind,
                level: Level::of(t.row.kind, t.row.visibility, st.up_only(&self.cfg.base_domain, &t.row)).as_str(),
                owner_email: st.dir.owner(&t.row.agent_id).and_then(|o| st.dir.email(o)).map(str::to_string),
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }

    pub fn tunnel(&self, who: &Principal, id_or_name: &str) -> Option<TunnelView> {
        let st = self.state.lock().unwrap();
        st.tunnels
            .values()
            .find(|t| t.row.id == id_or_name || t.row.name == id_or_name)
            .filter(|t| st.may(who, Action::Manage, t))
            .map(|t| self.view(&st, t))
    }

    /// The agents `who` manages.
    pub fn agents(&self, who: &Principal) -> Vec<AgentView> {
        let rows = self.store.agents().or_log().unwrap_or_default();
        let st = self.state.lock().unwrap();
        rows.into_iter()
            .filter(|a| authz::authorize(who, Action::Manage, st.agent_resource(&a.id)))
            .map(|a| {
                let link = st.sessions.get(&a.id);
                let s = link.map(|l| l.first());
                // The newest run says what the machine runs now.
                let newest = link.and_then(|l| l.runs.last()).and_then(|r| r.lanes.first());
                AgentView {
                    version: newest.and_then(|s| s.version.clone()),
                    remote_upgrade: newest.is_some_and(|s| s.remote_upgrade),
                    connected: s.is_some(),
                    connections: link.map_or(0, |l| l.lanes().count()),
                    replicas: a.replicas,
                    runs: link.map_or(0, |l| l.runs.len()),
                    remote_addrs: link.map(|l| l.runs.iter().filter_map(|r| r.lanes.first()).map(|s| s.remote.to_string()).collect()).unwrap_or_default(),
                    remote_addr: s.map(|s| s.remote.to_string()),
                    connected_at: s.map(|s| rfc3339(s.connected_at)),
                    protocol: s.map(|s| s.protocol),
                    owner_email: a.owner_user_id.as_deref().and_then(|u| st.dir.email(u)).map(str::to_string),
                    tags: st.dir.agent_tags(&a.id),
                    allow_public: a.allow_public,
                    default_private: a.default_private,
                    owner_user_id: a.owner_user_id,
                    last_seen_at: a.last_seen_at.map(rfc3339),
                    connected_since: s.map(|s| s.connected_at),
                    last_seen: a.last_seen_at,
                    tunnels: st.tunnels.values().filter(|t| t.row.agent_id == a.id).count(),
                    created_at: rfc3339(a.created_at),
                    id: a.id,
                    name: a.name,
                }
            })
            .collect()
    }

    /// How many private tunnels `who` manages admit people through each tag, over all of them
    /// and per agent: what removing a tag would close.
    pub fn private_reach(&self, who: &Principal) -> PrivateReach {
        let st = self.state.lock().unwrap();
        let mut reach = PrivateReach::default();
        for t in st.tunnels.values().filter(|t| t.row.visibility == Visibility::Private && st.may(who, Action::Manage, t)) {
            for tag in st.tunnel_authz(t).access {
                *reach.by_agent.entry(t.row.agent_id.clone()).or_default().entry(tag.clone()).or_default() += 1;
                *reach.by_tag.entry(tag).or_default() += 1;
            }
        }
        reach
    }

    /// Whose each personal tag is, for display: `you` for `who`'s own, and for administrators
    /// everyone's email. Other personal tags are shown as they are.
    pub fn people(&self, who: &Principal) -> HashMap<String, String> {
        let st = self.state.lock().unwrap();
        let mut map: HashMap<String, String> = HashMap::new();
        if who.is_admin() {
            map.extend(st.dir.personal_tags().map(|(tag, email)| (tag.to_string(), email.to_string())));
        }
        if let Principal::User { id, .. } = who
            && let Some(tag) = st.dir.personal_tag(id)
        {
            map.insert(tag.to_string(), "you".into());
        }
        map
    }

    pub fn agent_name(&self, who: &Principal, agent_id: &str) -> Option<String> {
        let st = self.state.lock().unwrap();
        if !authz::authorize(who, Action::Discover, st.agent_resource(agent_id)) {
            return None;
        }
        st.dir.agent(agent_id).map(|a| a.name.clone())
    }

    pub fn status(&self, who: &Principal) -> Option<StatusView> {
        if !authz::authorize(who, Action::Discover, Resource::Org) {
            return None;
        }
        let st = self.state.lock().unwrap();
        Some(StatusView {
            version: magicpipes_core::VERSION,
            base_domain: self.cfg.base_domain.clone(),
            management_hostname: self.cfg.management.hostname.clone(),
            started_at: rfc3339(self.started_at),
            tunnels: st.tunnels.len(),
            agents_connected: st.sessions.len(),
        })
    }
}
