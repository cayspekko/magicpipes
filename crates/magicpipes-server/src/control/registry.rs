//! The tunnel registry: registering, checking and removing tunnels.

use std::sync::Arc;
use std::time::{Duration, Instant};

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::{self, CertState, ErrorBody, Kind, PRIVATE_MACHINES_PROTOCOL, PRIVATE_WEBSITES_PROTOCOL, RegisterTunnel, ServerOpen, StreamStatus, TunnelInfo, Visibility};
use magicpipes_core::mux::MuxHandle;
use magicpipes_core::{cidr, names, secret, tags, unix_now};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{CERT_ORDER_WINDOW, ControlPlane, State, TunnelRecord, err, internal};
use crate::authz::{Action, Principal};
use crate::certs::CertStatus;
use crate::config::PortRange;
use crate::store::TunnelRow;

/// A tunnel's visibility and tags.
type Access = (Visibility, Vec<String>);

/// Names a new tunnel can't take, besides those `names::validate` refuses: a page at
/// `login.<base domain>` would pass for the product's own sign-in, on the management host's site.
/// Only new tunnels are refused, so a tunnel that held one before keeps it.
const SIGN_IN_NAMES: &[&str] = &[
    "login", "log-in", "logon", "auth", "signin", "sign-in", "signon", "sign-on", "sso", "account", "accounts",
    "id", "idp", "identity", "oauth", "oidc", "saml",
];

/// What an agent may still add, change or remove this minute (`agents.max_registrations_per_minute`,
/// SEC-066): it refills evenly, up to a minute's worth, so an agent can bring all its tunnels
/// back at once and then goes at the rate.
pub(super) struct Allowance {
    left: f64,
    pub(super) at: Instant,
}

/// Past this many allowances, the ones that are full again are forgotten (a full one says the
/// same as none), so the map holds the agents that changed something in the last minute.
const ALLOWANCES_KEPT: usize = 1024;

impl State {
    /// Takes one from the agent's allowance; `false` when it has none left this minute.
    fn spend_registration(&mut self, agent_id: &str, per_minute: Option<u32>) -> bool {
        let Some(max) = per_minute.map(f64::from) else { return true };
        let now = Instant::now();
        if self.registrations.len() >= ALLOWANCES_KEPT && !self.registrations.contains_key(agent_id) {
            self.registrations.retain(|_, a| now.duration_since(a.at) < Duration::from_secs(60));
        }
        let a = self.registrations.entry(agent_id.to_string()).or_insert(Allowance { left: max, at: now });
        a.left = (a.left + now.duration_since(a.at).as_secs_f64() * max / 60.0).min(max);
        a.at = now;
        if a.left < 1.0 {
            return false;
        }
        a.left -= 1.0;
        true
    }

    /// The member whose limits across machines apply to the agent (SEC-080): its owner, unless
    /// that is an administrator (not limited, as with `max_agents_per_user`) or it has none (a
    /// service agent, which has the limits per agent only).
    fn limited_member(&self, agent_id: &str) -> Option<&str> {
        self.dir.owner(agent_id).filter(|_| self.dir.member_owned(agent_id))
    }

    /// The tunnels of every machine the member owns.
    fn tunnels_of_member<'a>(&'a self, member: &'a str) -> impl Iterator<Item = &'a TunnelRecord> {
        self.tunnels.values().filter(move |t| self.dir.owner(&t.row.agent_id) == Some(member))
    }
}

/// Where `magicpipes up` puts a tunnel on the computer of someone who may reach it: its hostname,
/// at its usual port when it has one ([`super::apps::usual_port`]), or for a website `https://` and
/// its hostname (port 443).
pub(super) fn reach_address(row: &TunnelRow) -> String {
    match super::apps::usual_port(row.kind, &row.target) {
        Some(port) => format!("{}:{port}", row.hostname),
        None if row.kind.is_http() => format!("https://{}", row.hostname),
        None => row.hostname.clone(),
    }
}

/// What a tunnel on the custom hostname `h` may be, under a registration that is `private` or not
/// (`no_allow`: it asks for no allow-list). Under a private one, what `magicpipes up` reaches: a
/// private port, SSH or desktop tunnel, with no public port, or a website only through `up`
/// ([`ControlPlane::level`] says which). Under a public one, websites only: a public port is
/// reached at the server's own address and port.
fn name_rules(req: &RegisterTunnel, h: &str, private: bool, no_allow: bool) -> Result<(), ErrorBody> {
    match (req.kind, private) {
        (Kind::Http, _) => Ok(()),
        (kind, false) => Err(err(
            ErrorCode::InvalidRequest,
            format!(
                "{h} is a public hostname, which only websites take; a {kind} tunnel takes a hostname only under one an administrator registered as private, \
                 since people reach it with `magicpipes up`"
            ),
        )),
        (kind, true) if req.remote_port.is_some() || !no_allow => Err(err(
            ErrorCode::InvalidRequest,
            format!("a {kind} tunnel on a private hostname has no public port, so --remote-port and --allow-cidr don't apply; people reach it with `magicpipes up`"),
        )),
        (_, true) => Ok(()),
    }
}

/// A private TCP or UDP tunnel's public port: none, so nothing that applies to one.
fn private_port(allow: &[String], remote_port: Option<u16>) -> Result<Option<u16>, ErrorBody> {
    if remote_port.is_some() || !allow.is_empty() {
        return Err(err(
            ErrorCode::InvalidRequest,
            "a private TCP or UDP tunnel has no public port, so --remote-port and --allow-cidr don't apply; people you share it with reach it with \
             `magicpipes up`",
        ));
    }
    Ok(None)
}

/// The protocol of the agent's connection `conn` (runs of an agent may be different versions),
/// else of its first; this build's when it has none.
fn agent_protocol(st: &State, agent_id: &str, conn: Option<u64>) -> u32 {
    st.sessions
        .get(agent_id)
        .and_then(|l| l.lanes().find(|s| Some(s.conn_id) == conn).or_else(|| l.lanes().next()))
        .map_or(proto::PROTOCOL_VERSION, |s| s.protocol)
}

impl ControlPlane {
    /// Whether a new tunnel may not take `name`: a sign-in name, or the management host's first
    /// label (`mp` for `mp.example.com`), whose tunnel at `mp.<base domain>` would pass for it.
    fn reserved_name(&self, name: &str) -> bool {
        SIGN_IN_NAMES.contains(&name) || self.cfg.management.hostname.split('.').next().is_some_and(|label| label.eq_ignore_ascii_case(name))
    }

    /// What a registration asks for, within the agent's enrollment. Without a visibility, a new
    /// tunnel gets the agent's default and an existing one keeps its settings as stored. With
    /// one, the tags asked for replace the stored ones and are checked against what the agent may
    /// publish with now, every time: ordinary tags its publisher holds (the owner's, or a service
    /// agent's own), or anyone's personal tag, to share with that person. The registration then
    /// adds the owner's personal tag, so the owner can open it. That is this function's policy,
    /// not a rule of the model: `authorize` sees only the tunnel's tags.
    ///
    /// On a private name (`private_name`) a new tunnel is private without being asked, and is
    /// refused anything else: its name is reached only through `magicpipes up`.
    fn requested_access(&self, st: &State, agent_id: &str, conn: Option<u64>, req: &RegisterTunnel, existing: Option<&TunnelRow>, private_name: bool) -> Result<Access, ErrorBody> {
        // An agent missing from the directory (it couldn't be reloaded) gets the narrowest
        // settings, never the widest.
        let (allow_public, default_private) = st.dir.agent(agent_id).map_or((false, true), |a| (a.allow_public, a.default_private));
        // `members_can_publish` applies to machines enrolled before it was turned off, too.
        let members_may_not = st.dir.member_owned(agent_id) && !self.cfg.users.members_can_publish;
        let invalid = |m: String| err(ErrorCode::InvalidRequest, m);
        let protocol = agent_protocol(st, agent_id, conn);
        let (visibility, requested) = match (req.visibility, existing) {
            (None, Some(row)) => return Ok((row.visibility, row.tags.clone())),
            // An agent from before private tunnels would wait for its readiness probe, which
            // the sign-in page answers, and fail after minutes; and public isn't what was meant.
            (None, None) if default_private && req.kind.is_http() && protocol < 3 => {
                return Err(err(
                    ErrorCode::AgentOutdated,
                    "this machine's tunnels are private by default, which this version of magicpipes doesn't support; upgrade magicpipes on it",
                ));
            }
            // The gateway and remote desktops only let people in through a tag, and a private name
            // only through `magicpipes up`.
            (None, None) if req.kind == Kind::Ssh || req.kind.is_desktop() || private_name => (Visibility::Private, Vec::new()),
            // Agents from before private ports ask for an allow-list (or anyone) with every new port,
            // which they open to the public; and an allow-list is only for a public port.
            (None, None) if req.kind.has_port() && (protocol < 6 || !req.allow.is_empty()) => (Visibility::Public, Vec::new()),
            (None, None) if default_private => (Visibility::Private, Vec::new()),
            // A newer agent says `public` when it was given --allow-any, so it was given nothing.
            (None, None) if req.kind.has_port() => {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "this would open a {} port to the whole internet. Say who may connect with --allow-cidr <network>, or use --allow-any if anyone \
                         should; or use --private, and people you share it with reach it with `magicpipes up`",
                        req.kind
                    ),
                ));
            }
            (None, None) => (Visibility::Public, Vec::new()),
            (Some(v), _) => (v, tags::normalize_list(&req.tags).map_err(invalid)?),
        };
        // Only through `magicpipes up` is stored as private with a mark of its own ([`Self::level`]),
        // and admits the same people.
        let visibility = if visibility == Visibility::ClientOnly { Visibility::Private } else { visibility };
        match visibility {
            Visibility::Public if private_name => {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    "a tunnel on a private hostname is private: people reach it only with `magicpipes up`, so leave out --public",
                ));
            }
            Visibility::Public if req.kind == Kind::Ssh => {
                return Err(err(ErrorCode::InvalidRequest, "SSH tunnels are always private. For a port anyone can reach, use --tcp"));
            }
            Visibility::Public if req.kind.is_desktop() => {
                let kind = req.kind.as_str().to_ascii_uppercase();
                return Err(err(ErrorCode::InvalidRequest, format!("{kind} tunnels are always private. For a port anyone can reach, use --tcp")));
            }
            Visibility::Public if members_may_not => {
                return Err(err(ErrorCode::PublicNotAllowed, "members' machines may only publish private tunnels on this server"));
            }
            Visibility::Public if !allow_public => {
                return Err(err(ErrorCode::PublicNotAllowed, "this machine may only publish private tunnels (its enrollment doesn't allow public ones)"));
            }
            Visibility::Public if !requested.is_empty() => {
                return Err(err(ErrorCode::InvalidRequest, "tags apply only to private tunnels"));
            }
            // An older agent can't use it, nor tell its user how people get in.
            Visibility::Private if req.kind.has_port() && protocol < 6 => {
                return Err(err(ErrorCode::AgentOutdated, "private TCP and UDP tunnels need a newer magicpipes on this machine"));
            }
            _ => {}
        }
        let mut list = self.known_tags(&requested, true)?;
        let held = st.dir.agent_tags(agent_id);
        if let Some(t) = list.iter().find(|t| !held.contains(t) && !st.dir.is_personal(t)) {
            let whose = if st.dir.owner(agent_id).is_some() { "you don't hold" } else { "this machine doesn't have" };
            return Err(err(ErrorCode::Forbidden, format!("{whose} the tag '{t}', so it can't go on this tunnel")));
        }
        if let Some(personal) = st.dir.owner(agent_id).and_then(|o| st.dir.personal_tag(o)) {
            list.push(personal.to_string());
        }
        list.sort();
        list.dedup();
        Ok((visibility, list))
    }

    /// Whether a tunnel is marked reached only through `magicpipes up` (`client_only`): any website
    /// on a private name (`private_name`), whatever was asked (`public` is refused by
    /// [`Self::requested_access`]); a website (step 15d-2), an SSH machine or a desktop (protocol
    /// 18) whose machine asked for it, under the base domain; and an existing one asked nothing. An
    /// SSH machine or a desktop on a private name is reached so without the mark
    /// ([`State::up_only`]), as before. Asked of a port, or of a website on a public hostname, it is
    /// refused with the reason. A registration never takes it away (it would open a website to
    /// sign-ins from anywhere, and a machine to the SSH gateway and the browser), and an agent
    /// older than the kind's protocol version gets none of it: it wouldn't know what it serves.
    /// An SSH machine that isn't kept to `up` needs the server's gateway (`ssh_disabled`).
    fn level(&self, protocol: u32, req: &RegisterTunnel, existing: Option<&TunnelRow>, custom: Option<&str>, private_name: bool) -> Result<bool, ErrorBody> {
        let asked = req.visibility == Some(Visibility::ClientOnly);
        if asked && req.kind.has_port() {
            return Err(err(
                ErrorCode::InvalidRequest,
                format!("a {} port can't be marked reached only through `magicpipes up`; a private one already is, since it has no public port", req.kind),
            ));
        }
        if let Some(h) = custom.filter(|_| asked && !private_name && req.kind.is_http()) {
            return Err(err(
                ErrorCode::InvalidRequest,
                format!(
                    "{h} is a public hostname: its name is in public DNS and its certificate is ordered publicly, so it can't be reached only through \
                     `magicpipes up`; use a hostname an administrator registered as private, or leave out --hostname"
                ),
            ));
        }
        let client_only = !req.kind.has_port()
            && match (req.visibility, existing) {
                // A machine there is reached so through its name, and keeps the mark it has.
                _ if private_name && req.kind.is_http() => true,
                (Some(Visibility::ClientOnly), _) => true,
                (None, Some(row)) => row.client_only,
                _ => false,
            };
        if let Some(row) = existing.filter(|r| r.client_only && !client_only) {
            let wider = if req.kind.is_http() { "let people sign in to it from anywhere" } else { "open it to the SSH gateway or a browser again" };
            return Err(err(
                ErrorCode::PublicNotAllowed,
                format!("tunnel '{}' is reached only through `magicpipes up`; to {wider}, remove it first (`magicpipes remove {}`) and add it again", row.name, row.name),
            ));
        }
        if client_only && req.kind.is_http() && protocol < PRIVATE_WEBSITES_PROTOCOL {
            return Err(err(ErrorCode::AgentOutdated, "a website reached only through `magicpipes up` needs a newer magicpipes on this machine"));
        }
        if client_only && req.kind.is_machine() && protocol < PRIVATE_MACHINES_PROTOCOL {
            let what = if req.kind == Kind::Ssh { "an SSH machine" } else { "a desktop" };
            return Err(err(ErrorCode::AgentOutdated, format!("{what} reached only through `magicpipes up` needs a newer magicpipes on this machine")));
        }
        // The gateway is how a protected SSH machine is reached. One kept to `up`, by its mark or
        // its private name, never passes through it, and can't be opened to it in place.
        if req.kind == Kind::Ssh && self.cfg.ssh.is_none() && !client_only && !private_name {
            return Err(err(
                ErrorCode::SshDisabled,
                "this server does not offer SSH (its configuration has no [ssh] gateway); a machine reached only through magicpipes up (--private) needs none",
            ));
        }
        Ok(client_only)
    }

    /// Registers a tunnel for an agent, or changes one of its own, from its connection `conn`: from
    /// then on that connection's run serves it.
    pub fn register(&self, agent_id: &str, conn: Option<u64>, req: &RegisterTunnel) -> Result<TunnelInfo, ErrorBody> {
        let who = Principal::Agent(agent_id.to_string());
        let check_path = req.check_path.as_deref().map(check_path).transpose()?;
        let target: String = req.target.chars().filter(|c| super::users::shown(*c)).take(200).collect();
        let asked = cidr::parse_list(&req.allow).map_err(|m| err(ErrorCode::InvalidCidr, m))?;
        let allow: Vec<String> = asked.iter().map(ToString::to_string).collect();
        let custom = match &req.hostname {
            None => None,
            Some(h) => Some(super::hostnames::tunnel_hostname(&self.cfg, h).map_err(|m| err(ErrorCode::InvalidRequest, m))?),
        };
        match req.kind {
            Kind::Http | Kind::Ssh | Kind::Rdp | Kind::Vnc if req.remote_port.is_some() || !allow.is_empty() => {
                return Err(err(ErrorCode::InvalidRequest, "a remote port and an allow-list apply only to TCP and UDP tunnels"));
            }
            _ => {}
        }
        // Only a public port tunnel takes a port from the range.
        let range = || {
            self.cfg.port_range().ok_or_else(|| err(ErrorCode::PortsDisabled, "this server does not offer TCP or UDP ports (its configuration has no [ports] range)"))
        };
        if let (Some(r), Some(p)) = (self.cfg.port_range(), req.remote_port)
            && !r.contains(p)
        {
            return Err(err(ErrorCode::PortUnavailable, format!("port {p} is outside this server's port range {}-{}", r.first, r.last)));
        }
        let mut st = self.state.lock().unwrap();
        let owner_tag = st.dir.owner(agent_id).and_then(|o| st.dir.personal_tag(o)).map(str::to_string);
        if let Some(h) = &custom
            && !st.may_serve(agent_id, h)
        {
            return Err(err(ErrorCode::NotFound, format!("the hostname '{h}' isn't assigned to this machine; an administrator assigns hostnames")));
        }
        // Under a private registration: what `magicpipes up` reaches, and nothing on a public
        // listener. Under a public one: websites only.
        let private_name = match &custom {
            Some(h) => {
                let private = st.registration_for(h).is_none_or(|r| r.private);
                name_rules(req, h, private, allow.is_empty())?;
                private
            }
            None => false,
        };

        let existing = match (&req.id, &req.name, &custom) {
            (Some(id), _, _) => match st.tunnels.get(id) {
                Some(t) if st.may(&who, Action::Manage, t) => Some(id.clone()),
                _ => return Err(err(ErrorCode::NotFound, "tunnel no longer exists on the server")),
            },
            (None, Some(name), _) => {
                let name = names::validate(name).map_err(|m| err(ErrorCode::InvalidName, m))?;
                match st.tunnels.values().find(|t| t.row.name == name) {
                    Some(t) if st.may(&who, Action::Manage, t) => Some(t.row.id.clone()),
                    Some(_) => return Err(err(ErrorCode::NameTaken, format!("the name '{name}' is used by another agent"))),
                    None => None,
                }
            }
            (None, None, Some(h)) => match st.tunnels.values().find(|t| &t.row.hostname == h) {
                Some(t) if st.may(&who, Action::Manage, t) => Some(t.row.id.clone()),
                Some(_) => return Err(err(ErrorCode::NameTaken, format!("'{h}' is served by another machine"))),
                None => None,
            },
            (None, None, None) => None,
        };

        if let Some(id) = existing {
            let mut row = st.tunnels[&id].row.clone();
            if let Some(h) = &custom
                && row.hostname != *h
            {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    format!("tunnel '{}' is served at {}; remove it first to move it to {h}", row.name, row.hostname),
                ));
            }
            // Changed by name or id without `--hostname`: where it is, not where the request says.
            let (at, private_name) = match &custom {
                Some(h) => (Some(h.clone()), private_name),
                None if State::elsewhere(&self.cfg.base_domain, &row) => (Some(row.hostname.clone()), st.on_private_name(&self.cfg.base_domain, &row)),
                None => (None, false),
            };
            let client_only = self.level(agent_protocol(&st, agent_id, conn), req, Some(&row), at.as_deref(), private_name)?;
            let (visibility, tags) = self.requested_access(&st, agent_id, conn, req, Some(&row), private_name)?;
            row.client_only = client_only;
            // A registration never widens a private tunnel to anyone: whoever holds a copy of the
            // machine's token could, and the people it's shared with trust its hostname as private.
            // Public to private narrows, so it stays allowed in place.
            if row.visibility == Visibility::Private && visibility == Visibility::Public {
                return Err(err(
                    ErrorCode::PublicNotAllowed,
                    made_public_how(&self.cfg, &row.name),
                ));
            }
            (row.visibility, row.tags) = (visibility, tags);
            if row.kind != req.kind {
                return Err(err(
                    ErrorCode::KindMismatch,
                    format!("tunnel '{}' is a {} tunnel; remove it first to make it {}", row.name, row.kind, req.kind),
                ));
            }
            // Another machine (`--host`) has its own host key, or certificate.
            if matches!(row.kind, Kind::Ssh | Kind::Rdp) && row.target != target && st.host_keys.remove(&id).is_some() {
                self.store.forget_ssh_host_key(&id).map_err(internal)?;
            }
            row.target = target;
            // A public port's allow-list is never widened by a registration (SEC-008): not emptied,
            // since empty means anyone, and not replaced by a list that lets in anyone the stored
            // one doesn't (`0.0.0.0/0`, two halves, a wider network). Such a list is not taken: the
            // stored one stays, and the attempt is in the audit log. Asking to open the port to
            // anyone (an empty list) with a visibility is refused, as for a new port; letting more
            // in takes removing the tunnel and adding it again. A stored list that can't be read
            // counts as one nothing widens.
            let widens = row.kind.has_port()
                && row.visibility == Visibility::Public
                && !cidr::parse_list(&row.allow).is_ok_and(|stored| cidr::narrows(&asked, &stored));
            if widens && allow.is_empty() && req.visibility.is_some() {
                return Err(err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "{} port tunnel '{}' admits only {}; to open it to anyone, remove it first (`magicpipes remove {}`) and add it again with --allow-any",
                        row.kind,
                        row.name,
                        row.allow.join(", "),
                        row.name
                    ),
                ));
            }
            if widens {
                // Refused, and written down: that costs a row each time, so it counts.
                self.spend_registration(&mut st, agent_id)?;
                let detail = format!("asked for {}; kept {}", if allow.is_empty() { "anyone".to_string() } else { allow.join(", ") }, row.allow.join(", "));
                self.audit(&who, "tunnel.allow_kept", &row.id, &detail);
            } else {
                row.allow = allow;
            }
            row.checks = req.checks.unwrap_or(row.checks);
            row.check_path = check_path.unwrap_or(row.check_path);
            row.cross_site = req.cross_site.unwrap_or(row.cross_site);
            if row.kind.has_port() {
                row.public_port = match (row.visibility, req.remote_port, row.public_port) {
                    (Visibility::Private | Visibility::ClientOnly, ..) => private_port(&row.allow, req.remote_port)?,
                    (Visibility::Public, Some(p), current) if current != Some(p) => Some(self.claim_port(&st, &who, row.kind, p)?),
                    // It has none yet: it needs one now.
                    (Visibility::Public, None, None) => {
                        self.room_for_a_port(&st, agent_id)?;
                        Some(self.allocate_port(&st, row.kind, range()?)?)
                    }
                    (Visibility::Public, _, current) => current,
                };
            }
            let settings =
                |r: &TunnelRow| (r.target.clone(), r.allow.clone(), r.public_port, r.visibility, r.tags.clone(), r.checks, r.check_path.clone(), r.cross_site, r.client_only);
            let changed = settings(&st.tunnels[&id].row) != settings(&row);
            // Registering a tunnel again as it is costs nothing and isn't counted: an agent does
            // that for every tunnel each time it connects.
            if changed {
                self.spend_registration(&mut st, agent_id)?;
            }
            let t = st.tunnels.get_mut(&id).expect("checked above");
            if changed {
                self.store.update_tunnel(&row).map_err(internal)?;
                t.row = row.clone();
                t.version += 1;
            }
            if changed {
                self.audit(&who, "tunnel.change", &row.id, &described(&row, &st.run_address(agent_id, conn)));
            }
            // A replica that registers it again after connecting takes its share from now on.
            let joined = st.serving(agent_id, conn, &id);
            if changed || joined {
                self.publish(&st);
            }
            if row.kind.is_http() {
                self.certs.ensure(&row.hostname);
            }
            let access = row.tags.iter().filter(|t| st.dir.grants_access(t)).cloned().collect();
            let replicas = st.dir.agent(agent_id).is_some_and(|a| a.replicas);
            let up_only = st.up_only(&self.cfg.base_domain, &row);
            return Ok(self.info(&row, up_only, false, owner_tag, access, replicas));
        }

        self.spend_registration(&mut st, agent_id)?;
        let owned = st.tunnels.values().filter(|t| t.row.agent_id == agent_id).count();
        if owned >= self.cfg.agents.max_tunnels_per_agent {
            return Err(err(ErrorCode::LimitReached, format!("an agent may own at most {} tunnels", self.cfg.agents.max_tunnels_per_agent)));
        }
        let member = st.limited_member(agent_id).map(str::to_string);
        let max = self.cfg.users.max_tunnels_per_user;
        if let Some(member) = &member
            && max > 0
            && st.tunnels_of_member(member).count() >= max
        {
            return Err(err(ErrorCode::LimitReached, format!("you may have at most {max} tunnels on this server across your machines; remove one you no longer use")));
        }
        let taken = |n: &str| st.tunnels.values().any(|t| t.row.name == n);
        // One rule for every kind: `--name`, else a hostname's first label when free (shop.example.com:
        // `shop`), else a made-up name. The hostname is where people find it; the name stays one per
        // server.
        let name = match &req.name {
            Some(n) => names::validate(n).map_err(|m| err(ErrorCode::InvalidName, m))?,
            None => custom
                .as_deref()
                .and_then(|h| h.split('.').next())
                .and_then(|l| names::validate(l).ok())
                .filter(|n| !taken(n) && !self.reserved_name(n))
                .into_iter()
                .chain((0..10).map(names::random))
                .find(|n| !taken(n))
                .ok_or_else(|| err(ErrorCode::Internal, "could not allocate a tunnel name"))?,
        };
        if self.reserved_name(&name) {
            return Err(err(ErrorCode::InvalidName, format!("'{name}' is reserved")));
        }
        let hostname = custom.clone().unwrap_or_else(|| self.cfg.hostname_for(&name));
        if hostname == self.cfg.management.hostname {
            return Err(err(ErrorCode::InvalidName, format!("'{name}' is reserved")));
        }
        if st.tunnels.values().any(|t| t.row.hostname == hostname) {
            return Err(err(ErrorCode::NameTaken, format!("'{hostname}' is served by another tunnel")));
        }
        // Every new hostname costs a certificate order, and the CA's limits are shared by all
        // agents (Let's Encrypt: 50 certificates per domain per week). This server's own CAs
        // have none.
        // A private name is never ordered ([`crate::certs::CertManager::ensure`]), so it takes none.
        let new_cert = req.kind.is_http() && !private_name && self.certs.orders_its_own(&hostname) && self.certs.status(&hostname) != CertStatus::Ready;
        if new_cert {
            let max = self.cfg.agents.max_new_certificates_per_day;
            let orders = st.cert_orders.entry(agent_id.to_string()).or_default();
            orders.retain(|t| t.elapsed() < CERT_ORDER_WINDOW);
            if orders.len() >= max {
                return Err(err(ErrorCode::LimitReached, format!("an agent may add at most {max} new hostnames per day; reuse a name or try later")));
            }
            let max = self.cfg.users.max_new_certificates_per_user_per_day;
            if let Some(member) = &member
                && max > 0
            {
                let orders = st.member_cert_orders.entry(member.clone()).or_default();
                orders.retain(|t| t.elapsed() < CERT_ORDER_WINDOW);
                if orders.len() >= max {
                    return Err(err(ErrorCode::LimitReached, format!("your machines may add at most {max} new hostnames per day together; reuse a name or try later")));
                }
            }
        }
        let client_only = self.level(agent_protocol(&st, agent_id, conn), req, None, custom.as_deref(), private_name)?;
        let (visibility, tags) = self.requested_access(&st, agent_id, conn, req, None, private_name)?;
        // On a private name the certificate can come from nowhere that needs the name public: no
        // order is made on demand, and a public HTTP check would never reach this server for it.
        if client_only && private_name && !self.certs.presents_privately(&hostname) {
            return Err(err(
                ErrorCode::Unsupported,
                format!(
                    "{hostname} is a private hostname, and this server has no certificate for it that needs no public check: an administrator \
                     can set up [tls.dns01] or [[tls.authorities]] for its domain, or add a certificate that covers it"
                ),
            ));
        }
        // A name removed lately is kept for whoever had it, and a private one stays private.
        self.check_holds(&st, agent_id, &name, &hostname, visibility)?;
        let public_port = match (req.kind.has_port(), visibility, req.remote_port) {
            (false, ..) => None,
            (true, Visibility::Private | Visibility::ClientOnly, _) => private_port(&allow, req.remote_port)?,
            (true, Visibility::Public, port) => {
                self.room_for_a_port(&st, agent_id)?;
                Some(match port {
                    Some(p) => self.claim_port(&st, &who, req.kind, p)?,
                    None => self.allocate_port(&st, req.kind, range()?)?,
                })
            }
        };
        let row = TunnelRow {
            id: secret::new_id("tn"),
            name,
            hostname,
            agent_id: agent_id.to_string(),
            target,
            created_at: unix_now(),
            kind: req.kind,
            public_port,
            allow,
            visibility,
            tags,
            checks: req.checks.unwrap_or(true),
            check_path: check_path.unwrap_or_else(|| "/".into()),
            // The edge rule is on unless the machine says otherwise (SEC-013).
            cross_site: req.cross_site.unwrap_or(false),
            title: None,
            description: None,
            client_only,
        };
        self.store.insert_tunnel(&row).map_err(internal)?;
        self.end_hold(&row.name);
        if new_cert {
            st.cert_orders.entry(agent_id.to_string()).or_default().push(Instant::now());
            if let Some(member) = member {
                st.member_cert_orders.retain(|_, orders| orders.iter().any(|t| t.elapsed() < CERT_ORDER_WINDOW));
                st.member_cert_orders.entry(member).or_default().push(Instant::now());
            }
        }
        st.tunnels.insert(row.id.clone(), TunnelRecord { row: row.clone(), stats: Arc::default(), version: 0 });
        st.serving(agent_id, conn, &row.id);
        self.publish(&st);
        let detail = described(&row, &st.run_address(agent_id, conn));
        let access = row.tags.iter().filter(|t| st.dir.grants_access(t)).cloned().collect();
        let replicas = st.dir.agent(agent_id).is_some_and(|a| a.replicas);
        let up_only = st.up_only(&self.cfg.base_domain, &row);
        drop(st);
        let info = self.info(&row, up_only, true, owner_tag, access, replicas);
        tracing::info!(tunnel = %row.id, url = %info.public_url, agent = %agent_id, "tunnel registered");
        self.audit(&who, "tunnel.create", &row.id, &detail);
        if row.kind.is_http() {
            self.certs.ensure(&row.hostname);
        }
        Ok(info)
    }

    /// Whether the agent may hold one more public port: within its own share, and its member's
    /// across their machines.
    fn room_for_a_port(&self, st: &State, agent_id: &str) -> Result<(), ErrorBody> {
        let max = self.cfg.agents.max_ports_per_agent;
        if st.tunnels.values().filter(|t| t.row.agent_id == agent_id && t.row.public_port.is_some()).count() >= max {
            return Err(err(ErrorCode::LimitReached, format!("an agent may hold at most {max} public ports")));
        }
        if let (Some(member), Some(max)) = (st.limited_member(agent_id), self.cfg.max_ports_per_user())
            && st.tunnels_of_member(member).filter(|t| t.row.public_port.is_some()).count() >= max
        {
            return Err(err(ErrorCode::LimitReached, format!("you may hold at most {max} public ports on this server across your machines; remove a port tunnel you no longer use")));
        }
        Ok(())
    }

    /// Counts one tunnel added, changed or refused with an audit entry against the agent's
    /// allowance for the minute.
    fn spend_registration(&self, st: &mut State, agent_id: &str) -> Result<(), ErrorBody> {
        let per_minute = self.cfg.registrations_per_minute();
        if st.spend_registration(agent_id, per_minute) {
            return Ok(());
        }
        Err(err(
            ErrorCode::RateLimited,
            format!("this machine changed its tunnels {} times within a minute; try again in a moment", per_minute.unwrap_or_default()),
        ))
    }

    /// Takes a specific public port: free among this kind's tunnels and bindable on this host. The
    /// refusal names the tunnel holding it only to `who` if `who` manages it: another agent's
    /// tunnel names are not this one's to learn.
    fn claim_port(&self, st: &State, who: &Principal, kind: Kind, port: u16) -> Result<u16, ErrorBody> {
        if let Some(t) = st.tunnels.values().find(|t| t.row.kind == kind && t.row.public_port == Some(port)) {
            let message = if st.may(who, Action::Manage, t) {
                format!("{kind} port {port} is used by your tunnel '{}'", t.row.name)
            } else {
                format!("{kind} port {port} is taken; ask for another, or leave the port out to get a free one")
            };
            return Err(err(ErrorCode::PortUnavailable, message));
        }
        self.data
            .bind_port(kind, port)
            .map_err(|e| err(ErrorCode::PortUnavailable, format!("cannot open {kind} port {port} on the server: {e}")))?;
        Ok(port)
    }

    /// Picks a free port from the range, starting at a random point.
    fn allocate_port(&self, st: &State, kind: Kind, range: PortRange) -> Result<u16, ErrorBody> {
        let start = secret::random_u64() as usize % range.len();
        let taken = |p: u16| st.tunnels.values().any(|t| t.row.kind == kind && t.row.public_port == Some(p));
        (0..range.len())
            .map(|i| range.first + ((start + i) % range.len()) as u16)
            .filter(|p| !taken(*p))
            // Skips ports another program on the server holds.
            .find(|p| self.data.bind_port(kind, *p).is_ok())
            .ok_or_else(|| err(ErrorCode::LimitReached, format!("no free {kind} port left in {}-{}", range.first, range.last)))
    }

    /// What people are shown as the tunnel's address. One reached only through `magicpipes up`
    /// (`up_only`, [`State::up_only`]) is where `up` puts it, whatever its kind.
    pub(super) fn public_url(&self, row: &TunnelRow, up_only: bool) -> String {
        match (row.kind, row.public_port) {
            _ if up_only => reach_address(row),
            (Kind::Ssh, _) => match self.cfg.ssh_address() {
                Some(gateway) => format!("ssh -J {gateway} {}", row.name),
                None => row.name.clone(),
            },
            // Where `magicpipes up` puts it on the computer of someone it's shared with.
            (Kind::Tcp | Kind::Udp, None) => reach_address(row),
            (Kind::Rdp | Kind::Vnc, _) => format!("{}/desktop/{}", self.cfg.management_url(), row.name),
            (Kind::Http, _) => self.cfg.public_url(&row.hostname),
            (kind, Some(port)) => self.cfg.port_url(kind, port),
        }
    }

    fn info(&self, row: &TunnelRow, up_only: bool, created: bool, owner_tag: Option<String>, access: Vec<String>, replicas: bool) -> TunnelInfo {
        let authority = if row.kind.is_http() { self.certs.authority_of(&row.hostname) } else { None };
        TunnelInfo {
            authority_ca: authority.as_deref().and_then(|d| self.certs.authority_pem(d)),
            authority,
            id: row.id.clone(),
            name: row.name.clone(),
            hostname: row.hostname.clone(),
            public_url: self.public_url(row, up_only),
            created,
            kind: row.kind,
            public_port: row.public_port,
            // Only to an agent that knows the word: [`Self::level`] refuses older ones.
            // The word for a website reached only through `up`, however it came to be, and for a
            // machine marked so (protocol 18, which its agent then speaks: `level`). A machine on a
            // private name is answered `private`, as agents at 16 and 17 read it.
            visibility: Some(if up_only && (row.kind.is_http() || row.client_only) { Visibility::ClientOnly } else { row.visibility }),
            tags: row.tags.clone(),
            access,
            owner_tag,
            replicas,
        }
    }

    /// Readiness check for a port tunnel owned by `agent_id`: opens a data stream to the agent,
    /// as a client connection would, and reports whether the agent reached the local service. With
    /// `conn`, the run that asked is the one checked, whatever other runs serve the tunnel.
    pub async fn check(&self, agent_id: &str, conn: Option<u64>, id: &str) -> Result<(), ErrorBody> {
        let who = Principal::Agent(agent_id.to_string());
        let (header, session) = {
            let st = self.state.lock().unwrap();
            let t = st.tunnels.get(id).filter(|t| st.may(&who, Action::Manage, t)).ok_or_else(|| err(ErrorCode::NotFound, "unknown tunnel"))?;
            let tunnel_id = t.row.id.clone();
            let header = match t.row.kind {
                Kind::Udp => ServerOpen::Datagram { tunnel_id, peer: None },
                _ => ServerOpen::Data { tunnel_id, peer: None },
            };
            let session = st.sessions.get(agent_id).and_then(|l| conn.and_then(|c| l.handle_of_run(c)).or_else(|| l.handle_for(id)));
            (header, session.ok_or_else(|| err(ErrorCode::AgentUnavailable, "agent is not connected"))?)
        };
        let unavailable = |_| err(ErrorCode::AgentUnavailable, "could not open a stream to the agent");
        let mut stream = session.open(Duration::from_secs(10)).await.map_err(unavailable)?;
        let status = async {
            proto::write_frame(&mut stream, &header).await?;
            stream.read_u8().await
        };
        let status = tokio::time::timeout(Duration::from_secs(15), status).await;
        let status = status.ok().and_then(Result::ok).and_then(StreamStatus::from_byte);
        // The agent asking is the tunnel's own: it hears what it said.
        let why = match status {
            Some(StreamStatus::LocalUnreachable) => proto::read_unreachable(&mut stream).await,
            _ => None,
        };
        let _ = stream.shutdown().await;
        match status {
            Some(StreamStatus::Ok) => Ok(()),
            Some(StreamStatus::LocalUnreachable) => Err(err(
                ErrorCode::LocalUnreachable,
                match why {
                    Some(why) => format!("the agent could not connect to the local service: {}", super::checks::reason_words(&why)),
                    None => "the agent could not connect to the local service".to_string(),
                },
            )),
            Some(StreamStatus::UnknownTunnel) => Err(err(ErrorCode::NotFound, "the agent does not serve this tunnel")),
            Some(StreamStatus::Unsupported) => Err(err(ErrorCode::AgentOutdated, "the agent is too old for this check; update magicpipes")),
            None => Err(err(ErrorCode::AgentUnavailable, "the agent did not answer the check")),
        }
    }

    /// Removes a tunnel on behalf of its owning agent, from its connection `conn`.
    pub fn unregister(&self, agent_id: &str, conn: Option<u64>, id: &str) -> Result<(), ErrorBody> {
        let who = Principal::Agent(agent_id.to_string());
        let mut st = self.state.lock().unwrap();
        let row = match st.tunnels.get(id) {
            Some(t) if st.may(&who, Action::Manage, t) => t.row.clone(),
            _ => return Ok(()), // idempotent; never reveal other agents' tunnels
        };
        // A removal is counted, so adding and removing in a loop runs out, but never refused:
        // taking a tunnel down must always work.
        st.spend_registration(agent_id, self.cfg.registrations_per_minute());
        self.hold_names(&st, [&row])?;
        self.store.delete_tunnel(id).map_err(internal)?;
        st.tunnels.remove(id);
        self.publish(&st);
        let detail = described(&row, &st.run_address(agent_id, conn));
        // The agent's other runs stop serving it too.
        let others: Vec<_> = st.sessions.get(agent_id).filter(|l| l.runs.len() > 1).map(|l| l.handles()).unwrap_or_default();
        drop(st);
        for handle in others {
            tell_removed(handle, id.to_string());
        }
        tracing::info!(tunnel = %id, agent = %agent_id, "tunnel removed by agent");
        self.audit(&who, "tunnel.remove", id, &detail);
        Ok(())
    }

    /// Removes a tunnel on behalf of an administrator and notifies the agent if connected.
    /// Returns false if the tunnel is unknown or `who` may not manage it.
    pub fn delete_tunnel(&self, who: &Principal, id: &str) -> Result<bool, ErrorBody> {
        let mut st = self.state.lock().unwrap();
        let Some(t) = st.tunnels.get(id).filter(|t| st.may(who, Action::Manage, t)) else { return Ok(false) };
        let agent_id = t.row.agent_id.clone();
        self.hold_names(&st, [&t.row])?;
        self.store.delete_tunnel(id).map_err(internal)?;
        st.tunnels.remove(id);
        self.publish(&st);
        let runs = st.sessions.get(&agent_id).map(|l| l.handles()).unwrap_or_default();
        drop(st);
        tracing::info!(tunnel = %id, "tunnel deleted by administrator");
        self.audit(who, "tunnel.delete", id, "");
        for handle in runs {
            tell_removed(handle, id.to_string());
        }
        Ok(true)
    }

    /// Certificate readiness for an HTTP tunnel's hostname owned by `agent_id`. Waiting can start
    /// an order, and only HTTP registrations count toward the agent's daily limit, so a port
    /// tunnel's hostname never gets here.
    pub async fn cert_status(&self, agent_id: &str, hostname: &str, wait: Duration) -> Result<CertState, ErrorBody> {
        let who = Principal::Agent(agent_id.to_string());
        let owned = {
            let st = self.state.lock().unwrap();
            st.tunnels.values().any(|t| t.row.kind.is_http() && t.row.hostname == hostname && st.may(&who, Action::Manage, t))
        };
        if !owned {
            return Err(err(ErrorCode::NotFound, "unknown tunnel hostname"));
        }
        Ok(match self.certs.wait(hostname, wait.min(Duration::from_secs(300))).await {
            CertStatus::Ready => CertState::Ready,
            CertStatus::Pending => CertState::Pending,
            CertStatus::Failed(message) => CertState::Failed { message },
        })
    }
}

/// A tunnel as the audit log describes it: its name, where it is reached, who may reach it, and the
/// address of the agent's connection that asked.
/// What to do instead of turning a private tunnel public in place (SEC-003): its name stays
/// private while it is held (SEC-007), so removing it and adding it again takes an administrator
/// too, unless the server keeps no names.
fn made_public_how(cfg: &crate::config::Config, name: &str) -> String {
    match cfg.agents.name_hold_days {
        0 => format!("tunnel '{name}' is private; to make it public, remove it first (`magicpipes remove {name}`) and add it again"),
        days => format!(
            "tunnel '{name}' is private, and its name stays private for {days} days after it is removed; to publish the same application to anyone, add it under another name, or remove it (`magicpipes remove {name}`), ask an administrator to release the name and add it again"
        ),
    }
}

fn described(row: &TunnelRow, from: &str) -> String {
    let at = match row.public_port {
        Some(port) => format!("{} port {port}", row.kind),
        None if row.kind.is_http() => row.hostname.clone(),
        None => row.kind.to_string(),
    };
    let who = match row.visibility {
        Visibility::Public if row.allow.is_empty() => "public".to_string(),
        Visibility::Public => format!("public to {}", row.allow.join(",")),
        Visibility::Private | Visibility::ClientOnly if row.cross_site => format!("private tags={} cross-site allowed", row.tags.join(",")),
        Visibility::Private | Visibility::ClientOnly => format!("private tags={}", row.tags.join(",")),
    };
    let who = if row.client_only { format!("{who} only through magicpipes up") } else { who };
    format!("{} {at} {who} from {from}", row.name)
}

/// The path a check requests: it goes into a request line as it is, so an absolute path of
/// printable characters without spaces, and not too long.
fn check_path(p: &str) -> Result<String, ErrorBody> {
    let ok = p.starts_with('/') && p.len() <= 200 && p.bytes().all(|b| b.is_ascii_graphic());
    if ok { Ok(p.to_string()) } else { Err(err(ErrorCode::InvalidRequest, "the probe path must start with / and have no spaces, at most 200 characters")) }
}

/// Tells a connected agent that an administrator removed one of its tunnels.
pub(super) fn tell_removed(handle: MuxHandle, tunnel_id: String) {
    tokio::spawn(async move {
        if let Ok(mut s) = handle.open(Duration::from_secs(5)).await {
            let _ = proto::write_frame(&mut s, &ServerOpen::TunnelRemoved { tunnel_id }).await;
            let _ = s.shutdown().await;
        }
    });
}

/// The answer to "may this user into the private tunnel at this host?".
pub enum TunnelSignIn {
    /// Where to send the browser: the tunnel's callback page, with the one-time code in the
    /// fragment.
    Allowed { callback: String },
    Denied,
    NotFound,
}

impl ControlPlane {
    /// For `/auth/tunnel`: whether `who` may connect to the private tunnel at `host`, and if so a
    /// sign-in code bound to the browser's `state` nonce. Only hostnames of published private
    /// tunnels are accepted, so this never redirects anywhere else.
    pub fn tunnel_sign_in(&self, who: &Principal, host: &str, state: &str) -> TunnelSignIn {
        let host = host.trim().to_ascii_lowercase();
        let Principal::User { id, .. } = who else { return TunnelSignIn::Denied };
        let (allowed, valid_after, tunnel_id) = {
            let st = self.state.lock().unwrap();
            // One reached only through `magicpipes up` has no sign-in: as a name nobody has.
            let found = st.tunnels.values().find(|t| {
                t.row.hostname == host
                    && t.row.kind.is_http()
                    && t.row.visibility == Visibility::Private
                    && !st.up_only(&self.cfg.base_domain, &t.row)
                    && st.dir.agent_active(&t.row.agent_id)
            });
            match found {
                None => return TunnelSignIn::NotFound,
                Some(t) => (st.may(who, Action::Connect, t), st.dir.sessions_valid_after(id), t.row.id.clone()),
            }
        };
        // Someone the directory doesn't know (yet) gets nothing.
        let Some(valid_after) = valid_after else { return TunnelSignIn::Denied };
        if !allowed {
            self.audit(who, "tunnel.denied", &host, "");
            return TunnelSignIn::Denied;
        }
        self.audit(who, "tunnel.sign_in", &host, "");
        // For this tunnel, not the next to hold the name (SEC-027).
        let code = self.data.signer().code_after(id, &crate::tunnel_auth::tunnel_scope(&host, &tunnel_id), state, valid_after);
        let enc = |s: &str| s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect::<String>();
        TunnelSignIn::Allowed { callback: format!("{}{}#code={}", self.cfg.public_url(&host), crate::tunnel_auth::CALLBACK_PATH, enc(&code)) }
    }
}
