//! Apps: everything a person may open, and how each tunnel looks there (docs/ROADMAP.md, "Apps").

use magicpipes_core::error::ErrorCode;
use magicpipes_core::level::Level;
use magicpipes_core::proto::{ErrorBody, Kind, PRIVATE_NAMES_PROTOCOL, PRIVATE_WEBSITES_PROTOCOL};
use serde::Serialize;

use super::{ControlPlane, State, TunnelRecord, err, internal};
use crate::authz::{Action, Principal};

/// The longest title, in characters: about what a tile shows on two lines.
pub const MAX_TITLE: usize = 40;
/// The longest description, in characters.
pub const MAX_DESCRIPTION: usize = 100;

/// TCP ports that are almost always a database, for the database icon.
const DATABASE_PORTS: [u16; 10] = [1433, 1521, 3306, 5432, 5984, 6379, 7687, 9042, 26257, 27017];

/// Which group of Apps a tunnel belongs to, for the filters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Web,
    Files,
    Terminal,
    Desktop,
    Port,
}

impl Category {
    pub const ALL: [Category; 5] = [Category::Web, Category::Desktop, Category::Terminal, Category::Files, Category::Port];

    pub fn as_str(self) -> &'static str {
        match self {
            Category::Web => "web",
            Category::Files => "files",
            Category::Terminal => "terminal",
            Category::Desktop => "desktop",
            Category::Port => "port",
        }
    }

    pub fn parse(s: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// The generic icon a tile shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    Web,
    Files,
    Terminal,
    Ssh,
    Rdp,
    Vnc,
    Tcp,
    Udp,
    Database,
}

/// How a tunnel is doing, as Apps says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppStatus {
    Ok,
    /// Its machine isn't connected.
    Offline,
    /// The machine is, but the app didn't answer it, or failed the server's check.
    AppUnreachable,
    /// A port tunnel whose public port couldn't be opened.
    PortClosed,
}

/// One tile in Apps: what someone who may open a tunnel needs, and nothing about its machine.
#[derive(Debug, Clone, Serialize)]
pub struct AppView {
    pub name: String,
    /// Its title, or its name without one.
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub kind: Kind,
    pub category: Category,
    /// What opens it in a browser, where something does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// What to run or connect to instead: an address (a port app's, while `magicpipes up` runs)
    /// or `ssh -J …`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// The port a client reaching it gives it: the usual one for its kind, or for a TCP or UDP
    /// tunnel its target's ([`usual_port`]), and 443 for a website reached only through `up`. None
    /// for a Unix socket or another website.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// `magicpipes up` can carry it: a private TCP or UDP tunnel, a desktop, an SSH tunnel or a
    /// website reached only through `up`, exactly what a connection with a connect pass is given
    /// (`data::connect`); see [`for_protocol`] for what an older client is told.
    pub reach: bool,
    /// Its full hostname, where `magicpipes up` names it, for a client of protocol 16 or more
    /// ([`for_protocol`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Its hostname, whoever asks.
    #[serde(skip)]
    pub hostname: String,
    /// A website reached only through `up` whose certificate is from one of the server's own
    /// `[[tls.authorities]]`: that authority's domain, which a computer must trust for a browser to
    /// open the website without a warning (the server offers it at `/ca/<domain>.crt`). For a client
    /// of protocol 17 or more ([`for_protocol`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    /// A terminal anyone may type into opens only from the full link its machine prints.
    pub needs_link: bool,
    pub status: AppStatus,
    /// On a machine of yours.
    pub mine: bool,
    /// Public, protected or private ([`Level::of`]).
    #[serde(rename = "visibility")]
    pub level: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    #[serde(skip)]
    pub glyph: Glyph,
}

/// A title or description as given: trimmed, `None` when empty, refused when too long or holding
/// control characters.
fn cleaned(value: Option<&str>, what: &str, max: usize) -> Result<Option<String>, ErrorBody> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else { return Ok(None) };
    if v.chars().count() > max {
        return Err(err(ErrorCode::InvalidRequest, format!("a {what} is at most {max} characters")));
    }
    if v.chars().any(char::is_control) {
        return Err(err(ErrorCode::InvalidRequest, format!("a {what} is one line of text")));
    }
    Ok(Some(v.to_string()))
}

impl ControlPlane {
    /// Every tunnel `who` may open, whoever's machine serves it, by title. Machines that were
    /// revoked or whose owner is disabled serve nothing, so theirs are left out; offline ones stay,
    /// marked.
    pub fn apps(&self, who: &Principal) -> Vec<AppView> {
        let me = match who {
            Principal::User { id, .. } => Some(id.as_str()),
            _ => None,
        };
        let terminals = self.data.ssh_ca_public().is_some();
        let st = self.state.lock().unwrap();
        let mut apps: Vec<AppView> = st
            .tunnels
            .values()
            .filter(|t| st.dir.agent_active(&t.row.agent_id) && st.may(who, Action::Connect, t))
            .map(|t| self.app(&st, t, me, terminals))
            .collect();
        drop(st);
        apps.sort_by(|a, b| a.title.to_lowercase().cmp(&b.title.to_lowercase()).then_with(|| a.name.cmp(&b.name)));
        apps
    }

    fn app(&self, st: &State, t: &TunnelRecord, me: Option<&str>, terminals: bool) -> AppView {
        let row = &t.row;
        let up_only = st.up_only(&self.cfg.base_domain, row);
        let public_url = self.public_url(row, up_only);
        let writable_shell = row.target.starts_with("shell:") && row.target.ends_with("(read-write)");
        let (category, glyph) = match row.kind {
            Kind::Http if row.target.starts_with("static:") => (Category::Files, Glyph::Files),
            Kind::Http if row.target.starts_with("shell:") => (Category::Terminal, Glyph::Terminal),
            // A terminal the machine's agent serves, which logs in over SSH (`add --ssh --web`).
            Kind::Http if row.target.starts_with("terminal:") => (Category::Terminal, Glyph::Ssh),
            // And a VNC desktop it serves (`add --vnc --web`).
            Kind::Http if row.target.starts_with("desktop:") => (Category::Desktop, Glyph::Vnc),
            Kind::Http => (Category::Web, Glyph::Web),
            Kind::Ssh => (Category::Terminal, Glyph::Ssh),
            Kind::Rdp => (Category::Desktop, Glyph::Rdp),
            Kind::Vnc => (Category::Desktop, Glyph::Vnc),
            Kind::Tcp if target_port(&row.target).is_some_and(|p| DATABASE_PORTS.contains(&p)) => (Category::Port, Glyph::Database),
            Kind::Tcp => (Category::Port, Glyph::Tcp),
            Kind::Udp => (Category::Port, Glyph::Udp),
        };
        let (url, command) = match row.kind {
            // Reached only through `up`: nothing to open in a browser, an address for its clients.
            _ if up_only => (None, Some(public_url)),
            Kind::Http if writable_shell => (None, None),
            Kind::Http => (Some(public_url), None),
            Kind::Ssh if terminals => (Some(format!("{}/terminal/{}", self.cfg.management_url(), row.name)), None),
            Kind::Ssh => (None, Some(public_url)),
            Kind::Rdp | Kind::Vnc => (Some(public_url), None),
            Kind::Tcp | Kind::Udp => (None, Some(public_url)),
        };
        let (status, port_error) = self.condition(st, t);
        let status = match status {
            "disconnected" => AppStatus::Offline,
            "error" if port_error.is_some() => AppStatus::PortClosed,
            "error" => AppStatus::AppUnreachable,
            _ => AppStatus::Ok,
        };
        let owner = st.dir.owner(&row.agent_id);
        AppView {
            name: row.name.clone(),
            title: row.title.clone().unwrap_or_else(|| row.name.clone()),
            description: row.description.clone(),
            kind: row.kind,
            category,
            url,
            command,
            port: if row.kind.is_http() && up_only { Some(443) } else { usual_port(row.kind, &row.target) },
            reach: reachable(row.kind, row.public_port) || (row.kind.is_http() && up_only),
            host: None,
            hostname: row.hostname.clone(),
            authority: if row.kind.is_http() && up_only { self.certs.authority_of(&row.hostname) } else { None },
            needs_link: writable_shell,
            status,
            mine: me.is_some() && owner == me,
            level: Level::of(row.kind, row.visibility, up_only).as_str(),
            owner_email: owner.and_then(|o| st.dir.email(o)).map(str::to_string),
            glyph,
        }
    }

    /// How a tunnel `who` manages looks in Apps, whether or not `who` may open it.
    pub fn app_preview(&self, who: &Principal, id: &str) -> Option<AppView> {
        let me = match who {
            Principal::User { id, .. } => Some(id.as_str()),
            _ => None,
        };
        let terminals = self.data.ssh_ca_public().is_some();
        let st = self.state.lock().unwrap();
        let t = st.tunnels.get(id).filter(|t| st.may(who, Action::Manage, t))?;
        Some(self.app(&st, t, me, terminals))
    }

    /// Sets how a tunnel `who` manages looks in Apps; `None` or blank clears either. `false` if
    /// there's no such tunnel `who` may manage.
    pub fn set_tunnel_appearance(&self, who: &Principal, id: &str, title: Option<&str>, description: Option<&str>) -> Result<bool, ErrorBody> {
        let title = cleaned(title, "title", MAX_TITLE)?;
        let description = cleaned(description, "description", MAX_DESCRIPTION)?;
        let mut st = self.state.lock().unwrap();
        let Some(t) = st.tunnels.get(id).filter(|t| st.may(who, Action::Manage, t)) else { return Ok(false) };
        if t.row.title == title && t.row.description == description {
            return Ok(true);
        }
        self.store.set_tunnel_appearance(id, title.as_deref(), description.as_deref()).map_err(internal)?;
        // Nothing routes by them, so there's nothing to publish.
        let t = st.tunnels.get_mut(id).expect("checked above");
        t.row.title.clone_from(&title);
        t.row.description.clone_from(&description);
        drop(st);
        let detail = format!("title={:?} description={:?}", title.as_deref().unwrap_or(""), description.as_deref().unwrap_or(""));
        self.audit(who, "tunnel.appearance", id, &detail);
        Ok(true)
    }
}

/// The Apps list as a client that says `protocol` reads it (`X-MagicPipes-Protocol`, none: 1). From
/// [`PRIVATE_NAMES_PROTOCOL`] on, each app's `host`. An older one (15c's `up`) names every app
/// `<name>.<domain>`, so an app at any other hostname (a private name) isn't offered to it. Before
/// [`PRIVATE_WEBSITES_PROTOCOL`] a website is given as websites always were, not reached (15c's `up`
/// refuses a whole list that says a website can be).
pub fn for_protocol(apps: &mut [AppView], protocol: u32, base_domain: &str) {
    for a in apps {
        if protocol < PRIVATE_WEBSITES_PROTOCOL && a.kind.is_http() {
            (a.reach, a.port, a.authority) = (false, None, None);
        }
        if protocol >= PRIVATE_NAMES_PROTOCOL {
            a.host = Some(a.hostname.clone());
        } else if a.hostname.strip_suffix(base_domain).and_then(|h| h.strip_suffix('.')) != Some(a.name.as_str()) {
            a.reach = false;
        }
    }
}

/// The port a client reaching a tunnel gives it: 22 for SSH, 3389 for RDP, 5900 for VNC, and for a
/// TCP or UDP tunnel its target's. None for a Unix socket and for websites.
pub fn usual_port(kind: Kind, target: &str) -> Option<u16> {
    match kind {
        Kind::Ssh => Some(22),
        Kind::Rdp => Some(3389),
        Kind::Vnc => Some(5900),
        Kind::Tcp | Kind::Udp => target_port(target),
        Kind::Http => None,
    }
}

/// Whether a connection with a connect pass is given the tunnel: it is in the published table's
/// `by_connect` or `by_ssh` (`ControlPlane::publish`). A TCP or UDP tunnel with a public port is
/// reached at that port instead.
pub fn reachable(kind: Kind, public_port: Option<u16>) -> bool {
    match kind {
        Kind::Tcp | Kind::Udp => public_port.is_none(),
        Kind::Ssh | Kind::Rdp | Kind::Vnc => true,
        Kind::Http => false,
    }
}

/// The port of a `host:port` target, if it has one.
fn target_port(target: &str) -> Option<u16> {
    target.rsplit_once(':')?.1.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles_are_one_short_line() {
        assert_eq!(cleaned(Some("  Grafana "), "title", MAX_TITLE).unwrap().as_deref(), Some("Grafana"));
        assert_eq!(cleaned(Some("   "), "title", MAX_TITLE).unwrap(), None);
        assert_eq!(cleaned(None, "title", MAX_TITLE).unwrap(), None);
        assert!(cleaned(Some(&"x".repeat(MAX_TITLE)), "title", MAX_TITLE).unwrap().is_some());
        assert!(cleaned(Some(&"x".repeat(MAX_TITLE + 1)), "title", MAX_TITLE).is_err());
        // Characters, not bytes.
        assert!(cleaned(Some(&"é".repeat(MAX_TITLE)), "title", MAX_TITLE).unwrap().is_some());
        assert!(cleaned(Some("two\nlines"), "title", MAX_TITLE).is_err());
        assert!(cleaned(Some("a\u{7}bell"), "description", MAX_DESCRIPTION).is_err());
    }

    #[test]
    fn database_ports_are_read_from_the_target() {
        assert_eq!(target_port("127.0.0.1:5432"), Some(5432));
        assert_eq!(target_port("db.lan:27017"), Some(27017));
        assert_eq!(target_port("[::1]:3306"), Some(3306));
        assert_eq!(target_port("unix:/run/pg.sock"), None);
        assert_eq!(Category::parse("desktop"), Some(Category::Desktop));
        assert_eq!(Category::parse("nope"), None);
    }

    /// A client of protocol 16 is told each app's hostname; an older one isn't offered an app it
    /// would give the wrong name.
    #[test]
    fn an_older_client_isnt_offered_an_app_on_a_private_name() {
        let app = |name: &str, hostname: &str| AppView {
            name: name.into(),
            title: name.into(),
            description: None,
            kind: Kind::Tcp,
            category: Category::Port,
            url: None,
            command: None,
            port: Some(5432),
            reach: true,
            host: None,
            hostname: hostname.into(),
            authority: None,
            needs_link: false,
            status: AppStatus::Ok,
            mine: true,
            level: "private",
            owner_email: None,
            glyph: Glyph::Tcp,
        };
        let list = || vec![app("db", "db.t.example.com"), app("pg", "pg.home.example"), app("x", "x.t.example.com.evil")];
        let mut new = list();
        for_protocol(&mut new, PRIVATE_NAMES_PROTOCOL, "t.example.com");
        assert!(new.iter().all(|a| a.reach && a.host.as_deref() == Some(a.hostname.as_str())));
        let json = serde_json::to_value(&new[1]).unwrap();
        assert_eq!((json["host"].as_str(), json.get("hostname")), (Some("pg.home.example"), None));
        for protocol in [1, 15] {
            let mut old = list();
            for_protocol(&mut old, protocol, "t.example.com");
            assert_eq!(old.iter().map(|a| a.reach).collect::<Vec<_>>(), [true, false, false], "{protocol}");
            assert!(old.iter().all(|a| a.host.is_none()) && serde_json::to_value(&old[0]).unwrap().get("host").is_none());
        }
    }

    /// A client of protocol 17 is offered a website reached only through `up`, at port 443; an older
    /// one is given it as websites always were.
    #[test]
    fn a_private_website_is_offered_from_protocol_17() {
        let site = AppView {
            name: "wiki".into(),
            title: "wiki".into(),
            description: None,
            kind: Kind::Http,
            category: Category::Web,
            url: None,
            command: Some("https://wiki.home.example".into()),
            port: Some(443),
            reach: true,
            host: None,
            hostname: "wiki.home.example".into(),
            authority: Some("home.example".into()),
            needs_link: false,
            status: AppStatus::Ok,
            mine: true,
            level: "private",
            owner_email: None,
            glyph: Glyph::Web,
        };
        let mut new = vec![site.clone()];
        for_protocol(&mut new, PRIVATE_WEBSITES_PROTOCOL, "t.example.com");
        assert_eq!((new[0].reach, new[0].port, new[0].host.as_deref()), (true, Some(443), Some("wiki.home.example")));
        assert_eq!(serde_json::to_value(&new[0]).unwrap()["authority"].as_str(), Some("home.example"), "the authority its certificate is from");
        assert_eq!(serde_json::to_value(&new[0]).unwrap()["visibility"].as_str(), Some("private"), "in the words people are told");
        for protocol in [1, 15, PRIVATE_NAMES_PROTOCOL] {
            let mut old = vec![site.clone()];
            for_protocol(&mut old, protocol, "t.example.com");
            assert_eq!((old[0].reach, old[0].port), (false, None), "{protocol}");
            let json = serde_json::to_value(&old[0]).unwrap();
            assert!(json.get("port").is_none() && json.get("authority").is_none(), "{json}");
        }
    }

    #[test]
    fn a_client_reaches_ports_desktops_and_ssh_at_their_usual_ports() {
        assert_eq!(usual_port(Kind::Tcp, "127.0.0.1:5432"), Some(5432));
        assert_eq!(usual_port(Kind::Udp, "127.0.0.1:53"), Some(53));
        assert_eq!(usual_port(Kind::Tcp, "unix:/run/pg.sock"), None);
        assert_eq!(usual_port(Kind::Ssh, "127.0.0.1:2222"), Some(22));
        assert_eq!((usual_port(Kind::Rdp, "x:1"), usual_port(Kind::Vnc, "x:1")), (Some(3389), Some(5900)));
        assert_eq!(usual_port(Kind::Http, "127.0.0.1:8080"), None);
        assert!(reachable(Kind::Tcp, None) && !reachable(Kind::Tcp, Some(21950)) && !reachable(Kind::Udp, Some(21951)));
        assert!(reachable(Kind::Ssh, None) && reachable(Kind::Rdp, None) && reachable(Kind::Vnc, None));
        assert!(!reachable(Kind::Http, None));
    }
}
