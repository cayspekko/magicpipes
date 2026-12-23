//! Carrying an `up` to a new agent taking over (`takeover`, Unix): the listeners and the helper's
//! socket go as descriptors, the rest as one line ([`Carried`]).

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use magicpipes_core::error::ErrorCode;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::{Entry, OPEN_FILES, Reach, Running, Slot, Start, let_go, link_for, spawn_serving};
use crate::connect;
use crate::ipc::ErrorInfo;
use crate::platform::access;
use crate::up::helper::Helper;
use crate::up::rules::Protocol;
use crate::up::{App, Listener, list};

/// How long a new agent that took over waits for the command to attach to it again.
const REJOIN_WITHIN: Duration = Duration::from_secs(10);
/// The most a carried state may be, on the take-over channel.
pub const MAX_CARRIED: usize = 1 << 20;
/// How the listeners (`up-0`, `up-1`…, and a private website's port 80 as `up-0-80`) and the
/// helper's socket (`up-helper`) are named when handed to a new agent.
pub const FD_PREFIX: &str = "up-";
const FD_HELPER: &str = "helper";
/// After an app's number, its port-80 listener's.
const FD_PLAIN: &str = "-80";

/// Another descriptor for a listener, kept while it's open to hand to a new agent taking over.
pub type Handed = OwnedFd;

impl Listener {
    /// From a socket the helper opened, or the agent before this one handed on.
    pub(in crate::up) fn from_fd(fd: OwnedFd, protocol: Protocol) -> std::io::Result<Self> {
        Ok(match protocol {
            Protocol::Tcp => Listener::Tcp(access::tcp_listener_from(fd)?),
            Protocol::Udp => Listener::Udp(access::udp_socket_from(fd)?),
        })
    }

    /// Another descriptor for it, to hand to a new agent taking over.
    pub(in crate::up) fn handed(&self) -> Option<Handed> {
        match self {
            Listener::Tcp(l) => l.as_fd().try_clone_to_owned(),
            Listener::Udp(u) => u.as_fd().try_clone_to_owned(),
        }
        .ok()
    }
}

impl Reach {
    /// What the old agent's drain waits for after handing `up` on: the connections still open
    /// through it, and one more until the attached command has been told it moved (within
    /// [`WRITE_WITHIN`], so a command that doesn't read holds nothing up for longer).
    pub fn draining(&self) -> usize {
        self.draining.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map_or(0, |(open, told)| {
            connect::MAX_OPEN.saturating_sub(open.available_permits()) + usize::from(!told.is_cancelled())
        })
    }

    /// Takes over the `up` the agent before this one carried (`takeover`): its listeners and
    /// helper, from descriptors handed over, and the rest from `carried`. Waits for the command to
    /// attach again if one was attached, and goes down if it doesn't.
    pub async fn restore(self: &Arc<Self>, carried: &[u8], handed: Vec<(String, OwnedFd)>, shutdown: CancellationToken) -> Result<(), ErrorInfo> {
        // Whatever isn't used is closed, so a helper is never left held open.
        let mut handed: std::collections::HashMap<String, OwnedFd> = handed.into_iter().collect();
        let c: Carried = serde_json::from_slice(carried).map_err(|e| ErrorInfo::new(ErrorCode::AgentProtocol, format!("what the agent before carried: {e}")))?;
        let fds: Vec<Option<OwnedFd>> = (0..c.apps.len()).map(|i| handed.remove(&i.to_string())).collect();
        let plain_fds: Vec<Option<OwnedFd>> = (0..c.apps.len()).map(|i| handed.remove(&format!("{i}{FD_PLAIN}"))).collect();
        let helper_fd = handed.remove(FD_HELPER);
        drop(handed);
        let link = link_for(Some(c.server.clone()), c.ca_pem.clone(), c.api_token.clone()).await?;
        link.adopt_pass(c.pass.clone(), c.token_refused);
        let helper = match (c.admin, helper_fd) {
            (true, Some(fd)) => Some(Helper::adopt(fd).await?),
            (true, None) => return Err(ErrorInfo::new(ErrorCode::AgentProtocol, "the helper's socket wasn't handed over")),
            (false, _) => None,
        };
        let mut entries = Vec::with_capacity(c.apps.len());
        let mut listeners = Vec::with_capacity(c.apps.len());
        for ((mut app, fd), plain_fd) in c.apps.into_iter().zip(fds).zip(plain_fds).take(crate::up::rules::MAX_APPS) {
            let listener = fd.ok_or_else(|| ErrorInfo::new(ErrorCode::AgentProtocol, "a listener wasn't handed over")).and_then(|fd| {
                Listener::from_fd(fd, app.protocol).map_err(|e| ErrorInfo::new(ErrorCode::AgentProtocol, e.to_string()))
            });
            let listener = match listener {
                Ok(l) => l,
                Err(e) => {
                    if let Some(h) = &helper {
                        let_go(h).await;
                    }
                    return Err(e);
                }
            };
            // A website's port 80, if it was handed too; without it, it opens at https:// only.
            let plain = plain_fd.and_then(|fd| Listener::from_fd(fd, Protocol::Tcp).ok()).filter(|_| app.plain.is_some());
            if plain.is_none() {
                app.plain = None;
            }
            let plain_handed = plain.as_ref().and_then(Listener::handed);
            entries.push(Entry { handed: listener.handed(), plain_handed, app, stop: CancellationToken::new() });
            listeners.push((listener, plain));
        }
        crate::platform::raise_open_files(OPEN_FILES);
        // From an agent before private names, its one domain. A helper it started was given only
        // that one, so names under any other would be refused anyway.
        let domains: Vec<String> = if c.domains.is_empty() { c.domain.into_iter().collect() } else { c.domains };
        if !crate::up::rules::valid_domains(&domains) {
            if let Some(h) = &helper {
                let_go(h).await;
            }
            return Err(ErrorInfo::new(ErrorCode::AgentProtocol, "the agent before carried domains names can't be made under"));
        }
        let start = Start {
            server: c.server,
            domains,
            names: c.names,
            since: c.since,
            detach: c.detach,
            link: Arc::new(link),
            usual: helper.is_some(),
            helper,
            down: CancellationToken::new(),
            awaiting: c.attached,
        };
        let running = Running::new(start, entries);
        *running.as_whom.lock().unwrap_or_else(|e| e.into_inner()) = c.as_whom.map(|a| a.chars().take(list::MAX_AS).collect());
        // A refused token stays refused here too: connections are refused, as they were.
        running.signed_out.store(c.token_refused, Ordering::SeqCst);
        self.set(Slot::Up(running.clone()));
        let finished = spawn_serving(self.clone(), running.clone(), listeners, shutdown);
        if c.attached {
            *running.finished.lock().unwrap_or_else(|e| e.into_inner()) = Some(finished);
            let waiting = running.clone();
            tokio::spawn(async move {
                tokio::time::sleep(REJOIN_WITHIN).await;
                if waiting.awaiting.swap(false, Ordering::SeqCst) {
                    tracing::info!("the command attached to magicpipes up didn't attach again; going down");
                    waiting.down.cancel();
                }
            });
        }
        tracing::info!(apps = running.apps.lock().unwrap_or_else(|e| e.into_inner()).len(), "took over magicpipes up from the agent before");
        Ok(())
    }

    /// For a new agent taking over: what it needs to carry on, and descriptors for the listeners
    /// and the helper's socket, named as [`restore`](Self::restore) takes them. `None` if down.
    /// Until [`moved`](Self::moved), this agent carries on as before.
    pub fn carry(&self) -> Result<Option<Carry>, ErrorInfo> {
        let running = match &*self.slot.lock().unwrap_or_else(|e| e.into_inner()) {
            Slot::Down => return Ok(None),
            Slot::Starting(_) | Slot::Held => return Err(ErrorInfo::new(ErrorCode::Busy, "magicpipes up or down is under way; try again in a moment")),
            Slot::Up(r) => r.clone(),
        };
        let failed = |e: std::io::Error| ErrorInfo::new(ErrorCode::UpgradeFailed, format!("handing over magicpipes up: {e}"));
        let mut fds = Vec::new();
        let mut apps = Vec::new();
        for e in running.apps.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let Some(fd) = &e.handed else { continue };
            fds.push((format!("{FD_PREFIX}{}", apps.len()), fd.try_clone().map_err(failed)?));
            if let Some(fd) = &e.plain_handed {
                fds.push((format!("{FD_PREFIX}{}{FD_PLAIN}", apps.len()), fd.try_clone().map_err(failed)?));
            }
            apps.push(e.app.clone());
        }
        if let Some(h) = &running.helper {
            fds.push((format!("{FD_PREFIX}{FD_HELPER}"), h.socket().map_err(failed)?));
        }
        let (ca_pem, api_token) = running.link.carried();
        let (pass, token_refused) = running.link.carried_pass();
        let c = Carried {
            server: running.server.clone(),
            ca_pem: ca_pem.map(str::to_string),
            api_token: api_token.map(str::to_string),
            domain: running.domains.first().cloned(),
            domains: running.domains.clone(),
            since: running.since,
            admin: running.helper.is_some(),
            detach: running.detach,
            attached: running.attached.lock().unwrap_or_else(|e| e.into_inner()).is_some(),
            names: running.names.clone(),
            apps,
            as_whom: running.as_whom.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            pass,
            token_refused,
        };
        let text = serde_json::to_vec(&c).map_err(|e| failed(std::io::Error::other(e)))?;
        if text.len() > MAX_CARRIED {
            return Err(failed(std::io::Error::other("too much to carry")));
        }
        Ok(Some((text, fds)))
    }

    /// The new agent took over: stop accepting, leave the connections open to finish, and tell the
    /// attached command to attach to the new agent. The helper is the new agent's now.
    pub fn moved(&self) {
        if let Some(r) = self.running() {
            *self.draining.lock().unwrap_or_else(|e| e.into_inner()) = Some((r.open.clone(), r.told.clone()));
            r.moved.cancel();
        }
    }
}


/// What [`Reach::carry`] gives: the rest, as one line, and the descriptors, by name.
pub type Carry = (Vec<u8>, Vec<(String, OwnedFd)>);

/// What the agent before hands a new one taking over, on their own channel (never logged: it may
/// hold an API token).
#[derive(Serialize, Deserialize)]
struct Carried {
    server: String,
    #[serde(default)]
    ca_pem: Option<String>,
    #[serde(default)]
    api_token: Option<String>,
    /// The first of `domains`, all an agent before private names reads.
    #[serde(default)]
    domain: Option<String>,
    /// The domains approved for names (IPC 16); an agent before them carries only `domain`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    domains: Vec<String>,
    since: i64,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    detach: bool,
    /// A command was attached, which will attach again.
    #[serde(default)]
    attached: bool,
    /// The names typed, which narrow the list.
    #[serde(default)]
    names: Vec<String>,
    /// The apps open, in the order of their listeners' descriptors.
    apps: Vec<App>,
    /// Whom the list is for, as the server last said. Optional, like the next two: an agent of
    /// IPC 15 without them ignores them, or, given none, says no `as` and no `signed_in_until`
    /// until it next reads the list or trades a pass, as before.
    #[serde(default, rename = "as", skip_serializing_if = "Option::is_none")]
    as_whom: Option<String>,
    /// The pass traded for the API token, when it expires and when it was got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pass: Option<(String, i64, i64)>,
    /// The server refused the API token: the new agent never presents it either.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    token_refused: bool,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use magicpipes_core::proto::Kind;

    use super::*;
    use crate::up::book::Spot;
    use crate::up::rules::Redirect;

    /// What an agent hands a new one taking over reads back as written, and a state with only the
    /// fields every version writes still reads.
    #[test]
    fn what_is_carried_reads_back() {
        let spot = Spot { address: Ipv4Addr::new(127, 77, 0, 10), port: 20000, used: 1 };
        let app = App {
            label: "db".into(),
            host: Some("db.t.example.com".into()),
            title: Some("Postgres".into()),
            usual: Some(5432),
            kind: Kind::Tcp,
            online: true,
            protocol: Protocol::Tcp,
            spot,
            address: spot.address,
            port: 5432,
            hostname: Some("db.t.example.com".into()),
            redirect: Some(Redirect { address: spot.address, protocol: Protocol::Tcp, port: 5432, to: 20000 }),
            added: false,
            nameable: true,
            authority: None,
            plain: None,
        };
        let c = Carried {
            server: "https://mp.example.com".into(),
            ca_pem: None,
            api_token: Some("tok_x".into()),
            domain: Some("t.example.com".into()),
            domains: vec!["t.example.com".into(), "home.example".into()],
            since: 5,
            admin: true,
            detach: false,
            attached: true,
            names: vec!["db".into()],
            apps: vec![app],
            as_whom: Some("ann@example.com".into()),
            pass: Some(("mpp_x".into(), 9, 3)),
            token_refused: false,
        };
        let text = serde_json::to_vec(&c).unwrap();
        let back: Carried = serde_json::from_slice(&text).unwrap();
        assert_eq!((back.apps.len(), back.attached, back.api_token.as_deref(), back.names.len()), (1, true, Some("tok_x"), 1));
        assert_eq!((back.as_whom.as_deref(), back.pass.clone(), back.token_refused), (Some("ann@example.com"), Some(("mpp_x".into(), 9, 3)), false));
        assert!(serde_json::to_value(&back).unwrap().get("token_refused").is_none(), "left out when false");
        assert_eq!((back.apps[0].usual, back.apps[0].title.as_deref()), (Some(5432), Some("Postgres")));
        assert_eq!(back.apps[0].json(), c.apps[0].json());
        let least: Carried = serde_json::from_str(r#"{"server":"https://mp.example.com","since":1,"apps":[]}"#).unwrap();
        assert!(!least.admin && !least.attached && least.apps.is_empty() && least.names.is_empty());
        assert!(least.as_whom.is_none() && least.pass.is_none() && !least.token_refused, "an IPC-15 agent carries none of these");
        // An app as an agent at IPC 14 carried it, without a title or the server's port.
        let old = r#"{"label":"db","kind":"tcp","online":true,"protocol":"tcp","spot":{"address":"127.77.0.10","port":20000},"address":"127.77.0.10","port":20000,"hostname":null,"redirect":null,"added":false,"nameable":false}"#;
        let app: App = serde_json::from_str(old).unwrap();
        assert_eq!((app.title, app.usual, app.host), (None, None, None));
        // Private names (IPC 16): the domains, and each app's hostname, which an agent before them
        // ignores; one carried by it has its one domain.
        assert_eq!(back.domains, ["t.example.com", "home.example"]);
        let written = serde_json::to_value(&c).unwrap();
        assert_eq!((written["domain"].as_str(), written["apps"][0]["host"].as_str()), (Some("t.example.com"), Some("db.t.example.com")));
        let before: Carried = serde_json::from_str(r#"{"server":"https://mp.example.com","since":1,"domain":"t.example.com","apps":[]}"#).unwrap();
        assert_eq!((before.domain.as_deref(), before.domains.len()), (Some("t.example.com"), 0));
    }

    /// An agent that isn't reaching apps carries nothing to a new agent, and isn't kept from
    /// stopping.
    #[tokio::test]
    async fn nothing_is_carried_until_the_first_up() {
        let reach = Reach::default();
        assert!(matches!(reach.carry(), Ok(None)));
        assert_eq!(reach.draining(), 0);
        reach.moved();
        assert!(reach.is_down());
    }
}
