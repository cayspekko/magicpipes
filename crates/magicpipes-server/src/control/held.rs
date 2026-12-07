//! Names kept for their last owner after their tunnel is removed (SEC-007, SEC-012's remainder).
//!
//! A tunnel's name is its address, and people come to trust it: colleagues know `wiki` as
//! private, and a browser keeps what a name's pages left in it. So a removed tunnel's name isn't
//! free at once. For `[agents] name_hold_days` (30) only whoever had it takes it again (the same
//! person's machines, or the same service agent), and a name that was private comes back only as
//! private, so a copy of a machine's token can't make it public by removing it and adding it
//! again. An administrator releases a name sooner. Holds live in SQLite (`store/held.rs`), which
//! only new tunnels and removals read or write, on the control threads.

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::{ErrorBody, Visibility};
use magicpipes_core::{rfc3339, unix_now};
use serde::Serialize;

use super::{ControlPlane, State, err, internal};
use crate::authz::{self, Action, Principal, Resource};
use crate::store::{HeldName, TunnelRow};

/// The list for administrators shows this many, and says how many there are.
const HELD_NAMES_SHOWN: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct HeldNameView {
    pub name: String,
    pub hostname: String,
    /// The user it is kept for, or else the service agent. An email address or a machine's name is
    /// absent once the account or the machine is gone: then nobody takes the name until it is
    /// released or the hold ends.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_agent_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_agent_name: Option<String>,
    /// It comes back only as a private tunnel.
    pub was_private: bool,
    pub released_at: String,
    pub held_until: String,
}

impl State {
    /// Whom a name of `agent_id`'s tunnel is kept for: its owner, so that any of their machines
    /// takes it again, or the agent itself when nobody owns it.
    fn holder(&self, agent_id: &str) -> (Option<String>, Option<String>) {
        match self.dir.owner(agent_id) {
            Some(user) => (Some(user.to_string()), None),
            None => (None, Some(agent_id.to_string())),
        }
    }
}

impl ControlPlane {
    /// Keeps the names of tunnels that are about to be removed for whoever has them. Called with
    /// the registry locked and before the rows go, so a name is never free without its hold.
    pub(super) fn hold_names<'a>(&self, st: &State, rows: impl IntoIterator<Item = &'a TunnelRow>) -> Result<(), ErrorBody> {
        let secs = self.cfg.name_hold_secs();
        if secs == 0 {
            return Ok(());
        }
        let now = unix_now();
        let holds: Vec<HeldName> = rows
            .into_iter()
            .map(|row| {
                let (holder_user_id, holder_agent_id) = st.holder(&row.agent_id);
                HeldName {
                    name: row.name.clone(),
                    hostname: row.hostname.clone(),
                    holder_user_id,
                    holder_agent_id,
                    was_private: row.visibility == Visibility::Private,
                    released_at: now,
                    expires_at: now.saturating_add(secs),
                }
            })
            .collect();
        self.store.hold_names(&holds).map_err(internal)
    }

    /// Whether `agent_id` may take `name` at `hostname` for a new tunnel: nobody else's held name,
    /// no held private name as a public tunnel, and not one name more than a holder may have
    /// held. A hold that can't be read refuses the tunnel.
    pub(super) fn check_holds(&self, st: &State, agent_id: &str, name: &str, hostname: &str, visibility: Visibility) -> Result<(), ErrorBody> {
        if self.cfg.name_hold_secs() == 0 {
            return Ok(());
        }
        let days = self.cfg.agents.name_hold_days;
        let now = unix_now();
        let (user, agent) = st.holder(agent_id);
        let holds = self.store.holds_on(name, hostname, now).map_err(internal)?;
        if holds.iter().any(|h| h.holder_user_id != user || h.holder_agent_id != agent) {
            // As for a name in use: nothing about who had it.
            return Err(err(
                ErrorCode::NameTaken,
                format!("the name '{name}' was released less than {days} days ago and is kept for whoever had it; choose another name, or ask an administrator to release it"),
            ));
        }
        if visibility == Visibility::Public && holds.iter().any(|h| h.was_private) {
            return Err(err(
                ErrorCode::PublicNotAllowed,
                format!(
                    "'{name}' was a private tunnel, and its name stays private for {days} days after it is removed; add it as private, choose another name, or ask an administrator to release the name"
                ),
            ));
        }
        // A name of their own comes back within what they hold already; a new one adds to it
        // when it is removed.
        let max = self.cfg.agents.max_held_names;
        if holds.is_empty() && max > 0 {
            let holder = match (&user, &agent) {
                (Some(user), _) => Ok(user.as_str()),
                (None, Some(agent)) => Err(agent.as_str()),
                (None, None) => Err(agent_id),
            };
            if self.store.names_held_for(holder, now).map_err(internal)? >= max {
                return Err(err(
                    ErrorCode::LimitReached,
                    format!("{max} tunnel names removed in the last {days} days are kept for you; use one of them again, or ask an administrator to release some"),
                ));
            }
        }
        Ok(())
    }

    /// A new tunnel took its name: the hold on it, if any, is over.
    pub(super) fn end_hold(&self, name: &str) {
        if let Err(e) = self.store.release_name(name) {
            tracing::error!(name, error = %format!("{e:#}"), "ending the hold on a tunnel's name failed; it ends by itself");
        }
    }

    /// The names being kept, the latest released first, and how many there are in all: for
    /// administrators.
    pub fn held_names(&self, who: &Principal) -> Result<(Vec<HeldNameView>, usize), ErrorBody> {
        if !authz::authorize(who, Action::Manage, Resource::Org) {
            return Err(super::users::denied(who));
        }
        let (rows, total) = self.store.held_names(unix_now(), HELD_NAMES_SHOWN).map_err(internal)?;
        let st = self.state.lock().unwrap();
        let views = rows
            .into_iter()
            .map(|h| HeldNameView {
                holder_email: h.holder_user_id.as_deref().and_then(|u| st.dir.email(u)).map(str::to_string),
                holder_agent_name: h.holder_agent_id.as_deref().and_then(|a| st.dir.agent(a)).map(|a| a.name.clone()),
                name: h.name,
                hostname: h.hostname,
                holder_user_id: h.holder_user_id,
                holder_agent_id: h.holder_agent_id,
                was_private: h.was_private,
                released_at: rfc3339(h.released_at),
                held_until: rfc3339(h.expires_at),
            })
            .collect();
        Ok((views, total))
    }

    /// How many names are being kept, for the administrators' Tunnels page; none for anyone else.
    pub fn held_names_count(&self, who: &Principal) -> usize {
        if !authz::authorize(who, Action::Manage, Resource::Org) {
            return 0;
        }
        match self.store.held_names(unix_now(), 0) {
            Ok((_, total)) => total,
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "counting held names failed");
                0
            }
        }
    }

    /// Releases a held name, so that anyone may take it and it may be public: for administrators.
    /// `false`: it isn't held.
    pub fn release_name(&self, who: &Principal, name: &str) -> Result<bool, ErrorBody> {
        if !authz::authorize(who, Action::Manage, Resource::Org) {
            return Err(super::users::denied(who));
        }
        if !self.store.release_name(name).map_err(internal)? {
            return Ok(false);
        }
        self.audit(who, "name.release", name, "");
        Ok(true)
    }

    /// Drops the holds that have ended (hourly).
    pub(super) fn prune_held_names(&self) {
        if let Err(e) = self.store.prune_held_names(unix_now()) {
            tracing::error!(error = %format!("{e:#}"), "pruning held names failed");
        }
    }
}
