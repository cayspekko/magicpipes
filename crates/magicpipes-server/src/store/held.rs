//! Names kept for their last owner after their tunnel is removed (migration 20; SEC-007 and
//! SEC-012's remainder). While a name is held, only whoever had it takes it again, and one that
//! was private comes back only as private.

use rusqlite::params;

use super::Store;
use super::users::DEFAULT_ORG;

/// A removed tunnel's name and hostname, kept until `expires_at` for the user whose machine had
/// it, or else (exactly one is set) for the service agent that did. The ids aren't references:
/// a hold outlives the account or machine it names, and then nobody takes the name until it
/// ends or an administrator releases it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldName {
    pub name: String,
    pub hostname: String,
    pub holder_user_id: Option<String>,
    pub holder_agent_id: Option<String>,
    /// The tunnel was private when it was removed, or the name was already held as private.
    pub was_private: bool,
    pub released_at: i64,
    pub expires_at: i64,
}

fn held_name(r: &rusqlite::Row) -> rusqlite::Result<HeldName> {
    Ok(HeldName {
        name: r.get(0)?,
        hostname: r.get(1)?,
        holder_user_id: r.get(2)?,
        holder_agent_id: r.get(3)?,
        was_private: r.get::<_, i64>(4)? != 0,
        released_at: r.get(5)?,
        expires_at: r.get(6)?,
    })
}

const COLUMNS: &str = "name, hostname, holder_user_id, holder_agent_id, was_private, released_at, expires_at";

impl Store {
    /// Keeps each name for its holder, in one transaction. A name already held stays private if
    /// it was, whatever the new hold says.
    pub fn hold_names(&self, holds: &[HeldName]) -> anyhow::Result<()> {
        if holds.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        for h in holds {
            tx.execute(
                "INSERT INTO held_names (name, org_id, hostname, holder_user_id, holder_agent_id, was_private, released_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (name) DO UPDATE SET hostname = excluded.hostname, holder_user_id = excluded.holder_user_id,
                    holder_agent_id = excluded.holder_agent_id, released_at = excluded.released_at, expires_at = excluded.expires_at,
                    was_private = MAX(held_names.was_private, excluded.was_private)",
                params![h.name, DEFAULT_ORG, h.hostname, h.holder_user_id, h.holder_agent_id, h.was_private as i64, h.released_at, h.expires_at],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The holds still running at `now` on a tunnel name or on a hostname: a new tunnel takes both.
    pub fn holds_on(&self, name: &str, hostname: &str, now: i64) -> anyhow::Result<Vec<HeldName>> {
        self.with(|c| {
            let mut st = c.prepare(&format!("SELECT {COLUMNS} FROM held_names WHERE (name = ?1 OR hostname = ?2) AND expires_at > ?3"))?;
            st.query_map(params![name, hostname, now], held_name)?.collect()
        })
    }

    /// How many names are held at `now` for a user (`Ok`) or a service agent (`Err`).
    pub fn names_held_for(&self, holder: Result<&str, &str>, now: i64) -> anyhow::Result<usize> {
        let (column, id) = match holder {
            Ok(user) => ("holder_user_id", user),
            Err(agent) => ("holder_agent_id", agent),
        };
        let n: i64 = self.with(|c| c.query_row(&format!("SELECT COUNT(*) FROM held_names WHERE {column} = ?1 AND expires_at > ?2"), params![id, now], |r| r.get(0)))?;
        Ok(n as usize)
    }

    /// The holds still running at `now`, the latest released first: at most `limit`, and how many
    /// there are in all.
    pub fn held_names(&self, now: i64, limit: usize) -> anyhow::Result<(Vec<HeldName>, usize)> {
        self.with(|c| {
            let total: i64 = c.query_row("SELECT COUNT(*) FROM held_names WHERE expires_at > ?1", [now], |r| r.get(0))?;
            let mut st = c.prepare(&format!("SELECT {COLUMNS} FROM held_names WHERE expires_at > ?1 ORDER BY released_at DESC, name LIMIT ?2"))?;
            let rows = st.query_map(params![now, limit as i64], held_name)?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((rows, total as usize))
        })
    }

    /// Ends the hold on a name, because an administrator released it or its holder's new tunnel
    /// took it: `false` if it isn't held.
    pub fn release_name(&self, name: &str) -> anyhow::Result<bool> {
        Ok(self.with(|c| c.execute("DELETE FROM held_names WHERE name = ?1", [name]))? == 1)
    }

    /// Drops the holds that ended before `now` (hourly).
    pub fn prune_held_names(&self, now: i64) -> anyhow::Result<usize> {
        self.with(|c| c.execute("DELETE FROM held_names WHERE expires_at <= ?1", [now]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hold(name: &str, user: Option<&str>, agent: Option<&str>, was_private: bool, released_at: i64) -> HeldName {
        HeldName {
            name: name.into(),
            hostname: format!("{name}.t.test"),
            holder_user_id: user.map(Into::into),
            holder_agent_id: agent.map(Into::into),
            was_private,
            released_at,
            expires_at: released_at + 100,
        }
    }

    #[test]
    fn a_held_name_is_found_by_name_or_hostname_until_it_ends_and_stays_private() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let s = Store::open(&dir.join("db.sqlite")).unwrap();
        s.hold_names(&[hold("wiki", Some("us_a"), None, true, 1000), hold("ci", None, Some("ag_ci"), false, 1000)]).unwrap();
        assert_eq!(s.holds_on("wiki", "other.t.test", 1050).unwrap(), [hold("wiki", Some("us_a"), None, true, 1000)]);
        assert_eq!(s.holds_on("other", "wiki.t.test", 1050).unwrap().len(), 1, "by hostname");
        assert_eq!(s.holds_on("wiki", "ci.t.test", 1050).unwrap().len(), 2, "a name and a hostname of two holds");
        assert!(s.holds_on("wiki", "wiki.t.test", 1100).unwrap().is_empty(), "it has ended");
        assert_eq!((s.names_held_for(Ok("us_a"), 1050).unwrap(), s.names_held_for(Err("ag_ci"), 1050).unwrap(), s.names_held_for(Ok("us_b"), 1050).unwrap()), (1, 1, 0));

        // Held again as public, later: the later dates, and still private.
        s.hold_names(&[hold("wiki", Some("us_a"), None, false, 1040)]).unwrap();
        assert_eq!(s.holds_on("wiki", "wiki.t.test", 1120).unwrap(), [hold("wiki", Some("us_a"), None, true, 1040)]);
        let (rows, total) = s.held_names(1050, 1).unwrap();
        assert_eq!((rows.len(), total, rows[0].name.as_str()), (1, 2, "wiki"), "the latest released first, and the count is of all");

        assert_eq!(s.prune_held_names(1100).unwrap(), 1, "ci's hold ended");
        assert!(s.release_name("wiki").unwrap() && !s.release_name("wiki").unwrap());
        s.hold_names(&[hold("wiki", Some("us_a"), None, true, 2000)]).unwrap();
        assert!(!s.release_name("other").unwrap());
        assert_eq!(s.held_names(2001, 10).unwrap().1, 1, "a hold ends by its name, not by its hostname");
        assert!(s.release_name("wiki").unwrap());
        std::fs::remove_dir_all(dir).ok();
    }
}
