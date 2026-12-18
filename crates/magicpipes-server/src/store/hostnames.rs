//! Custom hostnames and who may serve them (migration 2). A row may be a wildcard,
//! `*.exhub.internal`, for every name one label under it that has no row of its own, and private
//! (migration 22): its names are reached only through `magicpipes up`.
//!
//! Callers pass validated, lowercase hostnames (`control::hostnames::validate_registration`).

use magicpipes_core::unix_now;
use rusqlite::params;

use super::Store;
use super::users::DEFAULT_ORG;

/// At most this many custom hostnames per organization.
pub const MAX_HOSTNAMES: usize = 500;

#[derive(Debug, Clone)]
pub struct HostnameRow {
    pub hostname: String,
    /// Assigned to this user's machines, or else (exactly one is set) to this service agent.
    pub owner_user_id: Option<String>,
    pub agent_id: Option<String>,
    pub created_at: i64,
    /// Marked private when it was registered: its names are reached only through `magicpipes up`,
    /// never on a public listener, and they take port, SSH and desktop tunnels.
    pub private: bool,
}

impl Store {
    pub fn hostnames(&self) -> anyhow::Result<Vec<HostnameRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT hostname, owner_user_id, agent_id, created_at, private FROM hostnames WHERE org_id = ?1 ORDER BY hostname",
            )?;
            st.query_map([DEFAULT_ORG], |r| {
                // A mark that can't be read counts as private: never answered publicly, and taking
                // no website.
                let private = r.get::<_, i64>(4) != Ok(0);
                Ok(HostnameRow { hostname: r.get(0)?, owner_user_id: r.get(1)?, agent_id: r.get(2)?, created_at: r.get(3)?, private })
            })?
            .collect()
        })
    }

    /// Registers a hostname for a user or a service agent, `private` or not, which is never changed
    /// afterwards; `false` if it exists already or the organization has [`MAX_HOSTNAMES`], private
    /// and public together.
    pub fn create_hostname(&self, hostname: &str, owner_user_id: Option<&str>, agent_id: Option<&str>, created_by: Option<&str>, private: bool) -> anyhow::Result<bool> {
        let n = self.with(|c| {
            let count: i64 = c.query_row("SELECT COUNT(*) FROM hostnames WHERE org_id = ?1", [DEFAULT_ORG], |r| r.get(0))?;
            if count as usize >= MAX_HOSTNAMES {
                return Ok(0);
            }
            c.execute(
                "INSERT INTO hostnames (hostname, org_id, owner_user_id, agent_id, created_by, created_at, private) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (hostname) DO NOTHING",
                params![hostname, DEFAULT_ORG, owner_user_id, agent_id, created_by, unix_now(), i64::from(private)],
            )
        })?;
        Ok(n == 1)
    }

    /// Removes a hostname's registration and the tunnels on it (`tunnels`, by id: for a wildcard,
    /// those on names under it), in one transaction. `false` if it wasn't registered.
    pub fn delete_hostname(&self, hostname: &str, tunnels: &[String]) -> anyhow::Result<bool> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM tunnels WHERE hostname = ?1", [hostname])?;
        for id in tunnels {
            tx.execute("DELETE FROM tunnels WHERE id = ?1", [id])?;
        }
        let deleted = tx.execute("DELETE FROM hostnames WHERE org_id = ?1 AND hostname = ?2", params![DEFAULT_ORG, hostname])?;
        tx.commit()?;
        Ok(deleted == 1)
    }
}

#[cfg(test)]
mod tests {
    use magicpipes_core::secret;
    use rusqlite::Connection;

    use super::super::{EnrollmentSpec, MIGRATIONS};
    use super::*;
    use crate::authz::Role;

    #[test]
    fn hostnames_belong_to_one_user_or_agent() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        // A database at migration 1, from before custom hostnames, gains the table.
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(MIGRATIONS[0]).unwrap();
            c.pragma_update(None, "user_version", 1).unwrap();
        }
        let s = Store::open(&path).unwrap();
        let user = s.create_user("ann@example.com", "", Role::Member, "h").unwrap().unwrap();
        let (agent, _) = s.enroll(&s.create_enrollment(60, &EnrollmentSpec::default()).unwrap(), "ci").unwrap().unwrap();
        assert!(s.create_hostname("shop.example.com", Some(&user), None, None, false).unwrap());
        assert!(s.create_hostname("api.example.com", None, Some(&agent), None, false).unwrap());
        assert!(!s.create_hostname("shop.example.com", None, Some(&agent), None, true).unwrap(), "registered already");
        assert!(s.create_hostname("both.example.com", Some(&user), Some(&agent), None, false).is_err(), "one owner only");
        assert!(s.create_hostname("none.example.com", None, None, None, false).is_err());
        let rows = s.hostnames().unwrap();
        assert_eq!(rows.iter().map(|h| h.hostname.as_str()).collect::<Vec<_>>(), ["api.example.com", "shop.example.com"]);
        // Revoking the agent takes its hostname with it.
        assert!(s.delete_agent(&agent).unwrap());
        assert_eq!(s.hostnames().unwrap().len(), 1);
        assert!(s.delete_hostname("shop.example.com", &[]).unwrap() && !s.delete_hostname("shop.example.com", &[]).unwrap());
        std::fs::remove_dir_all(dir).ok();
    }

    /// Migration 22: registrations from before are public; a new one may be private, and the mark
    /// is read back. A mark that can't be read counts as private.
    #[test]
    fn registrations_from_before_are_public_and_a_new_one_may_be_private() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        {
            let mut c = Connection::open(&path).unwrap();
            for (i, sql) in MIGRATIONS.iter().enumerate().take(21) {
                let tx = c.transaction().unwrap();
                tx.execute_batch(sql).unwrap();
                tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
                tx.commit().unwrap();
            }
            c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_1', 'ci', 'x', 100)", []).unwrap();
            c.execute("INSERT INTO hostnames (hostname, org_id, agent_id, created_at) VALUES ('shop.example.com', 'org_default', 'ag_1', 100)", []).unwrap();
        }
        let s = Store::open(&path).unwrap();
        let rows = s.hostnames().unwrap();
        assert_eq!((rows.len(), rows[0].private), (1, false), "as it was: public");
        assert!(s.create_hostname("*.home.example", None, Some("ag_1"), None, true).unwrap());
        let private = |h: &str| s.hostnames().unwrap().into_iter().find(|r| r.hostname == h).map(|r| r.private);
        assert_eq!((private("*.home.example"), private("shop.example.com")), (Some(true), Some(false)));
        // Fail closed: a mark that isn't a number reads as private.
        s.with(|c| c.execute("UPDATE hostnames SET private = 'odd' WHERE hostname = 'shop.example.com'", [])).unwrap();
        assert_eq!(private("shop.example.com"), Some(true));
        std::fs::remove_dir_all(dir).ok();
    }
}
