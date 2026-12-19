//! The address book: where each app is on this computer, kept between runs of `magicpipes up` in
//! `addresses.json` (0600), so that `known_hosts` entries and saved connections keep working.
//!
//! For each server, by tunnel name: the app's address in `127.77.0.0/16` and a port above 1024 of
//! its own (where the client listens itself: without administrator rights, on Linux behind the
//! redirect table, and for a TCP or UDP app whose usual port nobody gave). Addresses are unique
//! across servers, since they share one hosts file and one range. Also, per server, the domains the
//! person approved for names (up to [`MAX_DOMAINS`]: its base domain, and those of private names);
//! and whether a redirect table may be left, which only root can see.
//!
//! The file is only ever a convenience: missing or unreadable, it starts again empty; entries that
//! don't make sense are dropped; fields it doesn't know are ignored.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use super::rules::{self, FIRST_APP, MAX_APPS, MAX_DOMAINS, MIN_OWN_PORT};

/// Where the client picks an app's own port: above the privileged ports and below the ephemeral
/// ranges (Linux's starts at 32768, macOS's at 49152), so an outgoing connection never holds it.
/// The tests' harness hands out ports from 10,000 to 19,999 (`free_port_range` in
/// `tests/common/mod.rs`), which must stay apart from these: `up` in one test would otherwise take
/// a port handed to another.
const OWN_PORTS: std::ops::Range<u16> = 20_000..32_000;

/// One app's place on this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spot {
    pub address: Ipv4Addr,
    /// Its own port, above 1024.
    pub port: u16,
    /// When a run last used it (Unix seconds): with the book full, the longest unused goes first.
    #[serde(default)]
    pub used: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Server {
    /// The first of `domains`: all a version before private names reads (and writes), so it keeps
    /// finding the domain it approved, and this version finds it in a file that one wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// The domains names are made under, as the person approved them, in the order they were.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    #[serde(default)]
    pub apps: BTreeMap<String, Spot>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Book {
    #[serde(default)]
    pub servers: BTreeMap<String, Server>,
    /// A helper may have left its redirect table (Linux): set when the agent goes up with one, and
    /// cleared when it goes down, so an agent killed while up leaves it set for `magicpipes down`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub table: bool,
}

impl Book {
    /// The book in `addresses.json`, or an empty one.
    pub fn load() -> Self {
        Self::parse(std::fs::read_to_string(crate::state::addresses_path()).ok().as_deref())
    }

    /// The book in `text`, keeping only entries that make sense: an app's address, a port of its
    /// own, a valid name and domain, and no address or port twice.
    pub fn parse(text: Option<&str>) -> Self {
        let mut book: Book = text.and_then(|t| serde_json::from_str(t).ok()).unwrap_or_default();
        let (mut addresses, mut ports) = (HashSet::new(), HashSet::new());
        let mut count = 0;
        for server in book.servers.values_mut() {
            let mut approved: Vec<String> = Vec::new();
            for d in server.domain.take().into_iter().chain(std::mem::take(&mut server.domains)) {
                if approved.len() < MAX_DOMAINS && rules::valid_domain(&d) && !approved.contains(&d) {
                    approved.push(d);
                }
            }
            server.domain = approved.first().cloned();
            server.domains = approved;
            server.apps.retain(|name, spot| {
                let keep = count < MAX_APPS
                    && magicpipes_core::names::validate(name).is_ok_and(|n| &n == name)
                    && rules::is_app_address(spot.address)
                    && spot.address >= FIRST_APP
                    && spot.port >= MIN_OWN_PORT
                    && addresses.insert(spot.address)
                    && ports.insert(spot.port);
                count += usize::from(keep);
                keep
            });
        }
        book.servers.retain(|_, s| !s.domains.is_empty() || !s.apps.is_empty());
        book
    }

    pub fn save(&self) -> anyhow::Result<()> {
        crate::state::ensure_home()?;
        crate::state::write_private(&crate::state::addresses_path(), serde_json::to_string_pretty(self)?.as_bytes())?;
        Ok(())
    }

    /// The domains approved for `server`'s names, in the order they were.
    #[cfg(test)]
    pub fn domains(&self, server: &str) -> &[String] {
        self.servers.get(server).map_or(&[], |s| s.domains.as_slice())
    }

    /// Keeps `approved` for `server`'s names, beside those approved before. Refused, keeping
    /// nothing new, past [`MAX_DOMAINS`] for the server, or for a domain names can't be made under.
    pub fn approve(&mut self, server: &str, approved: &[String]) -> Result<(), String> {
        let entry = self.servers.entry(server.to_string()).or_default();
        let mut domains = entry.domains.clone();
        for d in approved {
            if !rules::valid_domain(d) {
                return Err(format!("{d:?} isn't a domain names can be made under"));
            }
            if !domains.contains(d) {
                domains.push(d.clone());
            }
        }
        if domains.len() > MAX_DOMAINS {
            return Err(format!("at most {MAX_DOMAINS} domains are kept for {server}'s names"));
        }
        entry.domain = domains.first().cloned();
        entry.domains = domains;
        Ok(())
    }

    /// `name`'s place, from `server`, given one if it has none yet. `free` says whether a port is
    /// free on this computer now. With the book full, the place used longest ago by an app not in
    /// `keep` (this run's) is given up.
    pub fn spot(&mut self, server: &str, name: &str, now: i64, keep: &HashSet<(String, String)>, free: impl Fn(u16) -> bool) -> Result<Spot, String> {
        if let Some(spot) = self.servers.get_mut(server).and_then(|s| s.apps.get_mut(name)) {
            spot.used = now;
            return Ok(*spot);
        }
        if self.servers.values().map(|s| s.apps.len()).sum::<usize>() >= MAX_APPS {
            let oldest = self
                .servers
                .iter()
                .flat_map(|(server, s)| s.apps.iter().map(move |(name, spot)| (spot.used, server.clone(), name.clone())))
                .filter(|(_, server, name)| !keep.contains(&(server.clone(), name.clone())))
                .min();
            let (_, s, n) = oldest.ok_or_else(|| format!("at most {MAX_APPS} apps at once"))?;
            if let Some(entry) = self.servers.get_mut(&s) {
                entry.apps.remove(&n);
            }
        }
        let taken: HashSet<Ipv4Addr> = self.servers.values().flat_map(|s| s.apps.values().map(|a| a.address)).collect();
        let address = (u32::from(FIRST_APP)..)
            .map(Ipv4Addr::from)
            .take_while(|a| rules::is_app_address(*a))
            .find(|a| !taken.contains(a))
            .ok_or_else(|| "no address left in 127.77.0.0/16".to_string())?;
        let used_ports: HashSet<u16> = self.servers.values().flat_map(|s| s.apps.values().map(|a| a.port)).collect();
        let span = u64::from(OWN_PORTS.end - OWN_PORTS.start);
        let port = (0..200)
            .map(|_| OWN_PORTS.start + (magicpipes_core::secret::random_u64() % span) as u16)
            .find(|p| !used_ports.contains(p) && free(*p))
            .ok_or_else(|| "no free port for it on this computer".to_string())?;
        let spot = Spot { address, port, used: now };
        self.servers.entry(server.to_string()).or_default().apps.insert(name.to_string(), spot);
        Ok(spot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &str = "https://mp.example.com";

    fn none() -> HashSet<(String, String)> {
        HashSet::new()
    }

    #[test]
    fn places_are_kept_between_runs() {
        let mut book = Book::parse(None);
        let db = book.spot(S, "db", 1, &none(), |_| true).unwrap();
        let dns = book.spot(S, "dns", 1, &none(), |_| true).unwrap();
        assert_eq!((db.address, dns.address), (FIRST_APP, Ipv4Addr::new(127, 77, 0, 11)), "from .10 up; .0 to .9 are kept");
        assert!(OWN_PORTS.contains(&db.port) && OWN_PORTS.contains(&dns.port) && db.port != dns.port);
        let other = book.spot("https://other.example.com", "db", 1, &none(), |_| true).unwrap();
        assert_eq!(other.address, Ipv4Addr::new(127, 77, 0, 12), "another server's db is another app");
        let again = Book::parse(Some(&serde_json::to_string(&book).unwrap()));
        let mut again = again;
        assert_eq!(again.spot(S, "db", 2, &none(), |_| false).unwrap(), Spot { used: 2, ..db }, "the same place, and no new port needed");
        assert_eq!(again.servers[S].apps["db"].used, 2);
    }

    /// Whether a redirect table may be left: absent from files written before, and written only
    /// when set.
    #[test]
    fn a_table_left_is_remembered() {
        let old = r#"{"servers":{"https://mp.example.com":{"apps":{"db":{"address":"127.77.0.10","port":20000}}}}}"#;
        let mut book = Book::parse(Some(old));
        assert!(!book.table && book.servers[S].apps.contains_key("db"));
        assert!(!serde_json::to_string(&book).unwrap().contains("table"));
        book.table = true;
        assert!(Book::parse(Some(&serde_json::to_string(&book).unwrap())).table);
    }

    #[test]
    fn a_port_in_use_here_is_not_chosen() {
        let mut book = Book::parse(None);
        let busy = std::sync::Mutex::new(Vec::new());
        let spot = book
            .spot(S, "db", 1, &none(), |p| {
                let mut b = busy.lock().unwrap();
                b.push(p);
                b.len() > 3
            })
            .unwrap();
        assert_eq!(busy.lock().unwrap().last(), Some(&spot.port));
        assert!(book.spot(S, "x", 1, &none(), |_| false).is_err(), "nothing free");
    }

    #[test]
    fn a_missing_corrupt_or_odd_file_starts_again() {
        assert!(Book::parse(None).servers.is_empty());
        assert!(Book::parse(Some("{not json")).servers.is_empty());
        assert!(Book::parse(Some("[1,2]")).servers.is_empty());
        let text = r#"{"servers": {
            "https://a": {"domain": "t.example.com", "future": true, "apps": {
                "db": {"address": "127.77.0.10", "port": 20001, "used": 5, "later": "field"},
                "low": {"address": "127.77.0.5", "port": 20002},
                "out": {"address": "127.0.0.1", "port": 20003},
                "same": {"address": "127.77.0.10", "port": 20004},
                "lowport": {"address": "127.77.0.20", "port": 22},
                "Bad Name": {"address": "127.77.0.21", "port": 20005}
            }},
            "https://b": {"domain": "1.2.3.4", "apps": {}}
        }, "version": 9}"#;
        let book = Book::parse(Some(text));
        assert_eq!(book.servers.len(), 1, "a server with nothing usable left is dropped");
        assert_eq!(book.domains("https://a"), ["t.example.com"]);
        assert_eq!(book.servers["https://a"].apps.keys().collect::<Vec<_>>(), ["db"]);
    }

    #[test]
    fn the_book_holds_at_most_256_and_gives_up_the_oldest() {
        let mut book = Book::parse(None);
        for i in 0..MAX_APPS {
            book.spot(S, &format!("a{i}"), i as i64 + 10, &none(), |_| true).unwrap();
        }
        let addresses: HashSet<Ipv4Addr> = book.servers[S].apps.values().map(|s| s.address).collect();
        assert_eq!(addresses.len(), MAX_APPS);
        assert!(addresses.iter().all(|a| *a >= FIRST_APP && rules::is_app_address(*a)));
        // a0 is the oldest, but this run uses it: a1 goes.
        let keep: HashSet<(String, String)> = [(S.to_string(), "a0".to_string()), (S.to_string(), "new".to_string())].into();
        let a1 = book.servers[S].apps["a1"];
        let new = book.spot(S, "new", 1000, &keep, |_| true).unwrap();
        assert!(book.servers[S].apps.contains_key("a0") && !book.servers[S].apps.contains_key("a1"));
        assert_eq!(new.address, a1.address, "its address is free again");
        // Every place in use by this run: none can go.
        let all: HashSet<(String, String)> = book.servers[S].apps.keys().map(|n| (S.to_string(), n.clone())).chain([(S.to_string(), "more".to_string())]).collect();
        assert!(book.spot(S, "more", 1001, &all, |_| true).is_err());
        // A file with more than 256 keeps the first 256.
        let mut big = book.clone();
        big.servers.get_mut(S).unwrap().apps.insert("extra".into(), Spot { address: Ipv4Addr::new(127, 77, 9, 9), port: 31_999, used: 0 });
        let parsed = Book::parse(Some(&serde_json::to_string(&big).unwrap()));
        assert_eq!(parsed.servers[S].apps.len(), MAX_APPS);
    }

    /// Several domains per server, in the order approved; a file of the version before (one
    /// `domain`) reads as its one domain, and a file this version writes still says the first as
    /// `domain`, for that version.
    #[test]
    fn domains_are_kept_per_server() {
        let mut book = Book::parse(None);
        assert!(book.domains(S).is_empty());
        let d = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        book.approve(S, &d(&["t.example.com"])).unwrap();
        book.approve(S, &d(&["home.example", "t.example.com"])).unwrap();
        assert_eq!(book.domains(S), d(&["t.example.com", "home.example"]), "in the order approved, none twice");
        assert!(book.domains("https://other").is_empty(), "per server");
        let text = serde_json::to_string(&book).unwrap();
        let written: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(written["servers"][S]["domain"], "t.example.com", "what the version before reads");
        assert_eq!(Book::parse(Some(&text)).domains(S), d(&["t.example.com", "home.example"]));
        // What the version before wrote.
        let old = r#"{"servers":{"https://mp.example.com":{"domain":"t.example.com","apps":{}}}}"#;
        assert_eq!(Book::parse(Some(old)).domains(S), d(&["t.example.com"]));
        // At most 16, each one names can be made under: past that, nothing new is kept.
        let many: Vec<String> = (0..MAX_DOMAINS - 2).map(|i| format!("d{i}.example")).collect();
        book.approve(S, &many).unwrap();
        assert_eq!(book.domains(S).len(), MAX_DOMAINS);
        assert!(book.approve(S, &d(&["one-more.example"])).unwrap_err().contains("at most 16"));
        assert!(book.approve(S, &d(&["com"])).is_err() && book.domains(S).len() == MAX_DOMAINS);
        assert!(book.approve(S, &d(&["home.example"])).is_ok(), "approved before: nothing new");
        // A file with more, or odd ones, keeps the first 16 that make sense.
        let odd: Vec<String> = ["1.2.3.4", "t.example.com", "t.example.com"].iter().map(|s| s.to_string()).chain((0..20).map(|i| format!("e{i}.example"))).collect();
        let text = serde_json::json!({ "servers": { S: { "domain": "Bad Domain", "domains": odd, "apps": {} } } }).to_string();
        let parsed = Book::parse(Some(&text));
        assert_eq!((parsed.domains(S).len(), parsed.domains(S)[0].as_str()), (MAX_DOMAINS, "t.example.com"));
        assert_eq!(parsed.servers[S].domain.as_deref(), Some("t.example.com"));
    }
}
