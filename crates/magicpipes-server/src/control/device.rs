//! `magicpipes login` without a token: the CLI asks for a login code, the user approves it in the
//! browser while signed in, and the CLI receives a personal enrollment token for that user
//! (OAuth's device authorization flow, minus OAuth). `magicpipes up` signs in the same way,
//! and receives a connect pass instead: the browser can be on another device, which is how a
//! machine without one signs in.
//!
//! Pending logins live only in memory: bounded in number, per client, and to ten minutes. The
//! CLI polls with a secret device code; the short user code only identifies the request on the
//! approval page, which also shows where the request came from, because approving someone
//! else's code would enroll their machine as yours.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use magicpipes_core::error::ErrorCode;
use magicpipes_core::proto::ErrorBody;
use magicpipes_core::{secret, unix_now};

use super::{ControlPlane, EnrollmentOptions, err};
use crate::authz::Principal;
use crate::forwarded::client_key;

pub const DEVICE_LOGIN_TTL: Duration = Duration::from_secs(600);
const MAX_PENDING: usize = 1000;
const MAX_PENDING_PER_CLIENT: usize = 5;
/// Unambiguous characters for codes people read and compare.
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Default)]
pub(super) struct DeviceLogins {
    /// By SHA-256 of the device code.
    map: std::sync::Mutex<HashMap<String, Pending>>,
}

/// How long a connect pass made from an API token lasts: 8 hours, or until the token itself
/// expires if that is sooner (the owner's choice after the audit, SEC-032's 6a: a connection ends
/// with the pass that opened it, and at 15 minutes that cut every long connection a script held).
/// A pass already traded for outlasts the token's revocation by up to this long; signing out
/// everywhere, a new password or disabling the user ends it at once.
pub const API_PASS_SECS: i64 = 8 * 3600;

/// What a sign-in from the CLI is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// `magicpipes login`: the machine becomes the person's.
    Enroll,
    /// `magicpipes up` (and a release's `connect`): a connect pass for the person.
    Connect,
}

struct Pending {
    user_code: String,
    agent_name: String,
    client: IpAddr,
    created: Instant,
    purpose: Purpose,
    state: State,
}

enum State {
    Waiting,
    /// Being approved or denied: a second answer at the same moment finds nothing (SEC-059).
    Answering,
    Approved(Granted),
    Denied,
}

/// What an approved sign-in hands out, once.
pub struct Granted {
    pub purpose: Purpose,
    /// The enrollment token or the connect pass.
    pub secret: String,
    /// When a connect pass stops working.
    pub expires_at: Option<i64>,
}

/// What the approval page shows.
pub struct DeviceRequest {
    pub user_code: String,
    pub agent_name: String,
    pub client: IpAddr,
    pub age_secs: u64,
    pub purpose: Purpose,
}

pub enum DevicePoll {
    Pending,
    Approved(Granted),
    Denied,
    /// Unknown or expired: start over.
    Gone,
}

fn user_code() -> String {
    // 32 symbols divide 2^64 evenly, so every symbol is equally likely.
    let chars: String = (0..8).map(|_| CODE_ALPHABET[(secret::random_u64() % CODE_ALPHABET.len() as u64) as usize] as char).collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

/// `abcd efgh` or `ABCDEFGH` → `ABCD-EFGH`.
pub fn normalize_user_code(code: &str) -> String {
    let c: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).take(8).collect();
    if c.len() == 8 { format!("{}-{}", &c[..4], &c[4..]) } else { c }
}

impl DeviceLogins {
    fn prune(map: &mut HashMap<String, Pending>) {
        map.retain(|_, p| p.created.elapsed() < DEVICE_LOGIN_TTL);
    }

    /// The table is full: makes room for `newcomer` by dropping a waiting login from the network
    /// (IPv4 /24, IPv6 /48) holding the most, if that is more than the newcomer's network holds:
    /// the oldest of the client there holding the most. So addresses from a few networks can't keep
    /// everyone else out, and only push out logins of their own networks; it takes a thousand
    /// networks holding one each to push out someone else's (SEC-023). Approved logins are kept.
    fn evict_for(map: &mut HashMap<String, Pending>, newcomer: IpAddr) -> bool {
        let waiting = || map.values().filter(|p| matches!(p.state, State::Waiting));
        let mut per_network: HashMap<u128, usize> = HashMap::new();
        for p in waiting() {
            *per_network.entry(network(p.client)).or_default() += 1;
        }
        let holding = per_network.get(&network(newcomer)).copied().unwrap_or(0);
        let Some((&top, &n)) = per_network.iter().max_by_key(|(_, n)| **n) else { return false };
        if n <= holding {
            return false;
        }
        let mut per_client: HashMap<IpAddr, usize> = HashMap::new();
        for p in waiting().filter(|p| network(p.client) == top) {
            *per_client.entry(client_key(p.client)).or_default() += 1;
        }
        let Some((&client, _)) = per_client.iter().max_by_key(|(_, n)| **n) else { return false };
        let victim = map
            .iter()
            .filter(|(_, p)| matches!(p.state, State::Waiting) && client_key(p.client) == client)
            .min_by_key(|(_, p)| p.created)
            .map(|(k, _)| k.clone());
        victim.is_some_and(|k| map.remove(&k).is_some())
    }
}

/// The network a client is in, for sharing the table: IPv4 /24, IPv6 /48.
fn network(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => u128::from(u32::from(v4) & 0xffff_ff00),
        IpAddr::V6(v6) => u128::from(v6) & !((1u128 << 80) - 1) | 1,
    }
}

impl ControlPlane {
    /// A connect pass for `who`, who must be a person, lasting `ttl_secs`. Returns it and when it
    /// expires.
    pub fn connect_pass(&self, who: &Principal, ttl_secs: i64) -> Result<(String, i64), ErrorBody> {
        let Principal::User { id, .. } = who else {
            return Err(err(ErrorCode::Forbidden, "a connect pass is for a person: use one of your own API tokens, or sign in with your user account"));
        };
        let user = self.store.user(id).map_err(super::internal)?.ok_or_else(|| err(ErrorCode::NotFound, "no such user"))?;
        let pass = self.data.signer().pass_after(id, &self.cfg.management.hostname, ttl_secs, user.sessions_valid_after);
        Ok((pass, unix_now() + ttl_secs))
    }

    /// A connect pass for the person whose API token `token` is: `API_PASS_SECS`, and never past
    /// the token's own expiry. A token that is gone by now gets none.
    pub fn connect_pass_for_token(&self, who: &Principal, token: &str) -> Result<(String, i64), ErrorBody> {
        let ttl = match who {
            Principal::User { .. } => match self.store.api_token_expiry(token).map_err(super::internal)? {
                Some(expires_at) => expires_at.map_or(API_PASS_SECS, |at| API_PASS_SECS.min(at.saturating_sub(unix_now())).max(0)),
                None => return Err(err(ErrorCode::Unauthenticated, "the API token is no longer valid")),
            },
            // Not a person: `connect_pass` says so.
            _ => API_PASS_SECS,
        };
        self.connect_pass(who, ttl)
    }

    /// Starts a sign-in from the CLI on the machine `agent_name`. Returns `(device code, user code)`.
    pub fn start_device_login(&self, agent_name: &str, client: IpAddr, purpose: Purpose) -> Result<(String, String), ErrorBody> {
        // Anyone may start one, and the name is shown on the approval page and written to the audit
        // log: cleaned as an agent's name is, direction marks and line separators too (SEC-074).
        let agent_name = super::users::clean_name(agent_name, 64);
        let mut map = self.devices.map.lock().unwrap_or_else(PoisonError::into_inner);
        DeviceLogins::prune(&mut map);
        let from_client = map.values().filter(|p| client_key(p.client) == client_key(client)).count();
        if from_client >= MAX_PENDING_PER_CLIENT {
            return Err(err(ErrorCode::RateLimited, "too many pending logins; finish or wait for the others"));
        }
        if map.len() >= MAX_PENDING && !DeviceLogins::evict_for(&mut map, client) {
            return Err(err(ErrorCode::RateLimited, "too many pending logins; try again in a few minutes"));
        }
        let device_code = secret::new_token("mpdev");
        let code = user_code();
        map.insert(
            secret::sha256_hex(&device_code),
            Pending { user_code: code.clone(), agent_name, client, created: Instant::now(), purpose, state: State::Waiting },
        );
        Ok((device_code, code))
    }

    /// The waiting request with this user code, for the approval page.
    pub fn device_request(&self, user_code: &str) -> Option<DeviceRequest> {
        let code = normalize_user_code(user_code);
        let mut map = self.devices.map.lock().unwrap_or_else(PoisonError::into_inner);
        DeviceLogins::prune(&mut map);
        map.values().find(|p| p.user_code == code && matches!(p.state, State::Waiting)).map(|p| DeviceRequest {
            user_code: p.user_code.clone(),
            agent_name: p.agent_name.clone(),
            client: p.client,
            age_secs: p.created.elapsed().as_secs(),
            purpose: p.purpose,
        })
    }

    /// Approves or denies a waiting request. Approving `login` creates an enrollment token for
    /// `who`'s own machine, which publishes with their tags; approving `connect` makes a connect
    /// pass for them, for as long as a browser session lasts.
    pub fn answer_device_login(&self, who: &Principal, user_code: &str, approve: bool) -> Result<(), ErrorBody> {
        let Principal::User { id, .. } = who else {
            return Err(err(ErrorCode::Forbidden, "sign in with your user account to approve this"));
        };
        let code = normalize_user_code(user_code);
        // Taken out of waiting while the answer is made, so that it is made once.
        let (agent_name, purpose) = {
            let mut map = self.devices.map.lock().unwrap_or_else(PoisonError::into_inner);
            DeviceLogins::prune(&mut map);
            let pending = map.values_mut().find(|p| p.user_code == code && matches!(p.state, State::Waiting));
            let p = pending.ok_or_else(|| err(ErrorCode::NotFound, "this login code is unknown or has expired"))?;
            p.state = State::Answering;
            (p.agent_name.clone(), p.purpose)
        };
        let answered = match (approve, purpose) {
            (false, _) => Ok(State::Denied),
            (true, Purpose::Enroll) => {
                let opts = EnrollmentOptions { owner_user_id: Some(id.clone()), ..Default::default() };
                self.create_enrollment(who, opts).map(|secret| State::Approved(Granted { purpose, secret, expires_at: None }))
            }
            (true, Purpose::Connect) => self
                .connect_pass(who, self.cfg.users.session_max_age_secs as i64)
                .map(|(secret, expires_at)| State::Approved(Granted { purpose, secret, expires_at: Some(expires_at) })),
        };
        let mut map = self.devices.map.lock().unwrap_or_else(PoisonError::into_inner);
        let p = map.values_mut().find(|p| p.user_code == code && matches!(p.state, State::Answering));
        let answered = match (p, answered) {
            (Some(p), Ok(state)) => {
                p.state = state;
                Ok(())
            }
            // It waits again, for another try.
            (Some(p), Err(e)) => {
                p.state = State::Waiting;
                Err(e)
            }
            (None, answered) => answered.map(drop),
        };
        drop(map);
        answered?;
        let action = match (approve, purpose) {
            (true, Purpose::Enroll) => "device.approve",
            (false, Purpose::Enroll) => "device.deny",
            (true, Purpose::Connect) => "connect.approve",
            (false, Purpose::Connect) => "connect.deny",
        };
        self.audit(who, action, &code, &agent_name);
        Ok(())
    }

    pub fn poll_device_login(&self, device_code: &str) -> DevicePoll {
        let key = secret::sha256_hex(device_code);
        let mut map = self.devices.map.lock().unwrap_or_else(PoisonError::into_inner);
        DeviceLogins::prune(&mut map);
        match map.get(&key).map(|p| &p.state) {
            None => DevicePoll::Gone,
            Some(State::Waiting | State::Answering) => DevicePoll::Pending,
            Some(State::Denied) => {
                map.remove(&key);
                DevicePoll::Denied
            }
            Some(State::Approved(_)) => match map.remove(&key).map(|p| p.state) {
                Some(State::Approved(granted)) => DevicePoll::Approved(granted),
                _ => DevicePoll::Gone,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        let c = user_code();
        assert_eq!(c.len(), 9);
        assert!(c.bytes().all(|b| b == b'-' || CODE_ALPHABET.contains(&b)), "{c}");
        assert_eq!(normalize_user_code("abcd efgh"), "ABCD-EFGH");
        assert_eq!(normalize_user_code(&c.to_lowercase()), c);
    }

    /// SEC-074's rest, T07-R-4, ASVS 16.4.1: the machine name a device login brings (from anyone,
    /// before sign-in) can't turn the approval prompt's text around or break it across a line, and
    /// neither can it in the audit entry the answer writes. U+202E (right-to-left override) and
    /// U+2028 (line separator), as `clean_name` drops them for agents. Control: the rest of the name
    /// is kept, and the answer is in the audit log.
    #[tokio::test]
    async fn a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around() {
        let f = crate::control::tests::fixture();
        let asked = "dev\u{202e}xob\u{2028}x \u{2066}a\u{2069}";
        let (_, code) = f.cp.start_device_login(asked, IpAddr::from([198, 51, 100, 7]), Purpose::Enroll).unwrap();
        let shown = f.cp.device_request(&code).expect("control: the request waits for an answer").agent_name;
        let carol = crate::authz::Principal::User { id: "us_carol".into(), role: crate::authz::Role::Member, tags: vec![] };
        f.cp.answer_device_login(&carol, &code, false).unwrap();
        let entries = f.cp.audit_entries(&crate::authz::Principal::AdminToken, 100).unwrap();
        let written = entries.iter().find(|a| a.action == "device.deny").map(|a| a.detail.clone()).expect("control: the answer is in the audit log");
        let turns = |s: &str| s.chars().any(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}'));
        assert!(shown.starts_with("dev") && shown.contains("xob"), "control: the rest of the name is kept: {shown:?}");
        let mut wrong = Vec::new();
        if turns(&shown) {
            wrong.push(format!("the approval page's machine name: {:?}", shown.escape_unicode().to_string()));
        }
        if turns(&written) {
            wrong.push(format!("the audit entry's detail: {:?}", written.escape_unicode().to_string()));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[tokio::test]
    async fn many_addresses_cannot_fill_the_table() {
        let f = crate::control::tests::fixture();
        // 200 /64s, five logins each: the table is full.
        for i in 0..MAX_PENDING / MAX_PENDING_PER_CLIENT {
            for _ in 0..MAX_PENDING_PER_CLIENT {
                f.cp.start_device_login("x", format!("2001:db8:0:{i:x}::1").parse().unwrap(), Purpose::Enroll).unwrap();
            }
        }
        // Someone else still gets in, at the expense of a client holding several.
        for i in 0..20u8 {
            f.cp.start_device_login("laptop", IpAddr::from([198, 51, 100, i]), Purpose::Enroll).unwrap();
        }
        let map = f.cp.devices.map.lock().unwrap();
        assert_eq!(map.len(), MAX_PENDING);
        assert_eq!(map.values().filter(|p| p.agent_name == "laptop").count(), 20);
    }

    /// ISO-Q4, L16. Someone's waiting login outlasts a client that keeps the table full: 200 /64s
    /// holding five each, retrying from each of them and from 300 more addresses holding one each,
    /// only ever push out their own. The control: the table is full. (With more addresses than
    /// that, see the next test.)
    #[tokio::test]
    async fn a_waiting_login_outlasts_clients_that_keep_the_table_full() {
        let f = crate::control::tests::fixture();
        let flood = |i: usize| -> IpAddr { format!("2001:db8:0:{i:x}::1").parse().unwrap() };
        for i in 0..MAX_PENDING / MAX_PENDING_PER_CLIENT {
            for _ in 0..MAX_PENDING_PER_CLIENT {
                f.cp.start_device_login("x", flood(i), Purpose::Enroll).unwrap();
            }
        }
        let (device, _) = f.cp.start_device_login("laptop", IpAddr::from([198, 51, 100, 7]), Purpose::Enroll).unwrap();
        assert_eq!(f.cp.devices.map.lock().unwrap().len(), MAX_PENDING, "the control: the table is full");
        for round in 0..3 {
            for i in 0..MAX_PENDING / MAX_PENDING_PER_CLIENT {
                let _ = f.cp.start_device_login("x", flood(i), Purpose::Enroll);
            }
            for i in 0..100u32 {
                let _ = f.cp.start_device_login("x", IpAddr::from((0x0a00_0000 + round * 1000 + i).to_be_bytes()), Purpose::Enroll);
            }
        }
        assert!(matches!(f.cp.poll_device_login(&device), DevicePoll::Pending), "the waiting login was pushed out");
    }

    /// ISO-Q4, L16, the edge of the one above. With more addresses than the table has places, each
    /// holding one login, a client pushes out whichever waiting login it likes least: once every
    /// client holds one, a new one takes a place from any of them, someone else's included. This
    /// asserts the strict reading (someone's waiting login is never pushed out by others); the
    /// alternative is that the table refuses new logins, which keeps everyone out instead.
    #[tokio::test]
    async fn a_waiting_login_outlasts_clients_with_many_addresses() {
        let f = crate::control::tests::fixture();
        for i in 0..(MAX_PENDING - 1) as u32 {
            f.cp.start_device_login("x", IpAddr::from((0x0a00_0000 + i).to_be_bytes()), Purpose::Enroll).unwrap();
        }
        let (device, _) = f.cp.start_device_login("laptop", IpAddr::from([198, 51, 100, 7]), Purpose::Enroll).unwrap();
        assert!(matches!(f.cp.poll_device_login(&device), DevicePoll::Pending), "the control");
        let mut refused = 0;
        for i in 0..10_000u32 {
            if f.cp.start_device_login("x", IpAddr::from((0x0b00_0000 + i).to_be_bytes()), Purpose::Enroll).is_err() {
                refused += 1;
            }
        }
        assert!(matches!(f.cp.poll_device_login(&device), DevicePoll::Pending), "the waiting login was pushed out ({refused} of the flood refused)");
    }

    /// SEC-023's documented edge, LR-43, ISO-Q4: with 1,001 networks (IPv6 /48s) each holding
    /// one waiting login, the table is full and no network holds more than another, so each
    /// newcomer from yet another network pushes out the oldest login of whichever single holder
    /// the map lists last: someone else's included. This pins what happens today (it passes): the
    /// victim's login, one of the thousand, is gone within 10,000 newcomers (were the choice
    /// uniform, it would survive them with odds of about e^-10), and no newcomer is refused. Whether
    /// that is accepted (an exception) or changed is the auditor's and owner's call.
    #[tokio::test]
    async fn a_thousand_networks_holding_one_login_each_can_push_out_anyones() {
        let net = |i: u32| IpAddr::from(((0x2001_0db8u128 << 96) | (u128::from(i) << 80) | 1).to_be_bytes());
        let f = crate::control::tests::fixture();
        for i in 0..(MAX_PENDING - 1) as u32 {
            f.cp.start_device_login("x", net(i), Purpose::Enroll).unwrap();
        }
        let (device, _) = f.cp.start_device_login("laptop", IpAddr::from([198, 51, 100, 7]), Purpose::Enroll).unwrap();
        assert!(matches!(f.cp.poll_device_login(&device), DevicePoll::Pending), "the control");
        let mut gone_after = None;
        for n in 0..10_000u32 {
            assert!(f.cp.start_device_login("x", net(100_000 + n), Purpose::Enroll).is_ok(), "a newcomer from a network holding nothing is never refused");
            if !matches!(f.cp.poll_device_login(&device), DevicePoll::Pending) {
                gone_after = Some(n + 1);
                break;
            }
        }
        println!("the waiting login was pushed out after {gone_after:?} newcomers from other networks");
        assert!(gone_after.is_some(), "the waiting login outlasted 10,000 newcomers, one network each");
    }

    /// LR-21. A device login approved twice at once (two tabs, or a double click that sends the form
    /// twice) makes one enrollment: the CLI is handed one secret, so a second enrollment would be a
    /// token nobody ever sees that still counts against the person's machines
    /// (`max_agents_per_user`) until it expires. Ten rounds of two approvals released together; each
    /// must add exactly one. The controls: the login is approved, and the CLI gets its secret once.
    #[tokio::test]
    async fn a_login_approved_twice_at_once_makes_one_enrollment() {
        use crate::authz::Role;
        let f = crate::control::tests::fixture();
        let (ann, _) = f.cp.create_user(&Principal::AdminToken, "ann@example.com", "", Role::Member, Some("correct horse battery")).await.unwrap();
        let who = Principal::User { id: ann.id.clone(), role: Role::Member, tags: vec![] };
        let mut added = Vec::new();
        for round in 0..10u8 {
            let (device, code) = f.cp.start_device_login("laptop", IpAddr::from([198, 51, 100, round]), Purpose::Enroll).unwrap();
            let before = f.cp.store.machines_of(&ann.id).unwrap();
            let both = std::sync::Barrier::new(2);
            let answers: Vec<bool> = std::thread::scope(|s| {
                let approve = || {
                    both.wait();
                    f.cp.answer_device_login(&who, &code, true).is_ok()
                };
                let (one, two) = (s.spawn(approve), s.spawn(approve));
                vec![one.join().unwrap(), two.join().unwrap()]
            });
            assert!(answers.contains(&true), "the control: approved ({answers:?})");
            assert!(matches!(f.cp.poll_device_login(&device), DevicePoll::Approved(_)), "the control: the CLI gets its secret");
            assert!(matches!(f.cp.poll_device_login(&device), DevicePoll::Gone), "the control: once");
            added.push(f.cp.store.machines_of(&ann.id).unwrap() - before);
        }
        assert!(added.iter().all(|n| *n == 1), "enrollments each double approval added: {added:?}");
    }

    /// L34, ISO-Q6. A panic while the device logins' lock is held poisons it; later logins have to
    /// keep getting an answer, not panic in turn. The control: a login starts before.
    #[tokio::test]
    async fn a_panic_under_the_device_logins_lock_does_not_stop_every_login() {
        let f = crate::control::tests::fixture();
        let client = IpAddr::from([198, 51, 100, 7]);
        f.cp.start_device_login("laptop", client, Purpose::Enroll).expect("the control");
        let cp = f.cp.clone();
        let poisoned = std::thread::spawn(move || {
            let _map = cp.devices.map.lock().unwrap();
            panic!("a deliberate panic while holding the device logins' lock");
        })
        .join();
        assert!(poisoned.is_err() && f.cp.devices.map.is_poisoned(), "the control: the lock is poisoned");
        let later = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f.cp.start_device_login("laptop", client, Purpose::Enroll).is_ok()));
        assert!(later.is_ok(), "after one panic under the lock, every later device login panics");
    }
}
