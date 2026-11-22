//! Signed codes and cookies that let a signed-in user into a private tunnel's hostname, shared
//! by the management listener (which issues codes) and the data plane (which turns a code into
//! a cookie and checks the cookie on every request).
//!
//! The management cookie never leaves the management host, so a tunnel host gets its own:
//!
//! 1. The tunnel host sets `__Host-mp_state_<nonce>` and sends the browser to
//!    `/auth/tunnel?host=…&state=<nonce>` on the management host. Only a browser's own navigation
//!    gets this redirect, and the cookie's value is a MAC of the host and nonce
//!    ([`Signer::state`]), so a page's script can't start a sign-in whose state it made itself.
//! 2. There, a signed-in user who may connect gets a code, valid for 60 s and bound to the host,
//!    the tunnel that holds it now ([`tunnel_scope`]) and the nonce, and is sent to `https://<host>/.magicpipes/callback#code=…`. The code is in
//!    the fragment, so no server, log or Referer sees it. Sign-in forms never redirect there
//!    directly: browsers apply `form-action 'self'` to a form's redirects, so the management
//!    host answers a sign-in with a page that moves on by itself.
//! 3. The callback page's script posts the code to its own host, which accepts it once, only
//!    with the matching state cookie, and sets `__Host-mp_tunnel`: the user, host and tunnel,
//!    signed, until the session's maximum age; and `__Host-mp_cleared` ([`Signer::cleared`]), which
//!    says this browser's storage for the host was cleared for this tunnel, so later sign-ins
//!    to it leave the application's storage alone.
//!
//! Every request then rechecks the cookie against the current users and tags, so revoking access
//! takes effect at once. Tokens are `kind~user~host~nonce~issued~expires~hmac` with an
//! HMAC-SHA256 over the rest, keyed by `data_dir/session-key` (0600, created on first start).
//!
//! `magicpipes connect` holds a third kind, a connect pass: the user, bound to the management
//! host, which the CLI presents for each connection and the data plane checks the same way.

use std::path::Path;

use hmac::{KeyInit, Mac};
use magicpipes_core::{secret, unix_now};
use sha2::Sha256;

pub const TUNNEL_COOKIE: &str = "__Host-mp_tunnel";
/// Prefix of the per-attempt state cookies, `__Host-mp_state_<nonce>`.
pub const STATE_COOKIE: &str = "__Host-mp_state_";
/// The management host's cookies. Browsers keep them there (`__Host-`), and a tunnel's application
/// never gets one from a client that sends it anyway ([`MANAGEMENT_COOKIES`]).
pub const SESSION_COOKIE: &str = "__Host-mp_session";
pub const CODE_COOKIE: &str = "__Host-mp_code";
pub const OIDC_COOKIE: &str = "__Host-mp_oidc";
pub const MANAGEMENT_COOKIES: [&str; 3] = [SESSION_COOKIE, CODE_COOKIE, OIDC_COOKIE];
/// Set on a private tunnel's host at the end of a sign-in: the browser has been through a sign-in
/// redirect that cleared the origin's storage, for this tunnel (not the name's previous holder).
pub const CLEARED_COOKIE: &str = "__Host-mp_cleared";
/// Paths on every tunnel host that MagicPipes answers itself.
pub const RESERVED_PREFIX: &str = "/.magicpipes/";
pub const CALLBACK_PATH: &str = "/.magicpipes/callback";
pub const CALLBACK_SCRIPT_PATH: &str = "/.magicpipes/callback.js";
pub const LOGOUT_PATH: &str = "/.magicpipes/logout";
pub const CODE_TTL_SECS: i64 = 60;
/// The longest path [`safe_path`] accepts. Also what makes a sign-in's destination fit the attempt
/// cookie, which browsers limit to about 4 KiB.
const MAX_PATH: usize = 2048;

/// When something issued now for a user counts as issued. A revocation ("sign out everywhere", a
/// password change or reset) sets the user's `sessions_valid_after` to the second it happened, and
/// only what was issued after that second counts ([`outlives`]). Whole seconds can't tell what was
/// issued before a revocation in the same second from what came after, so what is issued now counts
/// from the next second if a revocation was in this one: what came before ends, and a sign-in right
/// after still works.
pub fn issued_after(valid_after: i64) -> i64 {
    unix_now().max(valid_after.saturating_add(1))
}

/// What a sign-in code and a tunnel cookie are bound to: the host, and the tunnel that holds it when
/// they're issued. A name passes to a new tunnel (a new id) when it changes hands, or is removed and
/// added again, so what was issued for the earlier one is no use on the next (SEC-027): its visitor
/// signs in again, which is what clears what the name's previous holder left in the browser.
pub fn tunnel_scope(host: &str, tunnel_id: &str) -> String {
    format!("{}/{tunnel_id}", host.to_ascii_lowercase())
}

/// Whether a token's host field is `expected`: a host without case, a tunnel ([`tunnel_scope`])
/// exactly.
fn same_scope(field: &str, expected: &str) -> bool {
    match (field.split_once('/'), expected.split_once('/')) {
        (Some((host, tunnel)), Some((want_host, want_tunnel))) => host.eq_ignore_ascii_case(want_host) && tunnel == want_tunnel,
        (None, None) => field.eq_ignore_ascii_case(expected),
        _ => false,
    }
}

/// Whether something issued at `issued_at` outlives the user's last revocation at `valid_after`.
pub fn outlives(issued_at: i64, valid_after: i64) -> bool {
    issued_at > valid_after
}

#[derive(Clone)]
pub struct Signer {
    key: Vec<u8>,
}

/// What a valid token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    pub user_id: String,
    pub nonce: String,
    pub issued_at: i64,
    /// When it stops counting, as a Unix time.
    pub expires_at: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Code,
    Cookie,
    Pass,
}

impl Kind {
    fn tag(self) -> &'static str {
        match self {
            Kind::Code => "c",
            Kind::Cookie => "t",
            Kind::Pass => "p",
        }
    }
}

impl Signer {
    /// Reads `data_dir/session-key`, creating it on first start.
    pub fn load_or_create(data_dir: &Path) -> anyhow::Result<Self> {
        let path = data_dir.join("session-key");
        let key = match std::fs::read_to_string(&path) {
            Ok(k) => k.trim().to_string(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let k = secret::random_string(64);
                crate::certs::write_private(&path, format!("{k}\n").as_bytes())?;
                k
            }
            Err(e) => return Err(anyhow::anyhow!("reading {}: {e}", path.display())),
        };
        anyhow::ensure!(key.len() >= 32, "{} is too short; delete it to create a new one", path.display());
        Ok(Self { key: key.into_bytes() })
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self { key: secret::random_string(64).into_bytes() }
    }

    /// The key for what's kept encrypted at rest, derived so it's never the signing key itself.
    fn sealing_key(&self) -> ring::aead::LessSafeKey {
        use sha2::Digest;
        let derived = Sha256::new().chain_update(b"magicpipes provider tokens\0").chain_update(&self.key).finalize();
        ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &derived).expect("a 256-bit key"))
    }

    /// Encrypts something kept at rest, such as a provider's tokens for a session (AES-256-GCM,
    /// a random nonce first), so that a copy of the database alone can't use it.
    pub fn encrypt(&self, plain: &[u8]) -> Vec<u8> {
        self.encrypt_for(b"tokens", plain)
    }

    /// What [`Self::encrypt`] sealed; `None` if it's been changed, or was sealed with another key.
    pub fn decrypt(&self, sealed: &[u8]) -> Option<Vec<u8>> {
        self.decrypt_for(b"tokens", sealed)
    }

    /// As [`Self::encrypt`], bound to `what` it is (its purpose and owner), so it opens only as that:
    /// someone who can write to the database can't move it to another account.
    pub fn encrypt_for(&self, what: &[u8], plain: &[u8]) -> Vec<u8> {
        use ring::rand::SecureRandom;
        let mut nonce = [0u8; ring::aead::NONCE_LEN];
        ring::rand::SystemRandom::new().fill(&mut nonce).expect("the system's randomness");
        let mut sealed = plain.to_vec();
        self.sealing_key()
            .seal_in_place_append_tag(ring::aead::Nonce::assume_unique_for_key(nonce), ring::aead::Aad::from(what), &mut sealed)
            .expect("sealing fits in memory");
        [nonce.as_slice(), &sealed].concat()
    }

    /// What [`Self::encrypt_for`] sealed as `what`.
    pub fn decrypt_for(&self, what: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (nonce, rest) = sealed.split_at_checked(ring::aead::NONCE_LEN)?;
        let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut buf = rest.to_vec();
        let plain = self.sealing_key().open_in_place(nonce, ring::aead::Aad::from(what), &mut buf).ok()?;
        Some(plain.to_vec())
    }

    fn mac(&self, payload: &str) -> String {
        let mut m = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(&self.key).expect("HMAC takes any key length");
        m.update(payload.as_bytes());
        m.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    #[cfg(test)]
    fn issue(&self, kind: Kind, user_id: &str, host: &str, nonce: &str, ttl_secs: i64) -> String {
        self.issue_at(kind, user_id, host, nonce, unix_now(), ttl_secs)
    }

    /// Issued at `issued` (see [`issued_after`]), lasting `ttl_secs` from now.
    fn issue_at(&self, kind: Kind, user_id: &str, host: &str, nonce: &str, issued: i64, ttl_secs: i64) -> String {
        let payload = format!("{}~{user_id}~{host}~{nonce}~{issued}~{}", kind.tag(), unix_now().saturating_add(ttl_secs));
        let mac = self.mac(&payload);
        format!("{payload}~{mac}")
    }

    /// `payload`, signed. It must start with its own kind and may not contain anything a cookie
    /// can't hold.
    pub fn seal(&self, payload: &str) -> String {
        format!("{payload}~{}", self.mac(payload))
    }

    /// What [`Signer::seal`] was given, if the signature is good.
    pub fn open<'a>(&self, sealed: &'a str) -> Option<&'a str> {
        let (payload, mac) = sealed.rsplit_once('~')?;
        secret::constant_time_eq(self.mac(payload).as_bytes(), mac.as_bytes()).then_some(payload)
    }

    /// The value of a sign-in attempt's state cookie on `host`: only the server can make it, so a
    /// state cookie a page or an application set for a nonce of its choosing doesn't count.
    pub fn state(&self, host: &str, nonce: &str) -> String {
        self.mac(&format!("s~{}~{nonce}", host.to_ascii_lowercase()))
    }

    /// The value of [`CLEARED_COOKIE`] for `tunnel_id` on `host`. A tunnel's id is new when a name
    /// changes hands, so a browser that signed in to the name's previous tunnel holds no valid one.
    pub fn cleared(&self, host: &str, tunnel_id: &str) -> String {
        self.mac(&format!("v~{}~{tunnel_id}", host.to_ascii_lowercase()))
    }

    /// A one-time code for `host` (for a tunnel: [`tunnel_scope`]), bound to the browser's state
    /// nonce, for a user whose sessions count from `valid_after`.
    pub fn code_after(&self, user_id: &str, host: &str, nonce: &str, valid_after: i64) -> String {
        self.issue_at(Kind::Code, user_id, host, nonce, issued_after(valid_after), CODE_TTL_SECS)
    }

    /// The cookie for `host` (for a tunnel: [`tunnel_scope`]), for a user whose sessions count from
    /// `valid_after`.
    pub fn cookie_after(&self, user_id: &str, host: &str, ttl_secs: i64, valid_after: i64) -> String {
        self.issue_at(Kind::Cookie, user_id, host, "-", issued_after(valid_after), ttl_secs)
    }

    #[cfg(test)]
    pub fn code(&self, user_id: &str, host: &str, nonce: &str) -> String {
        self.code_after(user_id, host, nonce, 0)
    }

    #[cfg(test)]
    pub fn cookie(&self, user_id: &str, host: &str, ttl_secs: i64) -> String {
        self.cookie_after(user_id, host, ttl_secs, 0)
    }

    fn verify(&self, kind: Kind, token: &str, host: &str) -> Option<Claims> {
        self.verify_with(kind, token, |h| same_scope(h, host)).map(|(claims, _)| claims)
    }

    /// A valid token of `kind` whose host field `fits`, and that field.
    fn verify_with<'t>(&self, kind: Kind, token: &'t str, fits: impl Fn(&str) -> bool) -> Option<(Claims, &'t str)> {
        let (payload, mac) = token.rsplit_once('~')?;
        if !secret::constant_time_eq(self.mac(payload).as_bytes(), mac.as_bytes()) {
            return None;
        }
        let parts: Vec<&str> = payload.split('~').collect();
        let [k, user, h, nonce, issued, expires] = parts.as_slice() else { return None };
        let (issued, expires): (i64, i64) = (issued.parse().ok()?, expires.parse().ok()?);
        let ok = *k == kind.tag() && fits(h) && expires >= unix_now() && user.starts_with("us_");
        ok.then(|| (Claims { user_id: user.to_string(), nonce: nonce.to_string(), issued_at: issued, expires_at: expires }, *h))
    }

    pub fn verify_code(&self, token: &str, host: &str) -> Option<Claims> {
        self.verify(Kind::Code, token, host)
    }

    /// The gate uses [`Self::verify_cookie_on_host`], which also says whose cookie it is.
    #[cfg(test)]
    pub fn verify_cookie(&self, token: &str, host: &str) -> Option<Claims> {
        self.verify(Kind::Cookie, token, host)
    }

    /// A tunnel cookie for `host`, whichever tunnel (or none, as 0.2.0 issued them) it was issued
    /// for, and whether that is `tunnel_id`. Only for saying who someone is; one for another
    /// tunnel admits nobody (SEC-027).
    pub fn verify_cookie_on_host(&self, token: &str, host: &str, tunnel_id: &str) -> Option<(Claims, bool)> {
        let on_host = |h: &str| h.split_once('/').map_or(h, |(h, _)| h).eq_ignore_ascii_case(host);
        let (claims, field) = self.verify_with(Kind::Cookie, token, on_host)?;
        let this_tunnel = same_scope(field, &tunnel_scope(host, tunnel_id));
        Some((claims, this_tunnel))
    }

    /// A connect pass for `magicpipes connect`, bound to the management host, for a user whose
    /// sessions count from `valid_after`. Each is distinct.
    pub fn pass_after(&self, user_id: &str, management_host: &str, ttl_secs: i64, valid_after: i64) -> String {
        self.issue_at(Kind::Pass, user_id, management_host, &secret::random_string(16), issued_after(valid_after), ttl_secs)
    }

    #[cfg(test)]
    pub fn pass(&self, user_id: &str, management_host: &str, ttl_secs: i64) -> String {
        self.pass_after(user_id, management_host, ttl_secs, 0)
    }

    pub fn verify_pass(&self, token: &str, management_host: &str) -> Option<Claims> {
        self.verify(Kind::Pass, token, management_host)
    }
}

/// A user id or nonce safe to put in a token.
pub fn token_safe(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// A place to send a browser next, only if it stays on this host: a path, never `//host`, `/\\host`
/// (browsers read that the same way) or a scheme. Browsers drop tabs and newlines before they parse
/// an address, so control characters are out too.
pub fn safe_path(path: Option<&str>) -> Option<&str> {
    path.filter(|p| p.starts_with('/') && !p.starts_with("//") && !p.contains('\\') && p.len() <= MAX_PATH && !p.chars().any(char::is_control))
}

/// The value of cookie `name` in a request.
pub fn cookie<'a>(headers: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_kept_encrypted_opens_only_unchanged_and_with_its_key() {
        let s = Signer::for_tests();
        let sealed = s.encrypt(b"refresh token");
        assert_eq!(s.decrypt(&sealed).as_deref(), Some(b"refresh token".as_slice()));
        assert_ne!(s.encrypt(b"refresh token"), sealed, "a fresh nonce each time");
        assert!(!sealed.windows(7).any(|w| w == b"refresh"), "not in the clear");
        let mut changed = sealed.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(s.decrypt(&changed), None);
        assert_eq!(Signer::for_tests().decrypt(&sealed), None, "another server's key");
        assert_eq!(s.decrypt(&sealed[..5]), None);
        // Bound to what it is: another account's, or a session's tokens, don't open as it.
        let key = s.encrypt_for(b"totp\0us_a", b"key");
        assert_eq!(s.decrypt_for(b"totp\0us_a", &key).as_deref(), Some(b"key".as_slice()));
        assert_eq!(s.decrypt_for(b"totp\0us_b", &key), None);
        assert_eq!(s.decrypt(&key), None);
    }

    #[test]
    fn a_browser_is_only_sent_to_paths_on_this_host() {
        for ok in ["/", "/a?b=c", "/a/b#c", "/%5Cevil", "/.magicpipes/x"] {
            assert_eq!(safe_path(Some(ok)), Some(ok));
        }
        for bad in ["", "a", "//evil.example/", "https://evil.example/", "/\\evil", "\\\\evil", "/a\\b", "/\t/evil.example", "/a\nb", " /a"] {
            assert_eq!(safe_path(Some(bad)), None, "{bad:?}");
        }
        assert_eq!(safe_path(None), None);
        let at_limit = format!("/{}", "a".repeat(MAX_PATH - 1));
        assert!(safe_path(Some(&at_limit)).is_some());
        assert_eq!(safe_path(Some(&format!("{at_limit}a"))), None);
    }

    /// SEC-015. Whole seconds: what was issued in the second of a revocation, before it, ends with
    /// it; what is issued after it, in the same second, counts from the next one and outlives it.
    #[test]
    fn a_revocation_ends_what_its_own_second_issued_before_it() {
        let s = Signer::for_tests();
        let before = s.verify_cookie(&s.cookie_after("us_ann", "h.t", 60, 0), "h.t").unwrap().issued_at;
        let revoked_at = before;
        assert!(!outlives(before, revoked_at), "issued in the revocation's second, before it");
        let after = s.verify_cookie(&s.cookie_after("us_ann", "h.t", 60, revoked_at), "h.t").unwrap().issued_at;
        assert!(outlives(after, revoked_at) && after <= unix_now() + 1, "issued after it: {after}");
        let pass = s.verify_pass(&s.pass_after("us_ann", "m.t", 60, revoked_at), "m.t").unwrap();
        assert!(outlives(pass.issued_at, revoked_at));
        let code = s.verify_code(&s.code_after("us_ann", "h.t", "n", revoked_at), "h.t").unwrap();
        assert!(outlives(code.issued_at, revoked_at));
        // Long after a revocation, what is issued counts from now.
        assert!(issued_after(revoked_at - 3600) >= before && issued_after(revoked_at - 3600) <= unix_now());
    }

    #[test]
    fn tokens_are_bound_to_kind_host_and_key() {
        let s = Signer::for_tests();
        let code = s.code("us_ann", "app.t.test", "nonce1");
        let c = s.verify_code(&code, "APP.t.test").unwrap();
        assert_eq!((c.user_id.as_str(), c.nonce.as_str()), ("us_ann", "nonce1"));
        assert!(s.verify_code(&code, "other.t.test").is_none(), "another host");
        assert!(s.verify_cookie(&code, "app.t.test").is_none(), "a code is not a cookie");
        assert!(Signer::for_tests().verify_code(&code, "app.t.test").is_none(), "another key");
        let forged = code.replace("us_ann", "us_bob");
        assert!(s.verify_code(&forged, "app.t.test").is_none(), "tampered");
        let expired = s.issue(Kind::Cookie, "us_ann", "app.t.test", "-", -1);
        assert!(s.verify_cookie(&expired, "app.t.test").is_none());
        let cookie = s.cookie("us_ann", "app.t.test", 3600);
        assert_eq!(s.verify_cookie(&cookie, "app.t.test").unwrap().user_id, "us_ann");
        assert!(s.verify_cookie("garbage", "app.t.test").is_none());
        let pass = s.pass("us_ann", "m.t.test", 3600);
        assert_eq!(s.verify_pass(&pass, "m.t.test").unwrap().user_id, "us_ann");
        assert_ne!(pass, s.pass("us_ann", "m.t.test", 3600), "each pass is distinct");
        assert!(s.verify_cookie(&pass, "m.t.test").is_none(), "a pass is not a cookie");
        assert!(s.verify_pass(&s.cookie("us_ann", "m.t.test", 3600), "m.t.test").is_none(), "a cookie is not a pass");
        assert!(s.verify_pass(&pass, "other.t.test").is_none(), "another server");
        assert!(token_safe("us_Ab1-x") && !token_safe("a~b") && !token_safe(""));
    }

    /// SEC-027. A code or cookie issued for one tunnel on a host is no use for the next tunnel that
    /// holds it, nor one for the host alone (as issued before); the host is still compared without
    /// case, the tunnel exactly.
    #[test]
    fn codes_and_cookies_are_bound_to_their_tunnel() {
        let s = Signer::for_tests();
        let (first, next) = (tunnel_scope("App.t.test", "tn_Ab1"), tunnel_scope("app.t.test", "tn_Zz9"));
        assert_eq!(first, "app.t.test/tn_Ab1");
        let cookie = s.cookie("us_ann", &first, 3600);
        assert!(s.verify_cookie(&cookie, &tunnel_scope("APP.t.test", "tn_Ab1")).is_some(), "the control");
        assert!(s.verify_cookie(&cookie, &next).is_none(), "the name's next tunnel");
        assert!(s.verify_cookie(&cookie, &tunnel_scope("app.t.test", "tn_ab1")).is_none(), "a tunnel id is compared exactly");
        assert!(s.verify_cookie(&cookie, "app.t.test").is_none());
        assert!(s.verify_cookie(&s.cookie("us_ann", "app.t.test", 3600), &first).is_none(), "one issued for the host alone");
        let code = s.code("us_ann", &first, "n1");
        assert!(s.verify_code(&code, &first).is_some() && s.verify_code(&code, &next).is_none());
        // Who it names, on the host, and whether it's this tunnel's.
        assert_eq!(s.verify_cookie_on_host(&cookie, "app.t.test", "tn_Ab1").map(|(c, t)| (c.user_id, t)), Some(("us_ann".into(), true)));
        assert_eq!(s.verify_cookie_on_host(&cookie, "app.t.test", "tn_Zz9").map(|(_, t)| t), Some(false));
        assert!(s.verify_cookie_on_host(&cookie, "other.t.test", "tn_Ab1").is_none());
        assert!(s.verify_cookie_on_host(&code, "app.t.test", "tn_Ab1").is_none(), "a code is no cookie");
    }

    /// ISO-I3. Everything signed with the session key opens only as the kind it was signed as: a
    /// sign-in code, a tunnel cookie, a connect pass, and what [`Signer::seal`] signs for others (an
    /// OpenID Connect attempt `o~`, a TOTP setup `n~`, the note between a password and a code
    /// `k~`). Each is presented as each other kind. The controls: each opens as itself.
    #[test]
    fn every_signed_kind_opens_only_as_itself() {
        let s = Signer::for_tests();
        let (host, mgmt) = ("app.t.test", "m.t.test");
        let later = unix_now() + 600;
        let attempt = crate::oidc::Attempt::new("google", Some("/next")).seal(&s);
        let tokens: Vec<(&str, String)> = vec![
            ("code", s.code("us_ann", host, "nonce1")),
            ("cookie", s.cookie("us_ann", host, 3600)),
            ("pass", s.pass("us_ann", mgmt, 3600)),
            ("cookie for the management host", s.cookie("us_ann", mgmt, 3600)),
            ("oidc", attempt),
            ("totp setup", s.seal(&format!("n~us_ann~{later}~JBSWY3DPEHPK3PXP"))),
            ("pending sign-in", s.seal(&format!("k~us_ann~{}~{later}", unix_now()))),
        ];
        let mut wrong = Vec::new();
        for (what, t) in &tokens {
            let as_code = s.verify_code(t, host).is_some();
            let as_cookie = s.verify_cookie(t, host).is_some() || s.verify_cookie(t, mgmt).is_some();
            let as_pass = s.verify_pass(t, mgmt).is_some() || s.verify_pass(t, host).is_some();
            let as_oidc = crate::oidc::Attempt::open(&s, t).is_some();
            let kind = s.open(t).and_then(|p| p.split('~').next());
            let as_totp = kind == Some("n");
            let as_pending = kind == Some("k");
            let opened: Vec<&str> = [("code", as_code), ("cookie", as_cookie), ("pass", as_pass), ("oidc", as_oidc), ("totp setup", as_totp), ("pending sign-in", as_pending)]
                .into_iter()
                .filter(|(_, ok)| *ok)
                .map(|(k, _)| k)
                .collect();
            let want: &[&str] = match *what {
                "cookie for the management host" => &["cookie"],
                w => &[w][..],
            };
            if opened != want {
                wrong.push(format!("{what} opened as {opened:?}"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
        // Bound to the host: a cookie for the management host is no cookie for a tunnel.
        assert!(s.verify_cookie(&s.cookie("us_ann", mgmt, 3600), host).is_none());
        // No field a user or a browser chooses can carry the separator into a token: the state
        // nonce and the user id are checked with `token_safe`, a host is a DNS name.
        for bad in ["a~b", "a b", "a;b", "a=b", "", &"a".repeat(65)] {
            assert!(!token_safe(bad), "{bad:?}");
        }
    }

    /// ISO-I2. A sign-in code lasts its 60 seconds and no more; a cookie its own time.
    #[test]
    fn a_code_lasts_its_time_only() {
        let s = Signer::for_tests();
        let fresh = s.issue(Kind::Code, "us_ann", "app.t.test", "n", CODE_TTL_SECS);
        assert!(s.verify_code(&fresh, "app.t.test").is_some(), "the control");
        let late = s.issue(Kind::Code, "us_ann", "app.t.test", "n", -1);
        assert!(s.verify_code(&late, "app.t.test").is_none());
        let (payload, _) = fresh.rsplit_once('~').unwrap();
        let parts: Vec<&str> = payload.split('~').collect();
        let (issued, expires): (i64, i64) = (parts[4].parse().unwrap(), parts[5].parse().unwrap());
        assert_eq!(expires - issued, 60);
    }

    #[test]
    fn the_key_survives_restarts() {
        let dir = std::env::temp_dir().join(format!("mp-key-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let a = Signer::load_or_create(&dir).unwrap();
        let b = Signer::load_or_create(&dir).unwrap();
        assert!(b.verify_cookie(&a.cookie("us_x", "h.t", 60), "h.t").is_some());
        std::fs::remove_dir_all(dir).ok();
    }
}
