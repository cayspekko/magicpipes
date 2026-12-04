//! Who a single sign-on signs in as (`docs/USERS.md`, "SSO (OIDC)" and "Authenticating proxy"). The
//! protocols are in [`crate::oidc`] and [`crate::proxy_auth`]; here a verified person becomes an
//! account, or doesn't.
//!
//! An identity is `(issuer, subject)`, so an address changing at the provider changes nothing
//! here. A first sign-in reaches an account only through a verified email (any address, on a
//! provider with `trust_email`), in one of these ways: an existing account with that email where
//! the source links by email (`link_by_email`, and always behind a proxy, where an administrator
//! creating the account is how someone is let in), or a new account for an address in
//! `bootstrap_admins` (an administrator), in `allowed_email_domains` (a member), or behind a proxy
//! with `auto_create` (a member). Anyone else is refused. Those lists are the configuration file's
//! plus the Settings page's (`settings`).
//!
//! Anyone who can choose their address at a `trust_email` source can use any address, so one it
//! didn't vouch for doesn't reach an administrator's account, new or existing, unless it also has
//! `allow_unverified_admin`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use magicpipes_core::secret;

use super::users::{Login, clean_name, normalize_email};
use super::{ControlPlane, logged};
use crate::authz::{Principal, Role};
use crate::oidc::{Attempt, Person, Provider, Tokens};
use crate::proxy_auth::ProxyAuth;
use crate::store::UserRow;

/// Of the code exchanges under way at once (`users.max_sign_in_exchanges`, 16; more are told to
/// retry rather than pile up on the provider), those one provider may have: an equal share for
/// each provider configured, and never more than half. However many providers stop answering,
/// they hold only their own shares, and the rest stays for everyone else's sign-ins (SEC-081).
/// With more providers than places each has one, and that no longer follows.
fn share_of(exchanges: usize, providers: usize) -> usize {
    (exchanges / providers.max(1)).clamp(1, (exchanges / 2).max(1))
}

/// Code exchanges under way per provider; an entry per provider with one under way, so bounded by
/// the providers configured.
#[derive(Default)]
pub(super) struct PerProvider(Mutex<HashMap<String, usize>>);

/// A provider's place among the exchanges under way, given back on drop.
pub(super) struct ProviderPlace<'a> {
    of: &'a PerProvider,
    provider: String,
}

impl PerProvider {
    fn take(&self, provider: &str, share: usize) -> Option<ProviderPlace<'_>> {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let n = map.entry(provider.to_string()).or_insert(0);
        if *n >= share {
            return None;
        }
        *n += 1;
        Some(ProviderPlace { of: self, provider: provider.to_string() })
    }
}

impl Drop for ProviderPlace<'_> {
    fn drop(&mut self) {
        let mut map = self.of.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = map.get_mut(&self.provider) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                map.remove(&self.provider);
            }
        }
    }
}
/// Fits in the management listener's request deadline, so the browser gets a page, not a timeout.
const FINISH_TIMEOUT: Duration = Duration::from_secs(12);

/// What the account rules need to know about where a person comes from.
pub(super) struct Source<'a> {
    /// For the audit log and the server's log.
    pub(super) name: String,
    pub(super) issuer: &'a str,
    link_by_email: bool,
    allow_unverified_admin: bool,
    auto_create: bool,
}

impl<'a> From<&'a Provider> for Source<'a> {
    fn from(p: &'a Provider) -> Self {
        Self { name: format!("oidc:{}", p.id), issuer: &p.issuer, link_by_email: p.link_by_email, allow_unverified_admin: p.allow_unverified_admin, auto_create: false }
    }
}

impl<'a> From<&'a ProxyAuth> for Source<'a> {
    fn from(p: &'a ProxyAuth) -> Self {
        Self { name: "proxy".to_string(), issuer: &p.issuer, link_by_email: true, allow_unverified_admin: p.allow_unverified_admin, auto_create: p.auto_create }
    }
}

#[derive(Debug)]
pub enum SignInError {
    /// The provider can't be reached or misbehaves.
    Unavailable,
    /// The browser's attempt doesn't match this answer: expired, another browser, or forged.
    Expired,
    /// The provider's answer failed its checks.
    Refused,
    /// A real person, whom this server doesn't admit. `None`: no verified email to show.
    NotAllowed(Option<String>),
    Busy,
    /// The invitation being accepted is unknown, expired or already used.
    InvitationGone,
    /// The invitation's address got an account some other way meanwhile.
    AccountExists,
    /// This identity at the provider already signs in to another account here.
    IdentityTaken,
    Internal,
}

impl ControlPlane {
    /// The providers people can choose. None behind an authenticating proxy: a session from
    /// anywhere else would end at the next request, which doesn't name its user.
    pub fn oidc_providers(&self) -> Vec<Arc<Provider>> {
        if self.proxy_auth.is_some() { Vec::new() } else { self.sign_in().providers.clone() }
    }

    pub fn oidc_provider(&self, id: &str) -> Option<Arc<Provider>> {
        self.oidc_providers().into_iter().find(|p| p.id == id)
    }

    /// The authenticating proxy, if this server signs people in through one.
    pub fn proxy_auth(&self) -> Option<&ProxyAuth> {
        self.proxy_auth.as_ref()
    }

    /// Takes the proxy's word for `person`. `current`: the user of the session the request came
    /// with. `None` when that's already them, or the new session.
    pub fn proxy_sign_in(&self, proxy: &ProxyAuth, person: &Person, current: Option<&str>) -> Result<Option<Login>, SignInError> {
        let source = Source::from(proxy);
        // Every page request gets here, so a refusal is only worth a line in the log.
        let user = self.sso_account(&source, person).inspect_err(|e| {
            if let SignInError::NotAllowed(email) = e {
                tracing::info!(address = email.as_deref().unwrap_or("none"), "refused someone the authenticating proxy named");
            }
        })?;
        if current == Some(user.id.as_str()) {
            return Ok(None);
        }
        self.sso_session(&source, &user, person, None).map(Some)
    }

    /// Starts a sign-in: where to send the browser, and the cookie to set for the way back.
    pub async fn oidc_start(&self, provider: &Provider, next: Option<&str>, redirect_uri: &str) -> Result<(String, String), SignInError> {
        self.leave_for(provider, Attempt::new(&provider.id, next), redirect_uri).await
    }

    /// As [`Self::oidc_start`], to accept the invitation a code opens with this provider's identity.
    pub async fn oidc_start_invited(&self, provider: &Provider, code: &str, redirect_uri: &str) -> Result<(String, String), SignInError> {
        let invite = self.invitation_digest(code).ok_or(SignInError::InvitationGone)?;
        let mut attempt = Attempt::new(&provider.id, None);
        attempt.invite = Some(invite);
        self.leave_for(provider, attempt, redirect_uri).await
    }

    async fn leave_for(&self, provider: &Provider, attempt: Attempt, redirect_uri: &str) -> Result<(String, String), SignInError> {
        let wanted = self.wanted_claims(&provider.issuer);
        let url = provider.authorization_url(&attempt, redirect_uri, &wanted).await.map_err(|e| {
            tracing::warn!(provider = %provider.id, error = %format!("{e:#}").escape_debug(), "could not start a sign-in");
            SignInError::Unavailable
        })?;
        Ok((url, attempt.seal(self.data.signer())))
    }

    /// The browser's attempt, if it's intact and for this provider.
    pub fn oidc_attempt(&self, provider: &Provider, cookie: &str) -> Option<Attempt> {
        Attempt::open(self.data.signer(), cookie).filter(|a| a.provider == provider.id)
    }

    /// Finishes a sign-in with the provider's answer.
    pub async fn oidc_finish(&self, provider: &Provider, attempt: &Attempt, state: &str, code: &str, iss: Option<&str>, redirect_uri: &str) -> Result<Login, SignInError> {
        // This is what stops another site from signing a browser in to the attacker's account.
        if !secret::constant_time_eq(state.as_bytes(), attempt.state.as_bytes()) {
            return Err(SignInError::Expired);
        }
        // RFC 9207: a mix-up with another provider shows here, if this one says who it is. GitHub's
        // address isn't a promise of what it would call itself, and its callback has its own attempt.
        if provider.kind.is_oidc() && iss.is_some_and(|i| i != provider.issuer) {
            return Err(SignInError::Refused);
        }
        let share = share_of(self.cfg.users.max_sign_in_exchanges, self.sign_in().providers.len());
        let _place = self.oidc_per_provider.take(&provider.id, share).ok_or(SignInError::Busy)?;
        let _permit = self.oidc_exchanges.try_acquire().map_err(|_| SignInError::Busy)?;
        let wanted = self.wanted_claims(&provider.issuer);
        let (person, tokens) = match tokio::time::timeout(FINISH_TIMEOUT, provider.finish(attempt, code, redirect_uri, &wanted)).await {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                tracing::info!(provider = %provider.id, error = %format!("{e:#}").escape_debug(), "a sign-in failed");
                self.audit(&Principal::Anonymous, "login.failed", &format!("oidc:{}", provider.id), "");
                return Err(SignInError::Refused);
            }
            Err(_) => return Err(SignInError::Unavailable),
        };
        let source = Source::from(provider);
        // An invitation's code is the proof here, and what the provider says about the address
        // doesn't matter: it goes to the address the invitation went to.
        if let Some(invite) = &attempt.invite {
            let user = self.accept_invitation_with(invite, &source, &person)?;
            return self.sso_session(&source, &user, &person, Some(&tokens));
        }
        let user = self.sso_account(&source, &person).inspect_err(|e| {
            if let SignInError::NotAllowed(email) = e {
                self.audit(&Principal::Anonymous, "login.failed", &source.name, email.as_deref().unwrap_or(""));
            }
        })?;
        self.sso_session(&source, &user, &person, Some(&tokens))
    }

    /// A new session for someone a single sign-on vouched for. Where it vouched for the account's own
    /// address, that address counts as verified from now on.
    /// `tokens`: what the provider gave, kept encrypted with the session for re-checks and signing
    /// out there.
    fn sso_session(&self, source: &Source, user: &UserRow, person: &Person, tokens: Option<&Tokens>) -> Result<Login, SignInError> {
        // A sign-in that was under way while its provider was removed gives nothing: no session, no
        // verified email, no account enabled again. Checked here so that nothing is prepared for it,
        // and once more in the transaction that makes all three (SEC-046, SEC-092).
        if !self.store.has_provider(source.issuer, &self.fixed_issuers()).map_err(logged(SignInError::Internal))? {
            tracing::info!(source = %source.name, "a sign-in finished after its provider was removed");
            return Err(SignInError::Refused);
        }
        let verify_email = person.vouched_for && !user.email_verified && person.verified_email.as_deref().and_then(normalize_email).as_deref() == Some(user.email.as_str());
        let kept = tokens.filter(|t| !t.is_empty());
        let sealed = kept.and_then(|t| serde_json::to_vec(t).ok()).map(|plain| self.data.signer().encrypt(&plain));
        let rechecks = kept.is_some_and(|t| t.refresh.is_some()) && self.cfg.users.sso_recheck_secs > 0;
        let ttl = self.cfg.users.session_max_age_secs;
        let made = self.store.create_session_through(&user.id, ttl, source.issuer, sealed.as_deref(), rechecks, verify_email, &self.fixed_issuers());
        let Some(made) = made.map_err(logged(SignInError::Internal))? else {
            tracing::info!(source = %source.name, "a sign-in finished after its provider was removed");
            return Err(SignInError::Refused);
        };
        if made.woke {
            self.audit_as(&user.id, "user.enable", &user.id, &format!("signed in again through {}", source.name));
        }
        if made.verified || made.woke {
            // An email-domain tag rule now counts for them (SEC-026); their machines serve again.
            self.refresh();
        }
        // After the session, so that a removal in between ends it and its matches; a match made
        // after that counts for nothing (`Store::set_rule_matches_through`).
        self.match_tag_rules(source.issuer, &user.id, &person.claims);
        let who = Principal::User { id: user.id.clone(), role: user.role, tags: Vec::new() };
        self.audit(&who, "session.login", &user.id, &source.name);
        // Finishing can have removed a temporary password, which was forcing a change.
        Ok(Login { cookie: made.cookie, must_change_password: false })
    }

    /// The account `person` signs in to.
    fn sso_account(&self, source: &Source, person: &Person) -> Result<UserRow, SignInError> {
        let email = person.verified_email.as_deref().and_then(normalize_email);
        let refused = || SignInError::NotAllowed(email.clone());
        // Nothing is written for a sign-in whose provider went while it was under way (SEC-061); the
        // writes below check again, each in its own transaction.
        if !self.store.has_provider(source.issuer, &self.fixed_issuers()).map_err(logged(SignInError::Internal))? {
            tracing::info!(source = %source.name, "a sign-in finished after its provider was removed");
            return Err(SignInError::Refused);
        }
        let known = self.store.identity_user(source.issuer, &person.subject).map_err(logged(SignInError::Internal))?;
        if let Some(user) = known {
            // Going without a sign-in disabled it, and this is one.
            return if user.disabled && !user.disabled_idle { Err(refused()) } else { Ok(user) };
        }
        let Some(address) = email.as_deref() else { return Err(refused()) };
        let may_be_admin = person.vouched_for || source.allow_unverified_admin;
        let unverified = if person.vouched_for { "" } else { " unverified address" };
        if let Some(user) = self.store.user_by_email(address).map_err(logged(SignInError::Internal))? {
            if !source.link_by_email || user.disabled {
                return Err(refused());
            }
            if user.role == Role::Admin && !may_be_admin {
                tracing::warn!(source = %source.name, "refused a sign-in: an unverified address can't take over an administrator's account without allow_unverified_admin");
                return Err(refused());
            }
            if !self.store.link_identity_through(&user.id, source.issuer, &person.subject, &self.fixed_issuers()).map_err(logged(SignInError::Internal))? {
                return Err(refused());
            }
            self.audit_as(&user.id, "user.link", &user.id, &format!("{}{unverified}", source.name));
            self.refresh();
            return Ok(user);
        }
        let rules = self.sign_in();
        let role = if rules.bootstrap_admins.iter().any(|a| a == address) {
            // Refused rather than made a member, or the real administrator could never sign in.
            if !may_be_admin {
                tracing::warn!(source = %source.name, "refused a sign-in: an unverified address can't become an administrator without allow_unverified_admin");
                return Err(refused());
            }
            Role::Admin
        } else if source.auto_create || address.rsplit_once('@').is_some_and(|(_, domain)| rules.allowed_email_domains.iter().any(|d| d == domain)) {
            Role::Member
        } else {
            return Err(refused());
        };
        let name = clean_name(&person.name, 100);
        let id = self
            .store
            .create_sso_user_through(address, &name, role, source.issuer, &person.subject, &self.fixed_issuers())
            .map_err(logged(SignInError::Internal))?
            .ok_or_else(refused)?;
        self.audit_as(&id, "user.create", &id, &format!("{} {}{unverified}", source.name, role.as_str()));
        self.refresh();
        self.store.user(&id).map_err(logged(SignInError::Internal))?.ok_or(SignInError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::tests::with_saved_providers;

    /// SEC-081's rest: a provider's share of the code exchanges shrinks as providers are added,
    /// so that all of them but one, stalled, still leave the last one its share. With one or two
    /// providers it is half, as before; past as many providers as places, one each.
    #[test]
    fn a_providers_share_of_the_exchanges_follows_how_many_there_are() {
        assert_eq!([1, 2, 3, 4, 5, 8, 16, 17, 40].map(|n| share_of(16, n)), [8, 8, 5, 4, 3, 2, 1, 1, 1]);
        assert_eq!(share_of(16, 0), 8, "no provider configured: nothing to share");
        assert_eq!((share_of(2, 1), share_of(2, 3)), (1, 1));
        for providers in 1..=16 {
            let share = share_of(16, providers);
            assert!((providers - 1) * share + share <= 16, "with {providers} providers, the others' {share} each leave the last its {share}");
        }
        // Each provider's count is its own.
        let per = PerProvider::default();
        let held: Vec<_> = (0..5).map(|_| per.take("idp", 5).expect("within its share")).collect();
        assert!(per.take("idp", 5).is_none(), "a sixth for a provider whose share is 5");
        let _other = per.take("idp2", 5).expect("another provider's first");
        drop(held);
        assert!(per.take("idp", 5).is_some(), "its places come back");
    }

    /// What `oidc_finish` does once the provider's token endpoint has answered (`provider.finish`),
    /// in its order: an invitation's code accepts the invitation, otherwise the account rules find or
    /// make the account; then the session.
    fn finish_after_the_exchange(cp: &ControlPlane, provider: &Provider, invite: Option<&str>, person: &Person) -> Result<Login, SignInError> {
        let source = Source::from(provider);
        if let Some(invite) = invite {
            let user = cp.accept_invitation_with(invite, &source, person)?;
            return cp.sso_session(&source, &user, person, None);
        }
        let user = cp.sso_account(&source, person)?;
        cp.sso_session(&source, &user, person, None)
    }

    fn person(subject: &str, email: &str) -> Person {
        Person { subject: subject.into(), verified_email: Some(email.into()), vouched_for: true, name: subject.into(), claims: Default::default() }
    }

    /// LR-31, SEC-046's remainder, ISO-I6. A sign-in whose token exchange finishes after an
    /// administrator removed its provider gives nothing (SEC-046's fix: no session, the control
    /// here), and leaves nothing either: Pat's invitation is not spent on an account nobody can sign
    /// in to, Sam gets no new account through the removed provider's `allowed_email_domains` rule,
    /// and Kim's existing account gets no identity at the removed issuer. The control: through a
    /// provider still there, the same three sign-ins work.
    #[tokio::test]
    async fn a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind() {
        use crate::store::NewInvitation;
        let f = with_saved_providers(&[("one", "https://one.example.test"), ("idp", "https://idp.example.test")], "");
        let admin = Principal::AdminToken;
        f.cp.set_sign_in_rules(&admin, "", "example.com").unwrap();
        for (id, removed) in [("one", false), ("idp", true)] {
            // Held, as a sign-in waiting on the token endpoint holds it.
            let provider = f.cp.oidc_provider(id).expect("the provider");
            let (pat, sam, kim) = (format!("pat-{id}@example.org"), format!("sam-{id}@example.com"), format!("kim-{id}@example.org"));
            let code = format!("mpi_an-invitation-code-for-pat-{id}");
            let digest = secret::sha256_hex(&code);
            let new = NewInvitation { token_hash: &digest, email: &pat, display_name: "Pat", role: Role::Member, tags: &[], created_by: "admin-token", ttl_secs: 3600 };
            f.cp.store.create_invitation(&new).unwrap();
            f.cp.store.create_user(&kim, "", Role::Member, "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA").unwrap().unwrap();
            if removed {
                assert_eq!(f.cp.delete_oidc_provider(&admin, id), Ok(true));
            }
            let invited = finish_after_the_exchange(&f.cp, &provider, Some(&digest), &person(&format!("pat-{id}"), &pat)).map(|_| ());
            let created = finish_after_the_exchange(&f.cp, &provider, None, &person(&format!("sam-{id}"), &sam)).map(|_| ());
            let linked = finish_after_the_exchange(&f.cp, &provider, None, &person(&format!("kim-{id}"), &kim)).map(|_| ());
            let spent = f.cp.store.invitation_by_token(&digest).unwrap().is_none();
            let made = f.cp.store.user_by_email(&sam).unwrap().is_some();
            let identity = f.cp.store.identity_user(&provider.issuer, &format!("kim-{id}")).unwrap().is_some();
            if removed {
                assert!(invited.is_err() && created.is_err() && linked.is_err(), "the control (SEC-046): no session: {invited:?}, {created:?}, {linked:?}");
                assert!(!spent && !made && !identity, "after the provider was removed: invitation spent {spent}, Sam's account made {made}, Kim's identity linked {identity}");
            } else {
                assert!(invited.is_ok() && created.is_ok() && linked.is_ok() && spent && made && identity, "the control: through {id}, still there, all three sign in");
            }
        }
    }

    /// SEC-092, ASVS 6.8, CWE-367. A sign-in refused because its provider was removed after the
    /// first check in `sso_session` and before the session's transaction changes nothing: the
    /// account's email is not marked verified, and an account disabled for going idle stays
    /// disabled. The removal lands in that window through a trigger on the database (a second
    /// connection, as an administrator's request would be another call): the provider's row goes
    /// as the sign-in's first write starts. The control: through a provider still there, the same
    /// sign-in makes a session, verifies the email and enables the account.
    #[test]
    #[ignore = "SEC-092 (open): a sign-in refused for a provider removed mid-way still verifies the email and re-enables the account"]
    fn a_sign_in_refused_as_its_provider_goes_changes_nothing() {
        let f = with_saved_providers(&[("one", "https://one.example.test"), ("idp", "https://idp.example.test")], "");
        for (id, removed) in [("one", false), ("idp", true)] {
            let provider = f.cp.oidc_provider(id).expect("the provider");
            let email = format!("dee-{id}@example.org");
            let user_id = f.cp.store.create_sso_user(&email, "", Role::Member, &provider.issuer, &format!("dee-{id}")).unwrap().unwrap();
            // Idle: no sign-in through a provider for longer than allowed.
            f.cp.store.disable_idle(unix_now_for_tests() + 60, "idle").unwrap();
            let before = f.cp.store.user(&user_id).unwrap().unwrap();
            assert!(before.disabled && before.disabled_idle && !before.email_verified, "the stage: {id}'s account is disabled for going idle, its email unverified");
            if removed {
                let db = rusqlite::Connection::open(f.cp.cfg.data_dir.join("db.sqlite")).unwrap();
                db.execute_batch(&format!(
                    "CREATE TRIGGER provider_goes BEFORE UPDATE ON users WHEN NEW.id = '{user_id}'
                     BEGIN DELETE FROM oidc_providers WHERE issuer = '{}'; END",
                    provider.issuer
                ))
                .unwrap();
            }
            let signed_in = finish_after_the_exchange(&f.cp, &provider, None, &person(&format!("dee-{id}"), &email)).map(|_| ());
            let after = f.cp.store.user(&user_id).unwrap().unwrap();
            if removed {
                assert!(f.cp.store.oidc_provider_rows().unwrap().iter().all(|r| r.id != id), "the stage: the provider went");
                assert!(signed_in.is_err(), "the control (SEC-046): no session after the provider went: {signed_in:?}");
                assert!(
                    !after.email_verified && after.disabled && after.disabled_idle,
                    "a refused sign-in changed the account: email verified {}, disabled {} (idle {})",
                    after.email_verified,
                    after.disabled,
                    after.disabled_idle
                );
            } else {
                assert!(signed_in.is_ok() && after.email_verified && !after.disabled, "the control: through {id}, still there: {signed_in:?}, {after:?}");
            }
        }
    }

    /// SEC-092's fix, staged as its trust test above is, by a trigger that deletes the provider's
    /// row as the sign-in's first write to `users` starts. The verification, the re-enabling and
    /// the session are one transaction now, so that trigger runs inside it: the check at its end
    /// finds no provider and undoes everything, the removal with it (which is why the trust test's
    /// "the provider went" can't hold: in the server, a removal is a call on the same connection
    /// and can't run inside the sign-in's transaction at all). What this test holds: refused, and
    /// nothing changed.
    #[test]
    fn a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing() {
        let f = with_saved_providers(&[("idp", "https://idp.example.test")], "");
        let provider = f.cp.oidc_provider("idp").expect("the provider");
        let email = "dee@example.org";
        let user_id = f.cp.store.create_sso_user(email, "", Role::Member, &provider.issuer, "dee").unwrap().unwrap();
        f.cp.store.disable_idle(unix_now_for_tests() + 60, "idle").unwrap();
        let db = rusqlite::Connection::open(f.cp.cfg.data_dir.join("db.sqlite")).unwrap();
        db.execute_batch(&format!(
            "CREATE TRIGGER provider_goes BEFORE UPDATE ON users WHEN NEW.id = '{user_id}'
             BEGIN DELETE FROM oidc_providers WHERE issuer = '{}'; END",
            provider.issuer
        ))
        .unwrap();
        let signed_in = finish_after_the_exchange(&f.cp, &provider, None, &person("dee", email)).map(|_| ());
        assert!(signed_in.is_err(), "no session after the provider went: {signed_in:?}");
        let after = f.cp.store.user(&user_id).unwrap().unwrap();
        assert!(!after.email_verified && after.disabled && after.disabled_idle, "a refused sign-in changed the account: {after:?}");
        let sessions: i64 = db.query_row("SELECT COUNT(*) FROM sessions WHERE user_id = ?1", [&user_id], |r| r.get(0)).unwrap();
        assert_eq!(sessions, 0);
        db.execute_batch("DROP TRIGGER provider_goes").unwrap();
        let signed_in = finish_after_the_exchange(&f.cp, &provider, None, &person("dee", email)).map(|_| ());
        let after = f.cp.store.user(&user_id).unwrap().unwrap();
        assert!(signed_in.is_ok() && after.email_verified && !after.disabled, "the control: {signed_in:?}, {after:?}");
    }

    fn unix_now_for_tests() -> i64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
    }
}
