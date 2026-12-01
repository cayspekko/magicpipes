//! Single sign-on past the sign-in itself (`docs/USERS.md`, "SSO (OIDC)"): checking sessions with
//! their provider again, signing out there, and the provider the sign-in page goes straight to.
//!
//! A session an OpenID Connect provider signed in keeps the tokens it gave, encrypted with a key
//! derived from `session-key` (`Signer::encrypt`): the refresh token, and the ID token to sign out
//! with. Every `[users] sso_recheck_secs` the server trades each session's refresh token at the
//! provider. If the provider no longer honors it (`invalid_grant`: the person was removed or
//! disabled there, or signed out of everything), the session ends at once and their tag rule
//! matches from that provider go. Otherwise the fresh claims update their tag rules, and the new
//! refresh token is kept. A provider that can't be reached leaves sessions as they are until the
//! next round. GitHub and the proxy have no refresh tokens: their sessions last as long as a
//! session does.
//!
//! With `[users] disable_idle_after_days`, an account that signs in only through single sign-on is
//! disabled once nothing has vouched for it in that long: no sign-in, no re-check its provider
//! answered, no administrator enabling it. Someone a provider dropped never signs in again, so
//! what they left here (API tokens, machines, tags an administrator gave) stops with the account.
//! Anyone else signs in, which enables it again at once; until then their machines serve nothing,
//! so whoever owns one is told by email how to get back in.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use magicpipes_core::unix_now;
use tokio_util::sync::CancellationToken;

use super::{ControlPlane, OrLog};
use crate::mail;
use crate::oidc::{Provider, Refused, Tokens};
use crate::store::RecheckRow;

/// Sessions checked in one round; more wait for the next.
const BATCH: usize = 500;
/// Checks under way at once.
const AT_ONCE: usize = 8;
/// People told their account was disabled, in one hourly round. The rest of the server's hourly
/// mail allowance stays for sign-in links and invitations.
const MAX_TOLD: usize = 100;

impl ControlPlane {
    /// The provider the sign-in page goes straight to, if one does and people can use it.
    pub fn auto_redirect_provider(&self) -> Option<Arc<Provider>> {
        self.oidc_providers().into_iter().find(|p| p.auto_redirect)
    }

    /// Where to send someone signing out of this session to sign out at its provider too, and the
    /// provider's name: only for a provider set to, that says where.
    pub async fn provider_sign_out(&self, cookie: &str, back: &str) -> Option<(String, String)> {
        let (issuer, sealed) = self.store.session_source(cookie).or_log().flatten()?;
        let provider = self.oidc_providers().into_iter().find(|p| p.issuer == issuer && p.sign_out)?;
        let tokens: Tokens = sealed.and_then(|s| self.data.signer().decrypt(&s)).and_then(|plain| serde_json::from_slice(&plain).ok()).unwrap_or_default();
        let url = provider.sign_out_url(tokens.id_token.as_deref(), back).await?;
        Some((url, provider.label.clone()))
    }

    /// Checks sessions with their providers every `sso_recheck_secs`, unless that's 0.
    pub(super) fn start_sso_rechecks(self: &Arc<Self>, shutdown: CancellationToken) {
        let every = self.cfg.users.sso_recheck_secs;
        if every == 0 {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            // A session comes due at most this long after its time.
            let mut tick = tokio::time::interval(Duration::from_secs((every / 4).clamp(5, 300)));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tick.tick() => me.recheck_due().await,
                }
            }
        });
    }

    /// Checks the sessions whose provider last vouched for them a round ago or more.
    async fn recheck_due(&self) {
        let before = unix_now().saturating_sub(i64::try_from(self.cfg.users.sso_recheck_secs).unwrap_or(i64::MAX));
        let due = self.store.sessions_to_recheck(before, BATCH).or_log().unwrap_or_default();
        futures_util::stream::iter(due).for_each_concurrent(AT_ONCE, |row| self.recheck(row)).await;
    }

    async fn recheck(&self, row: RecheckRow) {
        let signer = self.data.signer();
        let tokens: Option<Tokens> = signer.decrypt(&row.tokens).and_then(|plain| serde_json::from_slice(&plain).ok());
        let Some(refresh) = tokens.as_ref().and_then(|t| t.refresh.clone()) else {
            // Sealed with another key, or changed: there's nothing to vouch for it with.
            tracing::warn!(user = %row.user_id, "a session's tokens can't be read, so it ends");
            self.end_sso_session(&row, "its tokens can't be read");
            return;
        };
        // A provider that's gone, or no longer offered, can't be asked; the session lasts its age.
        let Some(provider) = self.oidc_providers().into_iter().find(|p| p.issuer == row.issuer && p.kind.is_oidc()) else {
            self.store.session_rechecked(&row.id_hash, &row.tokens, false).or_log();
            return;
        };
        let Some(subject) = self.store.identity_subject(&row.user_id, &row.issuer).or_log().flatten() else {
            self.end_sso_session(&row, "the account no longer signs in there");
            return;
        };
        let wanted = self.wanted_claims(&row.issuer);
        match provider.refresh(&refresh, &subject, &wanted).await {
            Ok((person, kept)) => {
                if let Some(person) = person {
                    self.match_tag_rules(&row.issuer, &row.user_id, &person.claims);
                }
                if let Ok(plain) = serde_json::to_vec(&kept) {
                    self.store.session_rechecked(&row.id_hash, &signer.encrypt(&plain), true).or_log();
                }
            }
            Err(Refused::Grant) => self.end_sso_session(&row, &format!("{} no longer vouches for it", provider.label)),
            Err(Refused::Unavailable(why)) => {
                tracing::warn!(provider = %provider.id, why = %why.escape_debug(), "couldn't check a session with its provider; trying again next round");
                self.store.session_rechecked(&row.id_hash, &row.tokens, false).or_log();
            }
        }
    }

    /// Disables the accounts nothing has vouched for in `disable_idle_after_days` (hourly), and tells
    /// those who own machines, which stop with it, how to get back in.
    pub(super) fn disable_idle_accounts(self: &Arc<Self>) {
        let days = self.cfg.users.disable_idle_after_days;
        if days == 0 {
            return;
        }
        let before = unix_now().saturating_sub(i64::try_from(days.saturating_mul(86_400)).unwrap_or(i64::MAX));
        let why = format!("no single sign-on in {days} days");
        // The audit entries are written with the change, in one transaction however many there are.
        let idle = self.store.disable_idle(before, &why).or_log().unwrap_or_default();
        if idle.is_empty() {
            return;
        }
        tracing::info!(accounts = idle.len(), "disabled accounts: {why}");
        // Their machines stop, and their tunnel cookies with them.
        self.refresh();
        if !self.mail_on() {
            return;
        }
        let to: Vec<String> = idle.into_iter().filter(|(u, machines)| u.email_verified && *machines > 0).map(|(u, _)| u.email).collect();
        if to.len() > MAX_TOLD {
            tracing::warn!(told = MAX_TOLD, left = to.len() - MAX_TOLD, "too many disabled accounts to email them all");
        }
        let message = mail::account_disabled(&self.cfg.management_url(), days);
        let me = self.clone();
        tokio::spawn(async move {
            for address in to.into_iter().take(MAX_TOLD) {
                if let Err(e) = me.deliver(&address, &message).await {
                    tracing::warn!(error = %e.message.escape_debug(), "couldn't email someone whose account was disabled");
                }
            }
        });
    }

    /// Ends a session its provider stopped vouching for, with the tunnel cookies and connect passes
    /// issued while it lasted (SEC-030's sibling; the person's other sessions stay), and what its
    /// rules gave from there.
    fn end_sso_session(&self, row: &RecheckRow, why: &str) {
        let ended = self.store.end_session_and_what_it_issued(&row.user_id, &row.id_hash).or_log() == Some(true);
        if ended {
            tracing::info!(user = %row.user_id, %why, "ended a session");
            // The server's own doing, which no flood of failed sign-ins pushes out of the log (SEC-087).
            self.audit_as(crate::store::SERVER_ACTOR, "session.ended", &row.user_id, why);
        }
        if self.store.set_rule_matches(&row.user_id, &row.issuer, &[]).or_log() == Some(true) || ended {
            self.refresh();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    use super::*;

    /// What a test's log lines say, as the server's own log would.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// SEC-074's rest, T07-R-4, ASVS 16.4.1, CWE-117: the warning written when an account the
    /// server disabled for going quiet can't be emailed quotes the mail server's reply, which can
    /// hold a bare line feed (lettre ends a reply line only at CRLF). That reply must not start a
    /// line of the server's log of its own. The mail server refuses `MAIL FROM` with
    /// `550 refused<LF>level=ERROR injected=yes`. Control: the warning is written, and the account
    /// was disabled.
    #[tokio::test]
    async fn a_mail_servers_reply_cannot_write_a_line_of_the_log() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                tokio::spawn(async move {
                    let (r, mut c) = c.into_split();
                    let mut lines = BufReader::new(r).lines();
                    let _ = c.write_all(b"220 fake ESMTP\r\n").await;
                    while let Ok(Some(line)) = lines.next_line().await {
                        let verb = line.split(' ').next().unwrap_or("").to_ascii_uppercase();
                        let answer: &[u8] = match verb.as_str() {
                            "EHLO" => b"250-fake\r\n250 8BITMIME\r\n",
                            "MAIL" => b"550 refused\nlevel=ERROR injected=yes\r\n",
                            "QUIT" => b"221 bye\r\n",
                            _ => b"250 ok\r\n",
                        };
                        if c.write_all(answer).await.is_err() || verb == "QUIT" {
                            break;
                        }
                    }
                });
            }
        });
        let dir = crate::control::tests::fixture().stop();
        let extra = format!(
            "[smtp]\nhost = \"127.0.0.1\"\nport = {port}\ntls = \"none\"\nfrom = \"MagicPipes <mp@example.com>\"\n[users]\ndisable_idle_after_days = 30\n"
        );
        let f = crate::control::tests::fixture_in(dir.clone(), &extra);
        assert!(f.cp.mail_on(), "control: mail is on");
        // Ann signs in only through a provider, last a year ago, and owns a machine.
        let c = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
        c.execute("INSERT INTO users (id, email, created_at, email_verified_at) VALUES ('us_ann', 'ann@example.com', 100, 100)", []).unwrap();
        c.execute("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES ('org_default', 'us_ann', 'member', 100)", []).unwrap();
        c.execute("INSERT INTO identities (issuer, subject, user_id, last_login_at) VALUES ('https://idp.example.com', 'ann', 'us_ann', 1000)", []).unwrap();
        c.execute("INSERT INTO agents (id, name, token_hash, created_at, owner_user_id) VALUES ('ag_ann', 'laptop', 'x', 100, 'us_ann')", []).unwrap();
        drop(c);

        let log = Captured::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
        let _scope = tracing::subscriber::set_default(subscriber);
        f.cp.disable_idle_accounts();
        let text = || String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
        let until = std::time::Instant::now() + Duration::from_secs(20);
        while !text().contains("couldn't email someone whose account was disabled") && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let text = text();
        assert!(f.cp.store.user("us_ann").unwrap().unwrap().disabled, "control: Ann's account was disabled");
        assert!(text.contains("couldn't email someone whose account was disabled"), "control: the warning is written: {text:?}");
        let forged: Vec<&str> = text.lines().filter(|l| l.starts_with("level=ERROR")).collect();
        assert!(forged.is_empty(), "the mail server wrote a line of the log: {forged:?}\n{text}");
    }

    /// LR-52, SEC-070's shape, ISO-Q3, ASVS 16.4.2: the entry that says the server ended a session
    /// its provider stopped vouching for (`session.ended`) outlasts a flood of failed sign-ins, which
    /// anyone can cause and which are written as `anonymous`. Ann's session through a provider is
    /// due for its check and its tokens can't be read, so the check ends it; then 100,001
    /// `login.failed` rows as `anonymous` (as in `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins`),
    /// then the hourly prune. Controls: the session ended and the entry is there before the prune,
    /// and the prune did trim the failed sign-ins.
    #[tokio::test]
    async fn the_record_of_an_ended_session_outlasts_a_flood_of_failed_sign_ins() {
        let dir = std::env::temp_dir().join(format!("mp-control-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let f = crate::control::tests::fixture_in(dir.clone(), "");
        let issuer = "https://idp.example.com";
        let c = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
        c.execute("INSERT INTO users (id, email, created_at, email_verified_at) VALUES ('us_ann', 'ann@example.com', 100, 100)", []).unwrap();
        c.execute("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES ('org_default', 'us_ann', 'member', 100)", []).unwrap();
        c.execute("INSERT INTO identities (issuer, subject, user_id, last_login_at) VALUES (?1, 'ann', 'us_ann', 1000)", [issuer]).unwrap();
        drop(c);
        let made = f.cp.store.create_session_through("us_ann", 86_400, issuer, Some(b"sealed with a key nobody has"), true, false, &[issuer.to_string()]).unwrap();
        assert!(made.is_some(), "control: Ann has a session through her provider");
        let c = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
        c.execute("UPDATE sessions SET checked_at = 1 WHERE user_id = 'us_ann'", []).unwrap();
        drop(c);

        f.cp.recheck_due().await;
        let entries = || f.cp.store.audit_entries(1_000_000).unwrap();
        let kept = || entries().iter().any(|a| a.action == "session.ended" && a.resource == "us_ann");
        assert!(kept(), "control: the check ended the session and wrote it down");
        let actor = entries().into_iter().find(|a| a.action == "session.ended").map(|a| a.actor).unwrap_or_default();

        let mut db = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
        let tx = db.transaction().unwrap();
        tx.execute(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100001)
             INSERT INTO audit_log (at, org_id, actor, action, resource, detail)
             SELECT strftime('%s', 'now'), 'org_default', 'anonymous', 'login.failed', 'eve' || i || '@example.com', 'wrong password' FROM n",
            [],
        )
        .unwrap();
        tx.commit().unwrap();
        drop(db);
        let failed = || entries().iter().filter(|a| a.action == "login.failed").count();
        assert_eq!(failed(), 100_001);
        assert!(kept(), "control: still there before the prune");
        f.cp.prune();
        assert!(failed() < 100_001, "control: the prune trimmed the failed sign-ins");
        assert!(kept(), "a flood of failed sign-ins pushed the record of an ended session out of the audit log (written as {actor:?})");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// SEC-087's sibling: an account disabled for going without single sign-on is written as the
    /// server's doing, not `anonymous`, so the same flood doesn't push it out either.
    #[tokio::test]
    async fn an_account_disabled_for_going_idle_is_written_as_the_servers_doing() {
        let dir = std::env::temp_dir().join(format!("mp-control-{}", magicpipes_core::secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let f = crate::control::tests::fixture_in(dir.clone(), "[users]\ndisable_idle_after_days = 30\n");
        let c = rusqlite::Connection::open(dir.join("db.sqlite")).unwrap();
        c.execute("INSERT INTO users (id, email, created_at, email_verified_at) VALUES ('us_ann', 'ann@example.com', 100, 100)", []).unwrap();
        c.execute("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES ('org_default', 'us_ann', 'member', 100)", []).unwrap();
        c.execute("INSERT INTO identities (issuer, subject, user_id, last_login_at) VALUES ('https://idp.example.com', 'ann', 'us_ann', 1000)", []).unwrap();
        drop(c);
        f.cp.disable_idle_accounts();
        assert!(f.cp.store.user("us_ann").unwrap().unwrap().disabled, "control: Ann's account was disabled");
        let entries = f.cp.store.audit_entries(1_000).unwrap();
        let disabled: Vec<_> = entries.iter().filter(|a| a.action == "user.disable" && a.resource == "us_ann").map(|a| a.actor.as_str()).collect();
        assert_eq!(disabled, [crate::store::SERVER_ACTOR]);
        std::fs::remove_dir_all(&dir).ok();
    }
}
