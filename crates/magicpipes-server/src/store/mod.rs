//! SQLite persistence (control plane only — the data plane never touches the database).
//!
//! Secrets are stored as SHA-256 digests (passwords as Argon2id hashes, computed by the caller).
//! All queries are short; callers hold the connection mutex only for the duration of one
//! statement or transaction. Users, sessions, API tokens and the audit log are in [`users`].

mod email;
mod held;
mod history;
mod hostnames;
mod notify;
mod rules;
mod settings;
mod ssh_keys;
mod tags;
mod totp;
mod users;

pub use email::{AcceptWith, Accepted, InvitationRow, Invited, LinkPurpose, NewInvitation, SmtpRow};
pub use held::HeldName;
pub use history::AlertRow;
pub use hostnames::{HostnameRow, MAX_HOSTNAMES};
pub use notify::{AlertEmail, MAX_WEBHOOKS, WebhookRow};
pub use rules::{ANY_SOURCE, EMAIL_DOMAIN, MAX_TAG_RULES, NewRule, NotAdded, TagRuleRow};
pub use ssh_keys::{AddedSshKey, NewSshKey, SshKeyRow};
pub use settings::{MAX_OIDC_PROVIDERS, MAX_SIGN_IN_RULES, OidcProviderRow, SignInRules};
pub use tags::{EnrollmentSpec, MAX_TAGS, TagRow};
pub use users::{ApiTokenRow, LOCAL_ISSUER, MAX_API_TOKENS_PER_USER, RecheckRow, UserRow};

use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::Context;
use magicpipes_core::proto::{Kind, Visibility};
use magicpipes_core::{secret, unix_now};
use rusqlite::{Connection, OptionalExtension, params};

/// The audit log's actor for what the server does on its own (a dropped report, a session its
/// provider stopped vouching for, an account disabled for going without single sign-on). Not
/// `anonymous`, which failed sign-ins share and anyone can make the largest writer, so the prune
/// would take it first (SEC-070, SEC-066, SEC-087). No user or machine id looks like it.
pub const SERVER_ACTOR: &str = "server";

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone)]
pub struct TunnelRow {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub agent_id: String,
    pub target: String,
    pub created_at: i64,
    pub kind: Kind,
    /// Port tunnels only.
    pub public_port: Option<u16>,
    /// Port tunnels: allowed client networks (canonical CIDRs); empty = anyone.
    pub allow: Vec<String>,
    pub visibility: Visibility,
    /// Its tags (sorted), including its owner's personal tag.
    pub tags: Vec<String>,
    /// Does the server check its app on its own (`add --no-check` turns it off)?
    pub checks: bool,
    /// HTTP tunnels: the path a check requests.
    pub check_path: String,
    /// Private HTTP tunnels: pages of other origins may send unsafe requests and WebSocket
    /// handshakes as the visitor (`add --allow-cross-site`); off, the edge rule refuses them.
    pub cross_site: bool,
    /// What Apps calls it, if not its name; set by whoever manages it.
    pub title: Option<String>,
    /// A line under its title in Apps.
    pub description: Option<String>,
    /// A website (phase 15d-2), an SSH machine or a desktop (protocol 18): reached only through
    /// `magicpipes up` (`client_only`), with `visibility` private. Read as set when it can't be
    /// read: the more closed level.
    pub client_only: bool,
}

#[derive(Debug, Clone)]
pub struct AgentRow {
    pub id: String,
    pub name: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    /// `None`: a service agent, managed by administrators.
    pub owner_user_id: Option<String>,
    /// May its tunnels be public?
    pub allow_public: bool,
    /// Are its tunnels private unless asked otherwise?
    pub default_private: bool,
    /// Several runs of it may serve at once (replicas), each the tunnels it registered. Otherwise
    /// a run that connects replaces the one before.
    pub replicas: bool,
}

/// The schema, applied in order and tracked in `user_version`. Append only: a released
/// migration never changes. The list was restarted on 2026-11-03 (the tag model was replaced);
/// databases written before then are refused and must be deleted.
const MIGRATIONS: &[&str] = &[
    // 1: the whole schema. One organization for now; account and tag rows name it so more can
    // come without another rewrite. Every tag reference points at the registry, so deleting a tag
    // removes it everywhere through the cascade.
    r#"
    CREATE TABLE admin_tokens (
        id          TEXT PRIMARY KEY,
        token_hash  TEXT NOT NULL UNIQUE,
        created_at  INTEGER NOT NULL
    );
    CREATE TABLE orgs (
        id          TEXT PRIMARY KEY,
        name        TEXT NOT NULL,
        created_at  INTEGER NOT NULL
    );
    INSERT INTO orgs (id, name, created_at) VALUES ('org_default', 'default', CAST(strftime('%s', 'now') AS INTEGER));
    CREATE TABLE users (
        id                   TEXT PRIMARY KEY,
        email                TEXT NOT NULL,
        email_verified_at    INTEGER,
        display_name         TEXT NOT NULL DEFAULT '',
        disabled_at          INTEGER,
        sessions_valid_after INTEGER NOT NULL DEFAULT 0,
        created_at           INTEGER NOT NULL
    );
    CREATE TABLE identities (
        issuer        TEXT NOT NULL,
        subject       TEXT NOT NULL,
        user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        last_login_at INTEGER,
        PRIMARY KEY (issuer, subject)
    );
    CREATE INDEX identities_user ON identities(user_id);
    CREATE TABLE memberships (
        org_id      TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
        user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role        TEXT NOT NULL CHECK (role IN ('admin', 'member')),
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (org_id, user_id)
    );
    CREATE TABLE passwords (
        user_id     TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        hash        TEXT NOT NULL,
        must_change INTEGER NOT NULL DEFAULT 1,
        updated_at  INTEGER NOT NULL
    );
    CREATE TABLE sessions (
        id_hash     TEXT PRIMARY KEY,
        user_id     TEXT REFERENCES users(id) ON DELETE CASCADE,
        org_id      TEXT NOT NULL,
        csrf        TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL
    );
    CREATE INDEX sessions_user ON sessions(user_id);
    CREATE TABLE api_tokens (
        id           TEXT PRIMARY KEY,
        token_hash   TEXT NOT NULL UNIQUE,
        user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        org_id       TEXT NOT NULL,
        name         TEXT NOT NULL,
        created_at   INTEGER NOT NULL,
        expires_at   INTEGER,
        last_used_at INTEGER
    );
    CREATE INDEX api_tokens_user ON api_tokens(user_id);
    CREATE TABLE audit_log (
        id          INTEGER PRIMARY KEY,
        at          INTEGER NOT NULL,
        org_id      TEXT NOT NULL,
        actor       TEXT NOT NULL,
        action      TEXT NOT NULL,
        resource    TEXT NOT NULL,
        detail      TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX audit_log_at ON audit_log(at);

    -- Tags label users, agents and tunnels. A user and a tunnel sharing a tag with `access`
    -- set is the only way into a private tunnel. A tag with `user_id` is that user's personal
    -- tag: the server creates it with the account and puts it on the tunnels of their machines.
    CREATE TABLE tags (
        org_id      TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
        name        TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        access      INTEGER NOT NULL DEFAULT 1,
        user_id     TEXT UNIQUE REFERENCES users(id) ON DELETE CASCADE,
        created_by  TEXT,
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (org_id, name)
    );
    CREATE TABLE user_tags (
        org_id      TEXT NOT NULL,
        user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        tag         TEXT NOT NULL,
        assigned_by TEXT,
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (org_id, user_id, tag),
        FOREIGN KEY (org_id, tag) REFERENCES tags(org_id, name) ON DELETE CASCADE
    );

    -- A personal agent (`owner_user_id` set) acts with its owner's tags; only service agents
    -- have tags of their own.
    CREATE TABLE agents (
        id              TEXT PRIMARY KEY,
        name            TEXT NOT NULL,
        token_hash      TEXT NOT NULL,
        created_at      INTEGER NOT NULL,
        last_seen_at    INTEGER,
        org_id          TEXT NOT NULL DEFAULT 'org_default',
        owner_user_id   TEXT REFERENCES users(id),
        allow_public    INTEGER NOT NULL DEFAULT 1,
        default_private INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE agent_tags (
        agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        org_id      TEXT NOT NULL,
        tag         TEXT NOT NULL,
        PRIMARY KEY (agent_id, tag),
        FOREIGN KEY (org_id, tag) REFERENCES tags(org_id, name) ON DELETE CASCADE
    );
    CREATE TABLE enrollments (
        token_hash      TEXT PRIMARY KEY,
        created_at      INTEGER NOT NULL,
        expires_at      INTEGER NOT NULL,
        used_at         INTEGER,
        agent_id        TEXT,
        org_id          TEXT NOT NULL DEFAULT 'org_default',
        created_by      TEXT,
        owner_user_id   TEXT,
        allow_public    INTEGER NOT NULL DEFAULT 1,
        default_private INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE enrollment_tags (
        token_hash  TEXT NOT NULL REFERENCES enrollments(token_hash) ON DELETE CASCADE,
        org_id      TEXT NOT NULL,
        tag         TEXT NOT NULL,
        PRIMARY KEY (token_hash, tag),
        FOREIGN KEY (org_id, tag) REFERENCES tags(org_id, name) ON DELETE CASCADE
    );

    -- Port tunnels keep a hostname `<name>.<base_domain>` (names are unique across kinds) that
    -- is never routed or given a certificate.
    CREATE TABLE tunnels (
        id          TEXT PRIMARY KEY,
        name        TEXT NOT NULL UNIQUE,
        hostname    TEXT NOT NULL UNIQUE,
        agent_id    TEXT NOT NULL REFERENCES agents(id),
        target      TEXT NOT NULL,
        created_at  INTEGER NOT NULL,
        kind        TEXT NOT NULL DEFAULT 'http',
        public_port INTEGER,
        allow       TEXT NOT NULL DEFAULT '',
        visibility  TEXT NOT NULL DEFAULT 'private' CHECK (visibility IN ('public', 'private'))
    );
    CREATE UNIQUE INDEX tunnels_public_port ON tunnels(kind, public_port) WHERE public_port IS NOT NULL;
    CREATE TABLE tunnel_tags (
        tunnel_id   TEXT NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
        org_id      TEXT NOT NULL,
        tag         TEXT NOT NULL,
        PRIMARY KEY (tunnel_id, tag),
        FOREIGN KEY (org_id, tag) REFERENCES tags(org_id, name) ON DELETE CASCADE
    );
    "#,
    // 2: custom hostnames. An administrator registers a hostname outside `<name>.<base_domain>`
    // and assigns it to a user (for their machines) or to a service agent; only that machine
    // may serve it. Assignments go with their user or agent.
    r#"
    CREATE TABLE hostnames (
        hostname      TEXT PRIMARY KEY,
        org_id        TEXT NOT NULL DEFAULT 'org_default',
        owner_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        agent_id      TEXT REFERENCES agents(id) ON DELETE CASCADE,
        created_by    TEXT,
        created_at    INTEGER NOT NULL,
        CHECK ((owner_user_id IS NULL) != (agent_id IS NULL))
    );
    "#,
    // 3: one account per email. Single sign-on creates accounts as well as administrators do, and
    // a person must not end up with two.
    r#"
    CREATE UNIQUE INDEX users_email ON users(email);
    "#,
    // 4: sign-in settings made on the Settings page. Client secrets stay out of the database, in
    // `<data_dir>/oidc-secrets/`. The issuer is unique because identities are `(issuer, subject)`.
    r#"
    CREATE TABLE oidc_providers (
        id            TEXT PRIMARY KEY,
        org_id        TEXT NOT NULL DEFAULT 'org_default',
        label         TEXT NOT NULL,
        issuer        TEXT NOT NULL UNIQUE,
        client_id     TEXT NOT NULL,
        link_by_email INTEGER NOT NULL DEFAULT 0,
        trust_email   INTEGER NOT NULL DEFAULT 0,
        created_at    INTEGER NOT NULL
    );
    CREATE TABLE sign_in_rules (
        org_id TEXT NOT NULL DEFAULT 'org_default',
        kind   TEXT NOT NULL CHECK (kind IN ('bootstrap_admin', 'email_domain')),
        value  TEXT NOT NULL,
        PRIMARY KEY (org_id, kind, value)
    );
    "#,
    // 5: an address a trusted provider didn't verify reaches administrators' accounts only if
    // this says so.
    r#"
    ALTER TABLE oidc_providers ADD COLUMN allow_unverified_admin INTEGER NOT NULL DEFAULT 0;
    "#,
    // 6: GitHub isn't OpenID Connect, so a provider says what it speaks.
    r#"
    ALTER TABLE oidc_providers ADD COLUMN kind TEXT NOT NULL DEFAULT 'oidc';
    "#,
    // 7: email. Only digests of codes are stored, and a used one is deleted. One invitation per
    // address; a tag it names goes with the tag, like any other assignment. The mail server's
    // password stays out of the database, in `<data_dir>/smtp-password`.
    r#"
    CREATE TABLE invitations (
        id           TEXT PRIMARY KEY,
        token_hash   TEXT NOT NULL UNIQUE,
        org_id       TEXT NOT NULL DEFAULT 'org_default',
        email        TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL DEFAULT '',
        role         TEXT NOT NULL CHECK (role IN ('admin', 'member')),
        created_by   TEXT NOT NULL,
        created_at   INTEGER NOT NULL,
        expires_at   INTEGER NOT NULL
    );
    CREATE INDEX invitations_created_by ON invitations(created_by);
    CREATE TABLE invitation_tags (
        invitation_id TEXT NOT NULL REFERENCES invitations(id) ON DELETE CASCADE,
        org_id        TEXT NOT NULL DEFAULT 'org_default',
        tag           TEXT NOT NULL,
        PRIMARY KEY (invitation_id, tag),
        FOREIGN KEY (org_id, tag) REFERENCES tags(org_id, name) ON DELETE CASCADE
    );
    CREATE TABLE email_tokens (
        token_hash TEXT PRIMARY KEY,
        purpose    TEXT NOT NULL CHECK (purpose IN ('sign_in', 'confirm')),
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        expires_at INTEGER NOT NULL
    );
    CREATE INDEX email_tokens_user ON email_tokens(user_id);
    CREATE TABLE smtp_settings (
        org_id       TEXT PRIMARY KEY DEFAULT 'org_default',
        host         TEXT NOT NULL,
        port         INTEGER NOT NULL,
        tls          TEXT NOT NULL,
        username     TEXT,
        from_address TEXT NOT NULL
    );
    "#,
    // 8: public keys for the SSH gateway. The fingerprint is unique: a key stands for one person.
    r#"
    CREATE TABLE ssh_keys (
        id           TEXT PRIMARY KEY,
        user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        org_id       TEXT NOT NULL DEFAULT 'org_default',
        name         TEXT NOT NULL,
        algorithm    TEXT NOT NULL,
        fingerprint  TEXT NOT NULL UNIQUE,
        public_key   TEXT NOT NULL,
        created_at   INTEGER NOT NULL,
        last_used_at INTEGER
    );
    CREATE INDEX ssh_keys_user ON ssh_keys(user_id);
    "#,
    // 9: the host key each SSH tunnel's sshd showed the server's browser terminal first, kept so a
    // different one is refused.
    r#"
    CREATE TABLE ssh_host_keys (
        tunnel_id   TEXT PRIMARY KEY REFERENCES tunnels(id) ON DELETE CASCADE,
        fingerprint TEXT NOT NULL,
        seen_at     INTEGER NOT NULL
    );
    "#,
    // 10: history in 5-minute slots (`slot`: when one started, in Unix time), kept for
    // `monitoring.history_days`; and alerts, open and closed. `l0`-`l14` count answers by how
    // long they took (`LATENCY_BUCKETS_MS`, the last for longer ones). An alert's subject is
    // `tunnel:<id>`, `machine:<id>`, `certificate:<tunnel id>` or `server`, with its name when the
    // alert opened, for after it's gone.
    r#"
    CREATE TABLE tunnel_history (
        tunnel_id   TEXT NOT NULL REFERENCES tunnels(id) ON DELETE CASCADE,
        slot        INTEGER NOT NULL,
        requests    INTEGER NOT NULL,
        offline     INTEGER NOT NULL,
        unreachable INTEGER NOT NULL,
        timed_out   INTEGER NOT NULL,
        refused     INTEGER NOT NULL,
        bytes_in    INTEGER NOT NULL,
        bytes_out   INTEGER NOT NULL,
        l0 INTEGER NOT NULL, l1 INTEGER NOT NULL, l2 INTEGER NOT NULL, l3 INTEGER NOT NULL, l4 INTEGER NOT NULL,
        l5 INTEGER NOT NULL, l6 INTEGER NOT NULL, l7 INTEGER NOT NULL, l8 INTEGER NOT NULL, l9 INTEGER NOT NULL,
        l10 INTEGER NOT NULL, l11 INTEGER NOT NULL, l12 INTEGER NOT NULL, l13 INTEGER NOT NULL, l14 INTEGER NOT NULL,
        PRIMARY KEY (tunnel_id, slot)
    ) WITHOUT ROWID;
    CREATE INDEX tunnel_history_slot ON tunnel_history(slot);
    CREATE TABLE agent_history (
        agent_id    TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        slot        INTEGER NOT NULL,
        online      INTEGER NOT NULL,
        samples     INTEGER NOT NULL,
        connections INTEGER NOT NULL,
        round_trip  INTEGER NOT NULL,
        round_trips INTEGER NOT NULL,
        reconnects  INTEGER NOT NULL,
        PRIMARY KEY (agent_id, slot)
    ) WITHOUT ROWID;
    CREATE INDEX agent_history_slot ON agent_history(slot);
    CREATE TABLE alerts (
        id           TEXT PRIMARY KEY,
        rule         TEXT NOT NULL,
        subject      TEXT NOT NULL,
        subject_name TEXT NOT NULL,
        severity     TEXT NOT NULL,
        detail       TEXT NOT NULL,
        opened_at    INTEGER NOT NULL,
        closed_at    INTEGER
    );
    CREATE INDEX alerts_closed ON alerts(closed_at);
    "#,
    // 11: the server's own checks of each tunnel, on unless an agent turned them off, and the
    // path they request on an HTTP tunnel.
    r#"
    ALTER TABLE tunnels ADD COLUMN checks INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE tunnels ADD COLUMN check_path TEXT NOT NULL DEFAULT '/';
    "#,
    // 12: telling people about alerts. Each account's alert email (`off`, `mine`, or `all` for an
    // administrator), and webhooks. A webhook's address and signing secret are a file in
    // `<data_dir>/webhooks/`, like other secrets; `host` is the address's host, for the page.
    r#"
    ALTER TABLE users ADD COLUMN alert_email TEXT NOT NULL DEFAULT 'off';
    CREATE TABLE webhooks (
        id         TEXT PRIMARY KEY,
        org_id     TEXT NOT NULL DEFAULT 'org_default',
        name       TEXT NOT NULL,
        host       TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at INTEGER NOT NULL
    );
    "#,
    // 13: tag rules (docs/USERS.md, "Where tags come from"). A rule gives its tag to whoever the
    // sign-in source `issuer` says has `value` in `claim`; one with the issuer `*` and the claim
    // `email_domain`, to every account with a confirmed address at that domain. What each person
    // matched at their last single sign-on through each source is kept, and counts for
    // `session_max_age_secs`. A rule and its matches go with its tag.
    r#"
    CREATE TABLE tag_rules (
        id         TEXT PRIMARY KEY,
        org_id     TEXT NOT NULL DEFAULT 'org_default',
        issuer     TEXT NOT NULL,
        claim      TEXT NOT NULL,
        value      TEXT NOT NULL,
        tag        TEXT NOT NULL,
        created_by TEXT,
        created_at INTEGER NOT NULL,
        UNIQUE (org_id, issuer, claim, value, tag),
        FOREIGN KEY (org_id, tag) REFERENCES tags(org_id, name) ON DELETE CASCADE
    );
    CREATE TABLE user_rule_matches (
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        rule_id    TEXT NOT NULL REFERENCES tag_rules(id) ON DELETE CASCADE,
        matched_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, rule_id)
    ) WITHOUT ROWID;
    CREATE INDEX user_rule_matches_rule ON user_rule_matches(rule_id);
    "#,
    // 14: single sign-on past signing in. A provider's scopes (space-separated; empty: the
    // default), whether the sign-in page goes straight to it, and whether signing out here signs
    // out there. A session from a single sign-on keeps its source (the issuer), the provider's
    // tokens, encrypted with a key from `session-key`, and when the provider last vouched for it.
    r#"
    ALTER TABLE oidc_providers ADD COLUMN scopes TEXT NOT NULL DEFAULT '';
    ALTER TABLE oidc_providers ADD COLUMN auto_redirect INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE oidc_providers ADD COLUMN sign_out INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE sessions ADD COLUMN source TEXT;
    ALTER TABLE sessions ADD COLUMN tokens BLOB;
    ALTER TABLE sessions ADD COLUMN checked_at INTEGER;
    CREATE INDEX sessions_checked ON sessions(checked_at) WHERE tokens IS NOT NULL;
    "#,
    // 15: disabling accounts a single sign-on has gone quiet about (`disable_idle_after_days`).
    // When something last vouched for the account (a single sign-on, a session re-check its
    // provider answered, an administrator enabling it), starting from its last single sign-on; and
    // why it's disabled: NULL for an administrator, 'idle' for going without, which the next
    // single sign-on undoes.
    r#"
    ALTER TABLE users ADD COLUMN vouched_at INTEGER;
    ALTER TABLE users ADD COLUMN disabled_reason TEXT;
    UPDATE users SET vouched_at = (SELECT MAX(i.last_login_at) FROM identities i WHERE i.user_id = users.id AND i.issuer != 'local');
    "#,
    // 16: sign-in codes from an authenticator app. Its key, encrypted under a key from
    // `session-key` and bound to its account; the last 30-second step a code was used for, so
    // none works twice; and recovery codes as digests, each good once.
    r#"
    CREATE TABLE totp (
        user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        secret     BLOB NOT NULL,
        last_step  INTEGER NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE recovery_codes (
        user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL,
        PRIMARY KEY (user_id, code_hash)
    ) WITHOUT ROWID;
    "#,
    // 17: replicas: several runs of one machine serving side by side, which whoever manages the
    // machine turns on. Off, a run that connects replaces the one before, as it always has.
    r#"
    ALTER TABLE agents ADD COLUMN replicas INTEGER NOT NULL DEFAULT 0;
    "#,
    // 18: how a tunnel looks in Apps: a title in place of its name, and a line under it. Set by
    // whoever manages it, never by its agent, so registering it again keeps them.
    r#"
    ALTER TABLE tunnels ADD COLUMN title TEXT;
    ALTER TABLE tunnels ADD COLUMN description TEXT;
    "#,
    // 19: a GitHub organization or team rule holds to the numeric ids it first matched
    // (`organization id`, or `organization id/team id`), since GitHub frees a renamed
    // organization's name for anyone (SEC-031). NULL: not matched yet. A release before this one
    // ignores the column and matches by name, as it always did.
    r#"
    ALTER TABLE tag_rules ADD COLUMN bound_ids TEXT;
    "#,
    // 20: the edge rule (SEC-013): a private tunnel refuses unsafe requests and WebSocket
    // handshakes from pages of other origins unless its machine allowed them
    // (`add --allow-cross-site`). Off for every tunnel already there, and for a tunnel a release
    // before this one adds, which ignores the column.
    r#"
    ALTER TABLE tunnels ADD COLUMN cross_site INTEGER NOT NULL DEFAULT 0;
    "#,
    // 21: a removed tunnel's name is kept for whoever had it (SEC-007, SEC-012's remainder): for
    // one user's machines or for one service agent, until `expires_at`. The ids aren't
    // references, since a hold outlives the account or machine it names. A release before this
    // one ignores the table: while it runs, removed names are free at once, as they were.
    r#"
    CREATE TABLE held_names (
        name            TEXT PRIMARY KEY,
        org_id          TEXT NOT NULL DEFAULT 'org_default',
        hostname        TEXT NOT NULL,
        holder_user_id  TEXT,
        holder_agent_id TEXT,
        was_private     INTEGER NOT NULL,
        released_at     INTEGER NOT NULL,
        expires_at      INTEGER NOT NULL
    );
    CREATE INDEX held_names_hostname ON held_names(hostname);
    CREATE INDEX held_names_user ON held_names(holder_user_id);
    CREATE INDEX held_names_agent ON held_names(holder_agent_id);
    "#,
    // 22: private names (docs/PRIVATE-CLIENT.md, phase 15d): a registration marked private when
    // it is made, whose names are reached only through `magicpipes up`, and which takes port, SSH
    // and desktop tunnels. Public for every registration already there. A release before this one
    // ignores the column and treats every registration as public: it refuses a port tunnel on one
    // and orders a certificate for an exact private name it registered nothing for.
    r#"
    ALTER TABLE hostnames ADD COLUMN private INTEGER NOT NULL DEFAULT 0;
    "#,
    // 23: private websites (docs/PRIVATE-CLIENT.md, step 15d-2): a website reached only through
    // `magicpipes up`, whose row keeps `visibility` private. Off for every tunnel already there.
    // A release before this one ignores the column, so on this database it serves such a website
    // as a private (signed-in) one, to the same people; it leaves the column as it is when it
    // changes the tunnel, and a tunnel it adds gets the default.
    r#"
    ALTER TABLE tunnels ADD COLUMN client_only INTEGER NOT NULL DEFAULT 0;
    "#,
];

fn migrate(conn: &mut Connection) -> anyhow::Result<()> {
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    let tables: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table'", [], |r| r.get(0))?;
    // The schema restarted on 2026-11-03, reusing version numbers: its first migration is what
    // tells an older database at the same version apart.
    let restarted: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'tunnel_tags'", [], |r| r.get(0))?;
    if usize::try_from(version).map_or(true, |v| v > MIGRATIONS.len()) || (version == 0 && tables > 0) || (version > 0 && restarted == 0) {
        anyhow::bail!(
            "the database has schema version {version}, which this magicpipesd doesn't know; databases from before 2026-11-03 \
             can't be upgraded: delete it (and the -wal and -shm files next to it) to start over"
        );
    }
    for (i, sql) in MIGRATIONS.iter().enumerate().skip(usize::try_from(version).unwrap_or(0)) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql).with_context(|| format!("database migration {}", i + 1))?;
        tx.pragma_update(None, "user_version", i as i64 + 1)?;
        tx.commit()?;
        tracing::info!(version = i + 1, "database migrated");
    }
    Ok(())
}

const TUNNEL_COLUMNS: &str =
    "id, name, hostname, agent_id, target, created_at, kind, public_port, allow, visibility, checks, check_path, cross_site, title, description, client_only";

fn tunnel_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TunnelRow> {
    let kind: String = r.get(6)?;
    let allow: String = r.get(8)?;
    let visibility: String = r.get(9)?;
    Ok(TunnelRow {
        id: r.get(0)?,
        name: r.get(1)?,
        hostname: r.get(2)?,
        agent_id: r.get(3)?,
        target: r.get(4)?,
        created_at: r.get(5)?,
        kind: Kind::parse(&kind).unwrap_or_default(),
        public_port: r.get(7)?,
        allow: allow.split_whitespace().map(str::to_string).collect(),
        // A visibility that can't be read keeps the tunnel private.
        visibility: Visibility::parse(&visibility).unwrap_or(Visibility::Private),
        tags: Vec::new(),
        checks: r.get(10)?,
        check_path: r.get(11)?,
        cross_site: r.get(12)?,
        title: r.get(13)?,
        description: r.get(14)?,
        // A mark that can't be read keeps the website only through `magicpipes up`.
        client_only: r.get::<_, i64>(15) != Ok(0),
    })
}

impl Store {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let mut conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        migrate(&mut conn)?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }

    fn with<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> anyhow::Result<T> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        Ok(f(&conn)?)
    }

    /// A consistent copy of the whole database at `to`, which must not exist yet: a backup before
    /// an upgrade, or the copy a new version tries its migrations on. Readable by its owner only.
    pub fn copy_to(&self, to: &Path) -> anyhow::Result<()> {
        let path = to.to_str().context("the path isn't UTF-8")?;
        self.with(|c| c.execute("VACUUM INTO ?1", [path]).map(|_| ()))?;
        #[cfg(unix)]
        std::fs::set_permissions(to, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        Ok(())
    }

    /// How many migrations the database has had.
    pub fn schema_version(&self) -> anyhow::Result<i64> {
        self.with(|c| c.pragma_query_value(None, "user_version", |r| r.get(0)))
    }

    // ---- administrators -------------------------------------------------------------------

    pub fn admin_token_count(&self) -> anyhow::Result<i64> {
        self.with(|c| c.query_row("SELECT COUNT(*) FROM admin_tokens", [], |r| r.get(0)))
    }

    /// Creates a new admin token. With `replace_all`, every existing admin token is revoked,
    /// and so is every UI session signed in with one (sessions without a user).
    pub fn create_admin_token(&self, replace_all: bool) -> anyhow::Result<String> {
        let token = secret::new_token("mpadm");
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        if replace_all {
            tx.execute("DELETE FROM admin_tokens", [])?;
            tx.execute("DELETE FROM sessions WHERE user_id IS NULL", [])?;
        }
        tx.execute(
            "INSERT INTO admin_tokens (id, token_hash, created_at) VALUES (?1, ?2, ?3)",
            params![secret::new_id("adm"), secret::sha256_hex(&token), unix_now()],
        )?;
        tx.commit()?;
        Ok(token)
    }

    pub fn verify_admin_token(&self, token: &str) -> anyhow::Result<bool> {
        if !token.starts_with("mpadm_") {
            return Ok(false);
        }
        let hash = secret::sha256_hex(token);
        let found: Option<String> = self.with(|c| {
            c.query_row("SELECT token_hash FROM admin_tokens WHERE token_hash = ?1", [&hash], |r| r.get(0))
                .optional()
        })?;
        Ok(found.is_some_and(|h| secret::constant_time_eq(h.as_bytes(), hash.as_bytes())))
    }

    // ---- enrollment & agents --------------------------------------------------------------

    /// A user's machines, counting enrollment tokens that could still become one.
    pub fn machines_of(&self, user_id: &str) -> anyhow::Result<usize> {
        let n: i64 = self.with(|c| {
            c.query_row(
                "SELECT (SELECT COUNT(*) FROM agents WHERE owner_user_id = ?1)
                      + (SELECT COUNT(*) FROM enrollments WHERE owner_user_id = ?1 AND used_at IS NULL AND expires_at >= ?2)",
                params![user_id, unix_now()],
                |r| r.get(0),
            )
        })?;
        Ok(n as usize)
    }

    /// Deletes the enrollment tokens that would make a machine of `user_id`'s, or that they
    /// created, and that nobody has used yet: how many. A password reset does this (SEC-009):
    /// whoever held the account may have kept one for later.
    pub fn delete_unused_enrollments(&self, user_id: &str) -> anyhow::Result<usize> {
        self.with(|c| c.execute("DELETE FROM enrollments WHERE used_at IS NULL AND (owner_user_id = ?1 OR created_by = ?1)", [user_id]))
    }

    /// Creates a single-use enrollment token; the agent enrolled with it gets `spec`'s owner,
    /// tags and visibility settings.
    pub fn create_enrollment(&self, ttl_secs: u64, spec: &EnrollmentSpec) -> anyhow::Result<String> {
        let token = secret::new_token("mpenr");
        let hash = secret::sha256_hex(&token);
        let now = unix_now();
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM enrollments WHERE expires_at < ?1 AND used_at IS NULL", [now])?;
        tx.execute(
            "INSERT INTO enrollments (token_hash, created_at, expires_at, created_by, owner_user_id, allow_public, default_private)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                hash,
                now,
                now + ttl_secs as i64,
                spec.created_by,
                spec.owner_user_id,
                spec.allow_public as i64,
                spec.default_private as i64
            ],
        )?;
        for t in &spec.tags {
            tx.execute("INSERT INTO enrollment_tags (token_hash, org_id, tag) VALUES (?1, ?2, ?3)", params![hash, users::DEFAULT_ORG, t])?;
        }
        tx.commit()?;
        Ok(token)
    }

    /// Atomically consumes an enrollment token and creates an agent identity.
    /// Returns `(agent_id, agent_token)`, or `None` if the token is unknown, used or expired.
    pub fn enroll(&self, enrollment_token: &str, agent_name: &str) -> anyhow::Result<Option<(String, String)>> {
        let hash = secret::sha256_hex(enrollment_token);
        let now = unix_now();
        let agent_id = secret::new_id("ag");
        let agent_secret = secret::new_token("mpa");
        let agent_token = format!("{agent_id}.{agent_secret}");
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let updated = tx.execute(
            "UPDATE enrollments SET used_at = ?1, agent_id = ?2
             WHERE token_hash = ?3 AND used_at IS NULL AND expires_at >= ?1",
            params![now, agent_id, hash],
        )?;
        if updated != 1 {
            return Ok(None);
        }
        // The agent takes the token's owner, tags and visibility settings.
        tx.execute(
            "INSERT INTO agents (id, name, token_hash, created_at, owner_user_id, allow_public, default_private)
             SELECT ?1, ?2, ?3, ?4, owner_user_id, allow_public, default_private FROM enrollments WHERE token_hash = ?5",
            params![agent_id, agent_name, secret::sha256_hex(&agent_token), now, hash],
        )?;
        tx.execute(
            "INSERT INTO agent_tags (agent_id, org_id, tag) SELECT ?1, org_id, tag FROM enrollment_tags WHERE token_hash = ?2",
            params![agent_id, hash],
        )?;
        tx.commit()?;
        Ok(Some((agent_id, agent_token)))
    }

    /// Verifies an agent token (`<agent id>.<secret>`) and returns the agent id.
    pub fn verify_agent_token(&self, token: &str) -> anyhow::Result<Option<String>> {
        let Some((agent_id, _)) = token.split_once('.') else { return Ok(None) };
        if !agent_id.starts_with("ag_") {
            return Ok(None);
        }
        let stored: Option<String> = self.with(|c| {
            c.query_row("SELECT token_hash FROM agents WHERE id = ?1", [agent_id], |r| r.get(0)).optional()
        })?;
        Ok(stored.filter(|h| secret::verify(token, h)).map(|_| agent_id.to_string()))
    }

    pub fn touch_agent(&self, agent_id: &str) -> anyhow::Result<()> {
        self.with(|c| c.execute("UPDATE agents SET last_seen_at = ?1 WHERE id = ?2", params![unix_now(), agent_id]))?;
        Ok(())
    }

    pub fn agent_exists(&self, agent_id: &str) -> anyhow::Result<bool> {
        self.with(|c| c.query_row("SELECT EXISTS(SELECT 1 FROM agents WHERE id = ?1)", [agent_id], |r| r.get(0)))
    }

    /// Deletes an agent identity and every tunnel it owns. Returns false if the agent is unknown.
    pub fn delete_agent(&self, agent_id: &str) -> anyhow::Result<bool> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM tunnels WHERE agent_id = ?1", [agent_id])?;
        let deleted = tx.execute("DELETE FROM agents WHERE id = ?1", [agent_id])?;
        tx.commit()?;
        Ok(deleted == 1)
    }

    pub fn agents(&self) -> anyhow::Result<Vec<AgentRow>> {
        self.with(|c| {
            let mut st = c.prepare(
                "SELECT id, name, created_at, last_seen_at, owner_user_id, allow_public, default_private, replicas FROM agents ORDER BY created_at",
            )?;
            st.query_map([], |r| {
                Ok(AgentRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    created_at: r.get(2)?,
                    last_seen_at: r.get(3)?,
                    owner_user_id: r.get(4)?,
                    allow_public: r.get::<_, i64>(5)? != 0,
                    default_private: r.get::<_, i64>(6)? != 0,
                    replicas: r.get::<_, i64>(7)? != 0,
                })
            })?
            .collect()
        })
    }

    /// `false` if there's no such agent.
    pub fn set_agent_replicas(&self, agent_id: &str, on: bool) -> anyhow::Result<bool> {
        let n = self.with(|c| c.execute("UPDATE agents SET replicas = ?2 WHERE id = ?1", params![agent_id, on]))?;
        Ok(n == 1)
    }

    // ---- tunnels --------------------------------------------------------------------------

    pub fn tunnels(&self) -> anyhow::Result<Vec<TunnelRow>> {
        let mut rows: Vec<TunnelRow> = self.with(|c| {
            let mut st = c.prepare(&format!("SELECT {TUNNEL_COLUMNS} FROM tunnels ORDER BY created_at"))?;
            st.query_map([], tunnel_row)?.collect()
        })?;
        let tags: Vec<(String, String)> = self.with(|c| {
            let mut st = c.prepare("SELECT tunnel_id, tag FROM tunnel_tags ORDER BY tag")?;
            st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect()
        })?;
        for (id, tag) in tags {
            if let Some(t) = rows.iter_mut().find(|t| t.id == id) {
                t.tags.push(tag);
            }
        }
        Ok(rows)
    }

    /// Replaces a tunnel's tags (inside the caller's transaction).
    fn write_tags(tx: &rusqlite::Transaction<'_>, t: &TunnelRow) -> rusqlite::Result<()> {
        tx.execute("DELETE FROM tunnel_tags WHERE tunnel_id = ?1", [&t.id])?;
        for tag in &t.tags {
            tx.execute("INSERT INTO tunnel_tags (tunnel_id, org_id, tag) VALUES (?1, ?2, ?3)", params![t.id, users::DEFAULT_ORG, tag])?;
        }
        Ok(())
    }

    pub fn insert_tunnel(&self, t: &TunnelRow) -> anyhow::Result<()> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute(
            &format!("INSERT INTO tunnels ({TUNNEL_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"),
            params![
                t.id,
                t.name,
                t.hostname,
                t.agent_id,
                t.target,
                t.created_at,
                t.kind.as_str(),
                t.public_port,
                t.allow.join(" "),
                t.visibility.as_str(),
                t.checks,
                t.check_path,
                t.cross_site,
                t.title,
                t.description,
                t.client_only
            ],
        )?;
        Self::write_tags(&tx, t)?;
        tx.commit()?;
        Ok(())
    }

    /// Saves the settings an agent may change on an existing tunnel.
    pub fn update_tunnel(&self, t: &TunnelRow) -> anyhow::Result<()> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE tunnels SET target = ?1, public_port = ?2, allow = ?3, visibility = ?4, checks = ?5, check_path = ?6, cross_site = ?7, client_only = ?8 WHERE id = ?9",
            params![t.target, t.public_port, t.allow.join(" "), t.visibility.as_str(), t.checks, t.check_path, t.cross_site, t.client_only, t.id],
        )?;
        Self::write_tags(&tx, t)?;
        tx.commit()?;
        Ok(())
    }

    /// Saves how a tunnel looks in Apps. `false` if there's no such tunnel.
    pub fn set_tunnel_appearance(&self, id: &str, title: Option<&str>, description: Option<&str>) -> anyhow::Result<bool> {
        let n = self.with(|c| c.execute("UPDATE tunnels SET title = ?1, description = ?2 WHERE id = ?3", params![title, description, id]))?;
        Ok(n > 0)
    }

    pub fn delete_tunnel(&self, id: &str) -> anyhow::Result<()> {
        self.with(|c| c.execute("DELETE FROM tunnels WHERE id = ?1", [id]))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_is_single_use() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let enr = store.create_enrollment(60, &EnrollmentSpec::default()).unwrap();
        let (id, token) = store.enroll(&enr, "laptop").unwrap().unwrap();
        assert!(store.enroll(&enr, "again").unwrap().is_none());
        assert_eq!(store.verify_agent_token(&token).unwrap().as_deref(), Some(id.as_str()));
        assert!(store.verify_agent_token(&format!("{id}.wrong")).unwrap().is_none());
        let adm = store.create_admin_token(false).unwrap();
        assert!(store.verify_admin_token(&adm).unwrap());
        assert!(!store.verify_admin_token("mpadm_nope").unwrap());
        // Rotating revokes the old tokens and the UI sessions signed in with them.
        let (cookie, _) = store.create_session(None, 3600).unwrap();
        assert!(store.session(&cookie).unwrap().is_some());
        let fresh = store.create_admin_token(true).unwrap();
        assert!(!store.verify_admin_token(&adm).unwrap() && store.verify_admin_token(&fresh).unwrap());
        assert!(store.session(&cookie).unwrap().is_none());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deleting_an_agent_revokes_its_token_and_tunnels() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let (id, token) = store.enroll(&store.create_enrollment(60, &EnrollmentSpec::default()).unwrap(), "laptop").unwrap().unwrap();
        let (other, other_token) = store.enroll(&store.create_enrollment(60, &EnrollmentSpec::default()).unwrap(), "desktop").unwrap().unwrap();
        for (tid, agent) in [("tn_a", &id), ("tn_b", &other)] {
            store
                .insert_tunnel(&TunnelRow {
                    id: tid.into(),
                    name: tid.into(),
                    hostname: format!("{tid}.example.com"),
                    agent_id: agent.clone(),
                    target: "http://127.0.0.1:1".into(),
                    created_at: 0,
                    kind: Kind::Http,
                    public_port: None,
                    allow: vec![],
                    visibility: Visibility::Public,
                    tags: vec![],
                    checks: true,
                    check_path: "/".into(),
                    cross_site: false,
                    title: None,
                    description: None,
                    client_only: false,
                })
                .unwrap();
        }
        assert!(store.delete_agent(&id).unwrap());
        assert!(!store.delete_agent(&id).unwrap());
        assert!(store.verify_agent_token(&token).unwrap().is_none());
        assert_eq!(store.verify_agent_token(&other_token).unwrap().as_deref(), Some(other.as_str()));
        let left: Vec<_> = store.tunnels().unwrap().into_iter().map(|t| t.id).collect();
        assert_eq!(left, ["tn_b"]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn keeps_ports_unique_and_refuses_old_databases() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let store = Store::open(&path).unwrap();
        let (agent, _) = store.enroll(&store.create_enrollment(60, &EnrollmentSpec::default()).unwrap(), "db").unwrap().unwrap();
        let row = |id: &str, kind, port| TunnelRow {
            id: id.into(),
            name: id.into(),
            hostname: format!("{id}.t.test"),
            agent_id: agent.clone(),
            target: "tcp://127.0.0.1:5432".into(),
            created_at: 1,
            kind,
            public_port: Some(port),
            allow: vec!["10.0.0.0/8".into(), "192.0.2.1/32".into()],
            visibility: Visibility::Public,
            tags: vec![],
            checks: false,
            check_path: "/".into(),
            cross_site: false,
            title: None,
            description: None,
            client_only: false,
        };
        store.insert_tunnel(&row("tn_tcp", Kind::Tcp, 65500)).unwrap();
        store.insert_tunnel(&row("tn_udp", Kind::Udp, 65500)).unwrap();
        assert!(store.insert_tunnel(&row("tn_dup", Kind::Tcp, 65500)).is_err(), "a TCP port belongs to one tunnel");
        let tcp = store.tunnels().unwrap().into_iter().find(|t| t.id == "tn_tcp").unwrap();
        assert_eq!(tcp.allow, ["10.0.0.0/8", "192.0.2.1/32"]);
        drop(store);
        // Opening again does not re-run the schema.
        assert_eq!(Store::open(&path).unwrap().tunnels().unwrap().len(), 2);

        // A database from before the schema was restarted (which used versions 1 to 4 too), from
        // before migrations (version 0 with tables) or from a newer server is refused rather
        // than misread.
        for (version, name) in [(1, "v1.sqlite"), (4, "v4.sqlite"), (0, "v0.sqlite"), (999, "v999.sqlite")] {
            let old = dir.join(name);
            let c = Connection::open(&old).unwrap();
            c.execute_batch("CREATE TABLE agents (id TEXT PRIMARY KEY)").unwrap();
            c.pragma_update(None, "user_version", version).unwrap();
            drop(c);
            let e = Store::open(&old).err().expect("refused");
            assert!(format!("{e:#}").contains("delete it"), "{e:#}");
        }
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_database_from_before_ssh_keys_gets_them_and_keeps_its_rows() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(7) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_a', 'old', 'x', 0)", []).unwrap();
        drop(c);

        let store = Store::open(&path).unwrap();
        assert!(store.agents().unwrap().iter().any(|a| a.id == "ag_a"), "kept");
        assert!(store.ssh_keys().unwrap().is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_database_from_before_history_gets_it_and_keeps_its_rows() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(9) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_a', 'old', 'x', 0)", []).unwrap();
        drop(c);

        let store = Store::open(&path).unwrap();
        assert!(store.agents().unwrap().iter().any(|a| a.id == "ag_a"), "kept");
        assert!(store.open_alerts().unwrap().is_empty() && store.agent_history_since(0).unwrap().is_empty());
        let p = crate::control::history::Presence { online: 1, samples: 1, ..Default::default() };
        store.save_history(&[], &[("ag_a".into(), 300, p)]).unwrap();
        assert_eq!(store.agent_history_since(0).unwrap(), vec![("ag_a".to_string(), 300, p)]);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn tunnels_from_before_checks_are_checked_at_their_root() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(10) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_a', 'old', 'x', 0)", []).unwrap();
        c.execute("INSERT INTO tunnels (id, name, hostname, agent_id, target, created_at) VALUES ('tn_a', 'a', 'a.t.test', 'ag_a', 'x', 0)", []).unwrap();
        drop(c);
        let t = Store::open(&path).unwrap().tunnels().unwrap().remove(0);
        assert_eq!((t.id.as_str(), t.checks, t.check_path.as_str()), ("tn_a", true, "/"));
        std::fs::remove_dir_all(dir).ok();
    }

    /// Migration 20 (SEC-013): tunnels from before the edge rule get it, and a release before it,
    /// which writes tunnels without the column, still can.
    #[test]
    fn tunnels_from_before_the_edge_rule_refuse_other_origins() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(19) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_a', 'old', 'x', 0)", []).unwrap();
        c.execute("INSERT INTO tunnels (id, name, hostname, agent_id, target, created_at) VALUES ('tn_a', 'a', 'a.t.test', 'ag_a', 'x', 0)", []).unwrap();
        drop(c);
        let store = Store::open(&path).unwrap();
        let mut t = store.tunnels().unwrap().remove(0);
        assert_eq!((t.id.as_str(), t.cross_site), ("tn_a", false));
        // The previous release's insert, without the column, on the migrated database.
        store.with(|c| c.execute("INSERT INTO tunnels (id, name, hostname, agent_id, target, created_at, checks, check_path) VALUES ('tn_b', 'b', 'b.t.test', 'ag_a', 'x', 0, 1, '/')", [])).unwrap();
        t.cross_site = true;
        store.update_tunnel(&t).unwrap();
        let mut seen: Vec<_> = store.tunnels().unwrap().into_iter().map(|t| (t.id, t.cross_site)).collect();
        seen.sort();
        assert_eq!(seen, [("tn_a".to_string(), true), ("tn_b".to_string(), false)]);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Migration 21 (SEC-007, SEC-012's remainder): a database from before names were held gets
    /// the table, empty, with its tunnels as they were; holds can be kept in it; and a release
    /// before this one, which knows nothing of the table, still adds and removes tunnels on it.
    #[test]
    fn a_database_from_before_held_names_gets_the_table_and_keeps_working() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(20) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_a', 'old', 'x', 0)", []).unwrap();
        c.execute("INSERT INTO tunnels (id, name, hostname, agent_id, target, created_at) VALUES ('tn_a', 'a', 'a.t.test', 'ag_a', 'x', 0)", []).unwrap();
        drop(c);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), MIGRATIONS.len() as i64);
        assert_eq!(store.tunnels().unwrap().iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["tn_a"]);
        assert_eq!(store.held_names(0, 10).unwrap().1, 0, "nothing was held before");
        let hold = HeldName { name: "a".into(), hostname: "a.t.test".into(), holder_user_id: None, holder_agent_id: Some("ag_a".into()), was_private: true, released_at: 10, expires_at: 20 };
        store.hold_names(std::slice::from_ref(&hold)).unwrap();
        assert_eq!(store.holds_on("a", "a.t.test", 15).unwrap(), [hold]);
        // The previous release on the migrated database: it removes a tunnel and adds one of the
        // same name without looking at the table, as it always did.
        store.with(|c| c.execute("DELETE FROM tunnels WHERE id = 'tn_a'", [])).unwrap();
        store.with(|c| c.execute("INSERT INTO tunnels (id, name, hostname, agent_id, target, created_at, checks, check_path, cross_site) VALUES ('tn_b', 'a', 'a.t.test', 'ag_a', 'x', 0, 1, '/', 0)", [])).unwrap();
        assert_eq!(store.tunnels().unwrap().len(), 1);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Migration 23 (step 15d-2): a database from before private websites keeps its tunnels as they
    /// were (none only through `magicpipes up`); the mark is kept and changed; the previous release,
    /// which knows nothing of it, changes such a tunnel without clearing it; and a mark that can't be
    /// read counts as set, the more closed level.
    #[test]
    fn a_database_from_before_private_websites_keeps_its_tunnels_as_they_were() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(22) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_a', 'old', 'x', 0)", []).unwrap();
        c.execute("INSERT INTO tunnels (id, name, hostname, agent_id, target, created_at, visibility) VALUES ('tn_a', 'wiki', 'wiki.t.test', 'ag_a', 'x', 0, 'private')", []).unwrap();
        drop(c);
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), MIGRATIONS.len() as i64);
        let mut t = store.tunnels().unwrap().remove(0);
        assert_eq!((t.visibility, t.client_only), (Visibility::Private, false), "as it was");
        t.client_only = true;
        store.update_tunnel(&t).unwrap();
        assert!(store.tunnels().unwrap()[0].client_only);
        // The previous release changes the tunnel as it always did, and the mark stays.
        store.with(|c| c.execute("UPDATE tunnels SET target = 'y', visibility = 'private' WHERE id = 'tn_a'", [])).unwrap();
        assert!(store.tunnels().unwrap()[0].client_only, "kept");
        // One that can't be read is the more closed level.
        store.with(|c| c.execute("UPDATE tunnels SET client_only = 'unreadable' WHERE id = 'tn_a'", [])).unwrap();
        assert!(store.tunnels().unwrap()[0].client_only);
        let fresh = TunnelRow { id: "tn_b".into(), name: "b".into(), hostname: "b.t.test".into(), client_only: true, ..t.clone() };
        store.insert_tunnel(&fresh).unwrap();
        assert!(store.tunnels().unwrap().iter().any(|t| t.id == "tn_b" && t.client_only));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn accounts_from_before_alert_email_get_none_and_webhooks_are_limited() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(11) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO users (id, email, created_at) VALUES ('us_a', 'a@example.com', 0)", []).unwrap();
        c.execute("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES ('org_default', 'us_a', 'admin', 0)", []).unwrap();
        drop(c);

        let store = Store::open(&path).unwrap();
        assert_eq!(store.alert_email("us_a").unwrap(), AlertEmail::Off);
        assert!(store.alert_email_accounts().unwrap().is_empty());
        assert!(store.set_alert_email("us_a", AlertEmail::All).unwrap());
        assert!(!store.set_alert_email("us_nobody", AlertEmail::All).unwrap());
        let accounts = store.alert_email_accounts().unwrap();
        assert_eq!(accounts.iter().map(|(u, c)| (u.id.as_str(), *c)).collect::<Vec<_>>(), vec![("us_a", AlertEmail::All)]);
        assert!(!accounts[0].0.email_verified, "the caller decides who can get one");

        let hook = |i: usize| WebhookRow { id: format!("wh_{i}"), name: "ops".into(), host: "hooks.example.com".into(), created_by: "us_a".into(), created_at: i as i64 };
        for i in 0..MAX_WEBHOOKS {
            assert!(store.create_webhook(&hook(i)).unwrap());
        }
        assert!(!store.create_webhook(&hook(MAX_WEBHOOKS)).unwrap());
        assert_eq!(store.webhooks().unwrap()[0], hook(0));
        assert!(store.delete_webhook("wh_0").unwrap() && !store.delete_webhook("wh_0").unwrap());
        assert_eq!(store.webhooks().unwrap().len(), MAX_WEBHOOKS - 1);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn rule_matches_are_kept_per_source_and_go_with_their_rule() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(12) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO tags (org_id, name, created_at) VALUES ('org_default', 'team:eng', 0)", []).unwrap();
        drop(c);

        let store = Store::open(&path).unwrap();
        assert!(store.tag_rules().unwrap().is_empty(), "a database from before rules has none");
        let user = store.create_user("a@example.com", "", crate::authz::Role::Member, "not a real hash").unwrap().unwrap();
        let new = |id: &'static str, issuer: &'static str, value: &'static str| NewRule { id, issuer, claim: "groups", value, tag: "team:eng", created_by: None };
        assert_eq!(store.create_tag_rule(&new("tr_a", "https://a", "eng")).unwrap(), Ok(()));
        assert_eq!(store.create_tag_rule(&new("tr_b", "https://b", "eng")).unwrap(), Ok(()));
        assert_eq!(store.create_tag_rule(&new("tr_c", "https://a", "eng")).unwrap(), Err(rules::NotAdded::Exists));
        assert_eq!(store.create_tag_rule(&NewRule { tag: "nope", ..new("tr_d", "https://a", "x") }).unwrap(), Err(rules::NotAdded::NoSuchTag));

        let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(store.set_rule_matches(&user, "https://a", &ids(&["tr_a"])).unwrap(), "new");
        assert!(!store.set_rule_matches(&user, "https://a", &ids(&["tr_a"])).unwrap(), "the same again");
        assert!(store.set_rule_matches(&user, "https://b", &ids(&["tr_b", "tr_a"])).unwrap(), "only b's own rule counts");
        assert_eq!(store.rule_matches(0).unwrap(), vec![(user.clone(), "tr_a".into()), (user.clone(), "tr_b".into())]);
        assert!(store.set_rule_matches(&user, "https://a", &[]).unwrap(), "a sign-in without the group");
        assert_eq!(store.rule_matches(0).unwrap(), vec![(user.clone(), "tr_b".into())], "b's match stays");
        // Old matches don't count, and are pruned.
        assert!(store.rule_matches(unix_now() + 10).unwrap().is_empty());
        assert_eq!(store.prune_rule_matches(unix_now() + 10).unwrap(), 1);
        store.set_rule_matches(&user, "https://b", &ids(&["tr_b"])).unwrap();
        assert!(store.delete_tag_rule("tr_b").unwrap());
        assert!(store.rule_matches(0).unwrap().is_empty(), "its matches went with it");
        std::fs::remove_dir_all(dir).ok();
    }

    /// Migration 19 (SEC-031): rules from before hold to no ids, and bind once, to the first.
    #[test]
    fn rules_from_before_github_ids_bind_to_the_first_they_match() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(18) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO tags (org_id, name, created_at) VALUES ('org_default', 'team:eng', 0)", []).unwrap();
        c.execute(
            "INSERT INTO tag_rules (id, issuer, claim, value, tag, created_at) VALUES ('tr_a', 'https://github.com', 'github:org', 'acme', 'team:eng', 0)",
            [],
        )
        .unwrap();
        drop(c);

        let store = Store::open(&path).unwrap();
        let rules = store.tag_rules().unwrap();
        assert_eq!((rules.len(), rules[0].value.as_str(), rules[0].bound_ids.as_deref()), (1, "acme", None), "kept, and bound to nothing yet");
        assert_eq!(store.bind_tag_rule("tr_a", "1").unwrap().as_deref(), Some("1"));
        assert_eq!(store.bind_tag_rule("tr_a", "2").unwrap().as_deref(), Some("1"), "the first binding stays");
        assert_eq!(store.tag_rules().unwrap()[0].bound_ids.as_deref(), Some("1"));
        assert_eq!(store.bind_tag_rule("tr_gone", "1").unwrap(), None);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn accounts_single_sign_on_went_quiet_about_are_disabled_until_the_next_one() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(14) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        // Before vouching was kept: who signed in through single sign-on, and when.
        let now = unix_now();
        let account = |id: &str, last_sso: Option<i64>, password: bool| {
            c.execute("INSERT INTO users (id, email, created_at) VALUES (?1, ?1 || '@example.com', 100)", [id]).unwrap();
            c.execute("INSERT INTO memberships (org_id, user_id, role, created_at) VALUES ('org_default', ?1, 'member', 100)", [id]).unwrap();
            c.execute("INSERT INTO identities (issuer, subject, user_id, last_login_at) VALUES ('https://idp', ?1, ?1, ?2)", params![id, last_sso]).unwrap();
            if password {
                c.execute("INSERT INTO identities (issuer, subject, user_id, last_login_at) VALUES ('local', ?1 || '@example.com', ?1, ?2)", params![id, now]).unwrap();
                c.execute("INSERT INTO passwords (user_id, hash, must_change, updated_at) VALUES (?1, 'h', 0, 100)", [id]).unwrap();
            }
        };
        account("us_gone", Some(1000), false);
        account("us_never", None, false);
        account("us_recent", Some(now), false);
        account("us_password", Some(1000), true);
        c.execute("INSERT INTO agents (id, name, token_hash, created_at, owner_user_id) VALUES ('ag_1', 'laptop', 'x', 100, 'us_gone')", []).unwrap();
        drop(c);

        let store = Store::open(&path).unwrap();
        let vouched = |id: &str| -> Option<i64> { store.with(|c| c.query_row("SELECT vouched_at FROM users WHERE id = ?1", [id], |r| r.get(0))).unwrap() };
        assert_eq!((vouched("us_gone"), vouched("us_never")), (Some(1000), None), "from the last single sign-on");
        let (cookie, _) = store.create_session(Some("us_gone"), 3600).unwrap();

        // Only accounts that sign in through single sign-on alone, and that nothing vouched for since.
        let idle = store.disable_idle(now - 60, "quiet").unwrap();
        let mut got: Vec<(&str, i64)> = idle.iter().map(|(u, n)| (u.id.as_str(), *n)).collect();
        got.sort();
        assert_eq!(got, [("us_gone", 1), ("us_never", 0)]);
        let gone = store.user("us_gone").unwrap().unwrap();
        assert!(gone.disabled && gone.disabled_idle);
        assert!(store.session(&cookie).unwrap().is_none(), "signed out");
        assert!(!store.user("us_password").unwrap().unwrap().disabled, "a password is for an administrator to look after");
        assert!(store.disable_idle(now - 60, "quiet").unwrap().is_empty(), "once");
        let audit = store.audit_entries(10).unwrap();
        assert_eq!(audit.iter().filter(|a| a.action == "user.disable" && a.detail == "quiet").count(), 2);

        // A single sign-on enables it again; one an administrator disabled stays disabled.
        assert!(store.finish_sso_login("us_gone", "https://idp").unwrap());
        let back = store.user("us_gone").unwrap().unwrap();
        assert!(!back.disabled && !back.disabled_idle && vouched("us_gone") >= Some(now));
        assert!(!store.finish_sso_login("us_gone", "https://idp").unwrap(), "already enabled");
        assert!(store.set_disabled("us_never", true).unwrap());
        assert!(!store.user("us_never").unwrap().unwrap().disabled_idle, "an administrator's now");
        assert!(!store.finish_sso_login("us_never", "https://idp").unwrap());
        assert!(store.user("us_never").unwrap().unwrap().disabled);

        // An administrator enabling an account, and a re-check its provider answered, vouch for it.
        assert!(store.set_disabled("us_never", false).unwrap());
        assert!(vouched("us_never") >= Some(now));
        store.with(|c| c.execute("UPDATE users SET vouched_at = 1000 WHERE id = 'us_recent'", [])).unwrap();
        let (cookie, _) = store.create_session(Some("us_recent"), 3600).unwrap();
        let id_hash = secret::sha256_hex(&cookie);
        store.session_rechecked(&id_hash, b"sealed", false).unwrap();
        assert_eq!(vouched("us_recent"), Some(1000), "a provider that couldn't be asked vouches for nobody");
        store.session_rechecked(&id_hash, b"sealed", true).unwrap();
        assert!(vouched("us_recent") >= Some(now));
        assert!(store.disable_idle(now - 60, "quiet").unwrap().is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sign_in_codes_are_used_once_and_go_with_the_account() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        c.execute_batch("PRAGMA foreign_keys = ON").unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(15) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        drop(c);
        let store = Store::open(&path).unwrap();
        let ann = store.create_user("ann@example.com", "", crate::authz::Role::Member, "not a real hash").unwrap().unwrap();
        assert!(store.totp(&ann).unwrap().is_none() && !store.user(&ann).unwrap().unwrap().has_totp, "off in a database from before codes");

        let digests: Vec<String> = ["a", "b", "c"].iter().map(|c| secret::sha256_hex(c)).collect();
        assert!(store.set_totp(&ann, b"sealed", 100, &digests).unwrap());
        assert!(!store.set_totp(&ann, b"other", 100, &digests).unwrap(), "on already");
        assert!(!store.set_totp("us_nobody", b"sealed", 100, &digests).unwrap());
        let row = store.totp(&ann).unwrap().unwrap();
        assert_eq!((row.secret.as_slice(), row.last_step, row.recovery_left), (b"sealed".as_slice(), 100, 3));
        assert!(store.user(&ann).unwrap().unwrap().has_totp);

        // A step works once, and never an earlier one.
        assert!(!store.use_totp_step(&ann, 100).unwrap(), "the code that turned them on");
        assert!(store.use_totp_step(&ann, 101).unwrap());
        assert!(!store.use_totp_step(&ann, 101).unwrap());
        assert!(!store.use_totp_step(&ann, 99).unwrap());
        // So does a recovery code.
        assert!(store.use_recovery_code(&ann, &digests[0]).unwrap());
        assert!(!store.use_recovery_code(&ann, &digests[0]).unwrap());
        assert!(!store.use_recovery_code(&ann, &secret::sha256_hex("z")).unwrap());
        assert_eq!(store.totp(&ann).unwrap().unwrap().recovery_left, 2);
        assert!(store.set_recovery_codes(&ann, &[secret::sha256_hex("d")]).unwrap());
        assert!(!store.use_recovery_code(&ann, &digests[1]).unwrap(), "replaced");
        assert_eq!(store.totp(&ann).unwrap().unwrap().recovery_left, 1);

        assert!(store.clear_totp(&ann).unwrap());
        assert!(!store.clear_totp(&ann).unwrap());
        assert!(!store.set_recovery_codes(&ann, &digests).unwrap(), "off");
        assert!(!store.use_recovery_code(&ann, &secret::sha256_hex("d")).unwrap(), "went with them");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn replicas_are_off_for_machines_from_before_and_can_be_turned_on() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(16) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_1', 'gateway', 'x', 100)", []).unwrap();
        drop(c);
        let store = Store::open(&path).unwrap();
        let replicas = || store.agents().unwrap().into_iter().find(|a| a.id == "ag_1").unwrap().replicas;
        assert!(!replicas(), "as it was: a new run replaces the last");
        assert!(store.set_agent_replicas("ag_1", true).unwrap());
        assert!(replicas());
        assert!(!store.set_agent_replicas("ag_none", true).unwrap());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn tunnels_from_before_have_no_title_until_one_is_set() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let mut c = Connection::open(&path).unwrap();
        for (i, sql) in MIGRATIONS.iter().enumerate().take(17) {
            let tx = c.transaction().unwrap();
            tx.execute_batch(sql).unwrap();
            tx.pragma_update(None, "user_version", i as i64 + 1).unwrap();
            tx.commit().unwrap();
        }
        c.execute("INSERT INTO agents (id, name, token_hash, created_at) VALUES ('ag_1', 'laptop', 'x', 100)", []).unwrap();
        c.execute("INSERT INTO tunnels (id, name, hostname, agent_id, target, created_at) VALUES ('tn_1', 'grafana', 'grafana.t.test', 'ag_1', 'http://127.0.0.1:3000', 100)", [])
            .unwrap();
        drop(c);
        let store = Store::open(&path).unwrap();
        let first = || store.tunnels().unwrap().into_iter().next().unwrap();
        assert_eq!((first().title, first().description), (None, None), "as it was: shown by its name");
        assert!(store.set_tunnel_appearance("tn_1", Some("Grafana"), Some("Team dashboards")).unwrap());
        assert_eq!((first().title.as_deref(), first().description.as_deref()), (Some("Grafana"), Some("Team dashboards")));
        // What an agent changes leaves it alone.
        store.update_tunnel(&TunnelRow { target: "http://127.0.0.1:3001".into(), ..first() }).unwrap();
        assert_eq!(first().title.as_deref(), Some("Grafana"));
        assert!(store.set_tunnel_appearance("tn_1", None, None).unwrap());
        assert_eq!((first().title, first().description), (None, None));
        assert!(!store.set_tunnel_appearance("tn_none", Some("x"), None).unwrap());
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn ssh_keys_stand_for_one_person_and_are_limited() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Store::open(&dir.join("db.sqlite")).unwrap();
        let mut users = Vec::new();
        for email in ["a@example.com", "b@example.com"] {
            let id = store.create_user(email, "", crate::authz::Role::Member, "not a real hash").unwrap().unwrap();
            users.push(id);
        }
        fn key<'a>(user_id: &'a str, fingerprint: &'a str) -> NewSshKey<'a> {
            NewSshKey { user_id, name: "k", algorithm: "ssh-ed25519", fingerprint, public_key: "ssh-ed25519 AAAA" }
        }
        let AddedSshKey::Added(first) = store.add_ssh_key(&key(&users[0], "SHA256:one")).unwrap() else { panic!("added") };
        assert!(matches!(store.add_ssh_key(&key(&users[1], "SHA256:one")).unwrap(), AddedSshKey::Taken));
        assert!(matches!(store.add_ssh_key(&key(&users[0], "SHA256:one")).unwrap(), AddedSshKey::Taken));
        for i in 1..ssh_keys::MAX_SSH_KEYS_PER_USER {
            assert!(matches!(store.add_ssh_key(&key(&users[0], &format!("SHA256:{i}"))).unwrap(), AddedSshKey::Added(_)));
        }
        assert!(matches!(store.add_ssh_key(&key(&users[0], "SHA256:more")).unwrap(), AddedSshKey::Full));
        assert!(matches!(store.add_ssh_key(&key(&users[1], "SHA256:more")).unwrap(), AddedSshKey::Added(_)), "the limit is per person");

        // Only its owner deletes a key.
        assert!(!store.delete_ssh_key(&users[1], &first.id).unwrap());
        assert!(store.delete_ssh_key(&users[0], &first.id).unwrap());
        assert!(!store.delete_ssh_key(&users[0], &first.id).unwrap());
        // And it goes with its owner.
        store.with(|c| c.execute("DELETE FROM users WHERE id = ?1", [&users[1]])).unwrap();
        assert!(store.ssh_keys().unwrap().iter().all(|k| k.user_id == users[0]));
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn deleting_a_tag_removes_it_from_tunnels() {
        let dir = std::env::temp_dir().join(format!("mp-store-{}", secret::random_string(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("db.sqlite");
        let store = Store::open(&path).unwrap();
        let (agent, _) = store.enroll(&store.create_enrollment(60, &EnrollmentSpec::default()).unwrap(), "laptop").unwrap().unwrap();
        assert!(store.create_tag("secret", "", true, None).unwrap());
        assert!(store.create_tag("dev", "", true, None).unwrap());
        store
            .insert_tunnel(&TunnelRow {
                id: "tn_a".into(),
                name: "a".into(),
                hostname: "a.t.test".into(),
                agent_id: agent,
                target: "http://127.0.0.1:1".into(),
                created_at: 0,
                kind: Kind::Http,
                public_port: None,
                allow: vec![],
                visibility: Visibility::Private,
                tags: vec!["dev".into(), "secret".into()],
                checks: true,
                check_path: "/".into(),
                cross_site: false,
                title: None,
                description: None,
                client_only: false,
            })
            .unwrap();
        assert!(store.delete_tag("secret").unwrap());
        drop(store);
        assert_eq!(Store::open(&path).unwrap().tunnels().unwrap()[0].tags, ["dev"]);
        std::fs::remove_dir_all(dir).ok();
    }
}
