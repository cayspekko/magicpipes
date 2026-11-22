# T07 trust tests

Part A (open findings without a test), part B (the rest of W6) and part C (W7 platform,
configuration and supply chain), written by the trust test author on
`claude/magicpipes-security-audit-d49c74` from base `3be90a4` (with `031fb16`, the assignment, on
top). No product code changed: only `#[cfg(test)]` modules beside the code, `trust.rs`, and one test
fixture field (`control/tests.rs` `Fixture::data` is now `pub(crate)`). No dependency added.

One worker wrote part C's tests and reading (files listed in its rows); the author read its report,
and the gates below ran over everything.

Run them:

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored     # server candidates and findings
cargo test --locked -p magicpipes-cli --test trust -- --ignored a_hostile_server_cannot_make_an_ip the_add_probe_connects_only
cargo test --locked -p magicpipes-core --lib a_tenth_release_candidate -- --include-ignored
```

Every new test was run alone (the ignored ones with `--include-ignored`) and failed or passed as
the tables say; the controls passed in each failing one. macOS only; nothing on Linux.

## Added

### Part A: open findings

| Test | Where | Covers | Result |
|---|---|---|---|
| `connections_that_never_finish_their_handshake_leave_the_site_its_places` | server `listen.rs` | SEC-064, ISO-Q1: `max_connections = 4`, PROXY on, 127.0.0.1 trusted; four connections send a PROXY header naming four clients and nothing more; a fifth for the management host's name must be answered within 2 s. Controls: answered before, and after they close | fails: SEC-064 |
| `one_sources_flood_of_udp_queries_leaves_a_resolver_its_answer` | server `certs/dns.rs` | SEC-065: 800 queries (twice `BURST`) for a name outside, never reading; then a query for a live challenge from another socket must be answered within 1 s. Controls: before, and 200 ms after. Failed 5 of 5 runs | fails: SEC-065 |
| `one_address_with_every_idle_tcp_connection_leaves_another_client_its_answer` | server `certs/dns.rs` | SEC-065: 32 idle TCP connections, then another client's query. Controls: before, after | fails: SEC-065 |
| `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log` | server `control/tests.rs` | SEC-066: an administrator's `user.create`, then 500 real register/unregister cycles of one agent (1,000 rows, nothing slowed them), then the same agent's rows copied in one transaction up to 100,000 (`MAX_AUDIT_ROWS` is a constant, so no test-sized limit without product code), then `prune()`. Control: the entry is there before the prune. 0.9 s | fails: SEC-066 (only the machine's rows are left) |
| `an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` | server `mgmt/mod.rs` | SEC-067: table full, bucket blocked; Eve fails from a fresh network the moment each attempt opens; an innocent client tries 10 s after each opening, 60 times. No clock: the bucket's `next` is moved as a wait would. Control: with nobody spending it, the innocent client gets in | fails: SEC-067 (0 of 60) |
| `an_account_with_no_link_this_hour_gets_one_after_thirty_addresses_used_the_share` | server `control/email.rs` | SEC-068: 30 /64s × 10 requests for links to 100 accounts (3 each) use the links' 300; an account with no link then asks from a new address. Control: the first address's 10 reached the mail server | fails: SEC-068 (300 sent, the 301st not) |
| (none) | `data/proxy.rs` | SEC-048's rest: the window between `dp.lookup` (`proxy.rs:84`) and `dp.generation.subscribe()` (`:104`) | not testable: see "Could not test" |
| `a_hostile_server_cannot_make_an_ip_address_the_tunnels_hostname` | `trust.rs` | SEC-049's rest: `login` answered with base domain `0.0.1` must be refused; then (config saying `0.0.1`) `Register` answered with `hostname = 127.0.0.1` (standing for 10.0.0.1) and `public_url` there. Control: an honest answer is probed at `honest.t.test` | fails: SEC-049 (login exits 0 and keeps `0.0.1`; the probe connected to the bystander on 127.0.0.1 10 times; `add` answered `probe_failed`, not `protocol`) |
| `the_add_probe_connects_only_at_the_servers_own_port` | `trust.rs` | SEC-049's port, for the owner: `public_url = https://<own hostname>:<bystander port>`, the name resolved to 127.0.0.1 (`MAGICPIPES_PROBE_ADDR`). Control: the honest answer never reaches the bystander | fails, ignored as SEC-049 "needs the owner's wire change" (10 connections to the bystander) |
| `a_thousand_networks_holding_one_login_each_can_push_out_anyones` | server `control/device.rs` | SEC-023's documented edge, LR-43: 999 IPv6 /48s each hold one login, plus the victim's; newcomers from new /48s. Control: the victim's login waits; no newcomer is refused | passes, pinning today's behaviour: the victim's login was pushed out after 66, 1,668 and 1,470 newcomers in three runs. Exception or change: the auditor's call |

### Part B: W6, the rest

| Test | Where | Covers | Result |
|---|---|---|---|
| `a_few_addresses_cannot_hold_every_established_connection` | server `listen.rs` | LR-42, ISO-Q1, test-sized (4 connections, 2 per client, as 10,000 and 64 scale): two addresses (PROXY) open two connections each and send no request; a third client's request must be answered. Controls: before, and after they close | fails: candidate T07-1 |
| `a_burst_of_reports_while_the_control_threads_are_busy_loses_no_audit_entry` | server `data/ssh.rs` | LR-26, V16: 300 `Report::Connect` for 300 people while the consumer isn't running (a slow or stuck database in life); then it starts. Control: what was queued is written | fails: candidate T07-2 (256 written, 44 lost, no log line or counter) |
| `the_used_code_table_is_bounded_and_full_refuses_only_newcomers` | server `data/gate.rs` | ISO-Q4, the `use_code` table: 10,000 users fill it; a held user still signs in, a newcomer is refused (fails closed), the size stays 10,000 | passes (filling it takes 10,000 real accounts signing in within 60 s) |
| `every_type_a_browser_renders_as_a_document_gets_the_sandbox` | cli `agent/serve/kinds.rs` | ISO-B6: 26 extensions (html, xhtml, xht, shtml, svg, svgz, xml, xsl, xslt, rss, atom, mht, mhtml, mml, rdf, …, upper case too): each is served as a type that can't run scripts, or gets the `sandbox` CSP. Control: text, images, CSS don't need it | passes. With and without `--site` end to end, and the listing's escaping, are already covered: e2e `served_pages_run_scripts_only_with_site`, `listing.rs` `names_are_escaped_everywhere` |
| `a_mail_server_that_never_answers_holds_up_mail_and_nothing_else` | server `control/email.rs` | ISO-Q5: a mail server that accepts and never speaks holds all 4 send places and a fifth invitation waits; another person's password sign-in is timed meanwhile. Control: the invitations were still pending | passes: sign-in in 0.41 s; every invitation `mail_failed`, the last after 24 s (12 s waiting + 12 s `SEND_TIMEOUT`). The test takes 24 s |

### Part C: W7 (the worker's)

| Test | Where | Covers | Result |
|---|---|---|---|
| `a_tenth_release_candidate_is_newer_than_the_ninth` | core `release.rs` | LR-38. Controls: rc.2 > rc.1, the release > rc.9 | fails: candidate T07-20 |
| `plain_http_goes_only_to_this_machine_named_plainly` | server `oidc.rs` | L36, EXC-19: plain HTTP refused before connecting by `allowed_url`, `request`, `post_json` for private ranges, 169.254.169.254, fd00::/fe80::, 0.0.0.0, 127.0.0.2, `127.1`, decimal/hex loopback, `::ffff:127.0.0.1`, long-form `::1`, `localhost.example.com`, userinfo tricks, file/gopher/ws. Pins: HTTPS to private addresses is allowed; no debug-build gate on plain HTTP to loopback | passes |
| `outbound_requests_do_not_follow_redirects` | server `oidc.rs` | L36: a 302 from a provider or webhook receiver is not followed; its target gets 0 connections. Control: the target answers | passes |
| `an_answer_is_read_up_to_its_limit_and_no_further` | server `oidc.rs` | L36, ISO-Q5: a 64 MiB answer is refused and not read whole. Control: `MAX_RESPONSE - 16` is read | passes |
| `a_peer_that_never_answers_is_given_up_on` | server `oidc.rs` | L36, ISO-Q5: `post_json` ends at its timeout, `request` at 4 s. Control: a 204 receiver | passes |
| `a_webhook_reaches_any_port_and_path_on_this_machine` | server `control/notify.rs` | L36, EXC-19's edge: `http://127.0.0.1:<any>/internal/admin/shutdown` is accepted and POSTed, and the status is shown | passes (pins today's behaviour) |
| `a_failed_webhook_does_not_tell_an_open_port_from_a_closed_one` | server `control/notify.rs` | L36. Control: the open port is reached and both fail | fails: candidate T07-21 |
| `starttls_mail_is_never_sent_without_tls` | server `mail.rs` | RUSTSEC-2026-0560: a server (or someone in between) that doesn't offer STARTTLS gets only QUIT after EHLO. Control: `tls = "none"` gets NOOP | passes |
| `a_hostile_mail_server_gets_an_error_not_a_panic_or_our_memory` | server `mail.rs` | RUSTSEC-2026-0562/-0565 with lettre 0.11.24: a white-space EHLO line, a 64 MiB reply line | passes |
| `secrets_are_private_under_umask_zero` | server `main.rs` | L37, in a child copy of the test binary with `umask(0)`: db, -wal, -shm, admin-token, session-key, ssh-host-key, ssh-user-ca, dev-ca/ca.key, a provider secret, smtp-password (rewritten over a 0666 file), a `VACUUM INTO` backup: all 0600; data_dir, dev-ca, secrets, backups: 0700. Control: a plain write is 0666 | passes |

## Candidates

### T07-1 Two addresses per 64 places hold every established connection of the public listener (LR-42)

- **Expected** (ISO-Q1): a few client addresses can't hold every tunnel's place on the public listener.
- **What happened**: at test size (4 places, 2 per client) two addresses holding idle connections
  shut out a third client; at the defaults that is 10,000 / 64 = 157 addresses (one IPv6 /56 of
  /64s), each connection kept `header_read_timeout` (30 s) before a request. Controls passed.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_few_addresses_cannot_hold_every_established -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/listen.rs` `admit`/`client_slot` (`max_per_client`
  per address within one `max_connections` count; no share per tunnel and no tighter share for
  connections that have sent nothing yet). Same arithmetic as SEC-064 in the handshake stage.
- **Attacker**: T1 Eve with ~157 addresses or /64s, reconnecting every 30 s. Suggested severity:
  Medium with SEC-064, or the auditor folds it into SEC-064's fix (the finding already says "the
  documented limits allow the same addresses to hold every established connection too").

### T07-2 A burst of gateway, terminal, desktop or `connect` reports drops audit entries silently (LR-26)

- **Expected** (V16, ISO-Q3): every connection through the gateway, a terminal, a desktop or
  `magicpipes connect` leaves its audit entry, or the server says some were dropped.
- **What happened**: with the consumer held up, 300 reports for 300 people: 256 written, 44 lost,
  with no log line and no counter.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_burst_of_reports -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/data/ssh.rs:41` (`REPORT_QUEUE` 256) and every
  producer's `let _ = … try_send` (`data/ssh.rs:395`, `data/terminal.rs:242/282/315`,
  `data/desktop.rs:264/300/305/424`, `data/connect.rs:174`); one consumer task doing SQLite writes
  (`control/ssh.rs:148-186`). A dropped `HostKey` also leaves a machine's key unpinned (trust on
  first use again); a dropped `KeyRefused` loses an alert.
- **Attacker**: anyone who can open many connections while the database is slow (a backup's
  `VACUUM INTO` holds the store), or a member hiding their own `connect` among others'. Suggested
  severity: Low.

### T07-20 Pre-release versions compare as strings: `-rc.10` sorts before `-rc.9` (LR-38)

- **Expected**: numeric pre-release identifiers compare as numbers (SemVer 11.4).
- **What happened**: `0.3.0-rc.10 < 0.3.0-rc.9`.
- **Command**: `cargo test --locked -p magicpipes-core --lib a_tenth_release_candidate -- --include-ignored`
- **Likely cause**: `crates/magicpipes-core/src/release.rs:182` (`a.cmp(b)` on the text), used by
  `upgrade::Offer::of` (`core/src/upgrade.rs:97`).
- **Effect and attacker**: a machine on rc.9 is told it is current when rc.10 exists; one on rc.10+
  is offered the signed rc.9 as newer, a downgrade with `--upgrade`. Forcing it needs control of the
  release source (a mirror or `MAGICPIPES_RELEASE_SOURCE`) and a genuinely signed older rc; the
  workflow does sign pre-releases (any `v*` tag), though the default `latest` source skips them.
  Suggested severity: Low.

### T07-21 A webhook's error tells an administrator whether a port behind the server is open (L36)

- **Expected**: a failed delivery to a closed port and to an open non-TLS port read the same.
- **What happened**: open: "TLS with 127.0.0.1:P: received corrupt message…"; closed:
  "connecting to 127.0.0.1:P: Connection refused". A filtered port differs by the 10 s timeout.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_failed_webhook_does_not_tell -- --include-ignored`
- **Likely cause**: `crates/magicpipes-server/src/oidc.rs:900`, `:903` (error context names the
  step), `control/notify.rs:240`, `:576-590` (`test_webhook` returns it to the UI and API; the last
  delivery's text is kept and shown); `allowed_url` (`oidc.rs:58-61`) lets HTTPS go to any address.
  Provider discovery (`oidc.rs:600`) and the GitHub check (`github.rs:179`) share `send`; not
  tested separately.
- **Attacker**: an administrator or someone with an admin session (T7) maps TCP ports on any host
  the server reaches. Suggested severity: Low. Fix options (owner's): one generic error text, or
  refuse private and loopback addresses for HTTPS too.

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| SEC-064, -065, -066, -067, -068 | Each now has a failing test (part A) | tables above |
| SEC-048's rest | By reading: between `lookup` (`data/proxy.rs:84`) and `subscribe()` (`:104`) there is no `.await` on the private path (`gate::reserved` at `:96` returns). A publish on the control threads can land in that window: `gate::check` then judges the old `route`, and the receiver counts that publish as seen, so `Admitting::still_admitted` doesn't look until another publish. Subscribing before `lookup` closes it. No test can place a publish there without a hook in product code | `proxy.rs:84-105`, `:253-264` |
| SEC-049's rest | Confirmed both: the all-digit base domain (login `main.rs:803` allows digits and dots), and the port (owner's wire change) | two trust tests |
| SEC-023's edge, LR-43 (first part) | Confirmed and pinned: with 1,000 networks holding one each, newcomers push out an arbitrary login, the victim's within hundreds to a few thousand | device.rs test |
| LR-42 | Candidate T07-1 | listen.rs test |
| LR-26 | Candidate T07-2 | data/ssh.rs test |
| LR-38 | Candidate T07-20 | release.rs test |
| ISO-Q4 `use_code` | Bounded; fails closed for newcomers when full; needs 10,000 real accounts | gate.rs test |
| ISO-B6 | Holds: every document type gets the sandbox without `--site`; listing names escaped | kinds.rs test; existing e2e and listing tests |
| ISO-Q5 mail | Holds: a silent mail server delays only mail, each send ends within `SEND_TIMEOUT` (12 s) plus its wait for a place | email.rs test |
| ISO-Q5 providers, webhooks | Hold: 4 s / 10 s timeouts, 256 KiB answers, no redirects | oidc.rs tests |
| L32 UDP flows | By reading: one address (`client_key`) holds `udp_max_flows / 8` of a UDP tunnel's flows (`data/ports.rs:62-64`, `:269-277`), so 8 source addresses take them all, and UDP sources can be forged, so one sender with spoofing does. Per tunnel and port, not across tunnels. Not run: loopback gives one IPv4 source on macOS | `data/ports.rs` |
| L36 | Webhooks and providers: plain HTTP only to literal 127.0.0.1, localhost, [::1] (no debug gate, so EXC-19 is wider than "for tests"); HTTPS anywhere (T07-21's oracle); webpki roots only. Release sources: plain HTTP allowed by design, signed manifest + SHA-256 + size, ≤5 redirects never https→http, bounded and timed. Mail: `starttls` is required TLS, `none` to any host is accepted without a username: links cross the network in clear to a non-loopback relay (proposal: `none` only to loopback, or a warning) | worker's tests; `core/upgrade.rs:113-260`; `mail.rs:47-66`; `config.rs:189-283` |
| RUSTSEC-2026-0560/-0562/-0565 | Fixed by lettre 0.11.24 (`Cargo.lock:1546`). No downgrade in configuration: the only plaintext mode is the explicit `none` | mail.rs tests |
| L37 | Holds under umask 000 (all secret files 0600, directories 0700). Notes: SQLite creates the `VACUUM INTO` file 0644 & ~umask before the chmod (safe only inside 0700 `backups/`); `dev-ca/ca.crt` is 0666 under umask 000 (`certs/authority.rs:61`, public data in a 0700 directory). A backup holds the whole database: password hashes, digests of tokens and sessions, TOTP keys and SSO tokens encrypted under `session-key` (same data_dir), the audit log; restoring one brings back sessions and tokens revoked since | main.rs test; `store/mod.rs:566-571`; `handover.rs:538-560` |
| L38, V16 under a flood | Data-plane refusals are `debug` (listen.rs, private-tunnel refusals not at all), except port and SSH gateway "too many connections; refusing", `warn` once per refused connection with no rate limit (`data/ports.rs:213`, `data/ssh.rs:147`): an attacker sets the log's volume. tracing-subscriber 0.3.23 escapes control characters only in `message` and not `\n`/`\r`; `%` fields are raw, so the code relies on cleaning first: agent names (`control/mod.rs:538`, bidi and U+2028 pass), terminal logins, SSH hosts are cleaned. A mail server's reply text reaches `warn` lines raw (`control/email.rs:442/514`, `control/notify.rs:469`). No token, cookie, code or key value is logged at any level (grep) | worker's reading |
| L35 | By reading: every action pinned to a tag or branch, none to a SHA (`ci.yml`, `release.yml`), including those that build the signed binaries; `rust-cache` in release builds restores caches written by main-branch CI; no `pull_request_target`; least-privilege permissions; signing key only in `publish` via the `release` environment. No SBOM, provenance or image signatures; images pushed by tag. Proposals: pin by SHA, no cache in release builds, SBOM + provenance, signed images | workflows |
| Docker, Kubernetes | Docker: non-root, scratch, compose read-only with `cap_drop: [ALL]`, `no-new-privileges`; base images not pinned by digest (`Dockerfile:13`, `docker/Dockerfile.release:11` `alpine:3`); no memory or pids limits; images carry no third-party license files while archives do. Kubernetes: no `seccompProfile`, default service account token mounted, sidecar example without securityContext or resources, images by tag, no NetworkPolicy, Ingress mode's ClusterRole cluster-wide (the doc names the namespaced option) | `docs/KUBERNETES.md:152-300` |
| deny.toml, vendored assets | deny.toml sound (`aws-lc` not banned, rustls+ring held by review). Vendored: READMEs and licenses present; IronRDP files match their stated sha256; xterm and noVNC files carry no version string to compare; release.yml copies licenses into archives, not images | worker's reading |
| EXC-07 | Accurate: in default ACME mode every tunnel hostname, private ones too, goes to CT logs; README doesn't say so | `certs/mod.rs:10`, `:414-437` |
| EXC-19 | Accurate, but plain HTTP to loopback is allowed in release builds too, not only for tests; the test release key is debug-only | `oidc.rs:58-61`; `release.rs:85-92` |
| L39 | No `SECURITY.md`: T08 drafts it (not a test) | |

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| SEC-048's rest | The window has no `.await`; a test can't put a publish in it without a hook in product code | Reading (above); the fixer subscribes before `lookup` |
| ISO-Q1: SSH gateway authenticated connections per client; many IPv6 /64s through a trusted proxy's header (end to end) | Not reached this turn | A trust test through `trusted_proxies`, as `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway` does |
| ISO-Q3: LR-40 (server memory with a `HostileAgent` that never reads), LR-41 (4 × 256 register/unregister calls while another agent's ping and a management page are timed), ACME orders, certificates and ports one agent can use up | Not reached this turn (end-to-end and memory measurement). Ports: `max_ports_per_agent` 10, `max_tunnels_per_agent` 50 by config; ACME orders not read | `HostileAgent` with one connection and the server's RSS before and after; a flood task with `Env::eventually` timings |
| ISO-Q5: stalled OIDC provider during another person's sign-in end to end, DNS client, database | Not reached (the database: e2e `a_stuck_database_does_not_hold_up_tunnels` already covers tunnels) | `FakeOidc` held open, timing a password sign-in and a page |
| LR-32 (a shell tunnel's kept connection after it is added again) | Not reached | An e2e holding a pooled connection across `add` |
| LR-34 (256 × 1 MiB queued input per writable terminal session) | Not reached; needs the agent's RSS under load | A program that never reads, and the agent's memory |
| LR-43: SEC-052's `Holder::of` cost per static request; SEC-061's `mark_email_verified` between the two checks | Not reached | A benchmark (data path) and a trace of `sso_session` |
| L32 on loopback | macOS has one IPv4 loopback address | Linux (127.0.0.0/8) or PROXY-free raw sockets |
| T07-21 for provider discovery and the GitHub check | Same `send` path, not tested separately | The two-port test via `oidc::discover` |
| L35, Docker, K8s checks against upstream | No fetching allowed; a workflow can't run here | SHA lookups for actions; `npm pack` of xterm and noVNC; a cluster |
| L38 forged lines end to end | By reading no uncleaned T1-T3 string reaches a raw field; mail replies do (configured server) | An e2e with a FakeSmtp reply carrying `\n` and `MAGICPIPESD_LOG=info` |
| Anything on Linux (SEC-053, LR-35's depth, the umask test there) | macOS only | Lima |

## Harness added

- `control/tests.rs`: `Fixture::data` is `pub(crate)` (a data-plane test sends reports through it).
- `certs/dns.rs` tests: `second_loopback` (127.0.0.2 where the system has it), `udp_answer`.
- Worker's: test helpers in `oidc.rs` (`raw_server`, `http_answer`), `control/notify.rs`
  (`listener`), `mail.rs` (`fake_smtp`, `local`, `wait_for`), `main.rs` (`in_umask_zero`, a
  child copy of the test binary under umask 000).

## Gates

Author's runs on the commit with this report (macOS):

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo test --locked --workspace --no-fail-fast`: every binary passed: cli unit 66, e2e 86 (8 ignored), trust 92 (12 ignored), core 48 (1 ignored), server 298 (10 ignored), bench 1 + 2. The ignored ones are this turn's failing tests and the earlier ones listed in the assignment.
- `cargo deny check`: not run (no dependency changed).
