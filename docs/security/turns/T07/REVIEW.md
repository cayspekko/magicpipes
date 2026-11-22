# T07 review

Reviewer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` at `c3310ae`. Part 1 diffs the
fixes (`7e14be2..HEAD`); part 2 reads the assignment's parts B and C from base `3be90a4`. macOS only.

What I ran:

- `cargo test --locked -p magicpipes-server --bin magicpipesd`: 310 passed, **1 failed**
  (`reports_that_dont_fit_are_counted_and_the_count_written_down`: 211 written where 256 were
  expected; it passed 5 of 5 times alone, so it is flaky, see Tests), 4 ignored.
- `cargo test --locked -p magicpipes-core --lib`: 50 passed.
- `trust` `a_hostile_server_cannot_make_an_ip_address_the_tunnels_hostname` and
  `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it`: pass.
- A probe for SEC-064, in a copy of `HEAD` made with `git archive` in my scratch directory, not in
  the checkout. It is SEC-064's own test with one extra connection to a tunnel that completes its
  handshake, gets an answer and stays open before the four PROXY-only connections. It **fails**:
  the management host doesn't answer within 2 s, and both controls in the test pass. The script that
  adds it was `probe.py` in this session's scratch directory, not committed; T07-R-1 describes the
  exact test.

Not run: clippy, `cargo deny`, the whole `trust` and e2e suites, the ignored browser tests, and
`scripts/bench`.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-064 | **not fixed** (T07-R-1) | In `serve_with_site` the accept-stage `ticket` (`listen.rs:368`) is shadowed, not dropped, by the side's ticket (`:384`), so it stays in `setting_up.waiting` until the connection ends. Every established connection on the public listener (a visitor's keep-alive, and every agent's session when the management host is served there) therefore leaves a stale entry in that queue, and these are the oldest. `make_room` (`:228`) pops one, cancels a token nobody is watching any longer, and returns true. `accept` then waits on `acquire_owned` (`:455`) with no timeout. **An input that still gets through**: one connection to any tunnel, open from before the flood, plus four PROXY-only connections; the site doesn't answer (probe above). The test passes only because its control connection closes before the flood. The fix's design (giving way) is sound: dropping the accept ticket once the handshake is done (or `drop(ticket)` before `place`) should close this. |
| SEC-069 | verified, with a concern (T07-R-2) | The cause is gone: a connection that has sent nothing gives way, and the tunnels' and site's tickets go to `serve_conn` and are dropped at the first request (`:128`). The concern is the variant the fixer names. A connection that sends one request is never asked to give way, and hyper's `header_read_timeout` (30 s) is the only bound between requests (`hyper-1.12.0/src/proto/h1/conn.rs:224`; `body_idle_timeout_secs` defaults to off). So 157 /64s each sending a request on 64 connections every 25 s (about 400 requests/s) still hold every tunnel's place. On the management site it takes **16** /64s (1,024 / 64). The fixer's own `a_connection_that_has_asked_keeps_its_place` shows this at size 2 |
| SEC-065 | verified, with a concern | The share per source, the reserve and the TCP share per source hold, and the retain over `MAX_SOURCES` is reached only above `RESERVED`, so a forged-source flood can't make it run more often than the total rate allows. Remaining, both stated by the fixer: forged queries for a live challenge name use the whole rate, and 5 sources reconnecting faster than a resolver's round trip push out its TCP connection. On macOS the UDP test passes through the reserve, not the share (one loopback address) |
| SEC-066 | verified (by reading for the trust test) | `audit_share` is correct water-filling (I checked the unit cases by hand), and the windowed delete uses SQLite's `ROW_NUMBER` on the control threads. I agree that `control/tests.rs:1641` asserts the bug and is wrong; I did not run the test with that line removed. Concerns: the actor `anonymous` is shared by failed sign-ins (which T1 can inflate) and SEC-070's new `audit.dropped` entry, so that record of loss is among the first to be pruned (T07-R-5). There is still no rate on registrations (proposal L29) |
| SEC-049 (base domain) | verified | `a_domain_name` refuses an all-digit or `0x` last label and anything that parses as an IP address, at `enroll` and again in `foreign_address`, so a `config.json` saved earlier can't get round it. Octal (`0177.0.0.01`) and trailing-dot forms end in digits and are refused. The trust test passes. The port stays the owner's |
| SEC-067 | not fixed (as reported) | I checked the fixer's argument: every way to admit a second fresh client in a blocked bucket is something Eve can probe for free, or it hashes every password. For the auditor: an exception or the owner's per-account share |
| SEC-068 | verified, with a concern | The reserve is taken only after the share, and both are given back on `RateLimited` or a failed store. A residual the test doesn't use: 40 addresses asking for links to 400 known verified accounts use up the share and then the 100-link reserve, after which an innocent account's first link is refused again. The attacker needs to know more than 100 verified addresses. `give_back` across a window rollover gives one extra; harmless |
| SEC-070 | verified, with a concern | `DataPlane::report` covers all nine producers (none sends directly). The count and the line are written, and the data plane never waits. The new test is flaky (Tests). Its entry's actor is `anonymous` (T07-R-5) |
| SEC-071 | verified | SemVer 11.4 order, numbers of any length compared by length then digits, and a text tie-break that keeps the order total. What old agents do is stated correctly |
| SEC-072 | verified, with a concern | Every failure before an answer now reads the same. Timeouts still have their own text, "no answer within N seconds" (`oidc.rs:868`, and `request`'s "timed out"), so a closed or refused port reads differently from a filtered or silent one. Whether a host is firewalled is still told. That is the timing the fixer names, but here it is in the text and needs no clock. The new `info` line logs only `authority`, never the path (Slack-style secret URLs stay out) |
| SEC-074 | verified, with a concern (T07-R-4) | `Refusals` is lock-free and correct (a failed CAS keeps the count). Siblings missed: `control/device.rs:162` (the device-login machine name, from T1, shown on the approval page and written to the audit detail) still filters only `is_control`, so bidi overrides and U+2028 pass. `control/sso.rs:150` logs a mail server's reply with `%e.message`, unescaped |
| SEC-076 | verified, with a concern | The manifests are as described. The NetworkPolicy's first egress rule (`docs/KUBERNETES.md:213`) has no `to`, so the pod may reach port 443 anywhere, which includes the in-cluster API server's Service and every HTTPS Service in the cluster. The comment suggests `ipBlock` but the example doesn't use it. Not applied to any cluster (none here) |
| SEC-048 (rest) | verified (by reading) | `publish` stores the table before bumping the generation (`data/mod.rs:515-516`), and the request subscribes before its second lookup, so every interleaving is either in the route checked or seen as changed. A refusal on the second lookup answers like an unknown name. The trust test passes. A public tunnel's response has no watch at all (Unconfirmed U1) |
| SEC-073 | verified | `in_clear_elsewhere` warns at start-up, on reload and on the Settings page; `::ffff:127.0.0.1` is warned about, which errs safe. The page was not looked at in a browser (the fixer said so) |
| README (EXC-07) | verified | Accurate; it names the wildcard and private-authority options |

## Tests

| Test | Sound? | Note |
|---|---|---|
| `listen.rs` `connections_that_never_finish_their_handshake_leave_the_site_its_places` | **incomplete** | Its control connection closes before the flood, so the queue has no stale entry. The same test with one established connection kept open fails (T07-R-1) |
| `listen.rs` `a_few_addresses_cannot_hold_every_established_connection` | sound for what it claims | Idle connections only. The variant that sends one request isn't covered (T07-R-2) |
| `listen.rs` `a_connection_that_has_asked_keeps_its_place` (new) | sound | Fails if eviction touched connections that have asked. It also pins T07-R-2's residual |
| `listen.rs` `refusals_make_a_line_an_interval_with_their_count` (new) | sound, uses a clock | 250 ms sleep against a 200 ms interval; small risk under load |
| `certs/dns.rs` both SEC-065 tests | sound | On macOS the UDP one shows the reserve, not the share |
| `certs/dns.rs` `each_source_has_a_share_and_challenges_keep_a_reserve` (new) | sound, uses a clock | `passed == 50` holds if 100 calls take under 40 ms |
| `store::users` `the_audit_log_is_pruned_from_whoever_wrote_the_most` (new) | sound | Fails with the old `MAX(id) - n` delete |
| `control/tests.rs` `one_machines_registrations_cannot_push_…` (still ignored) | **wrong** | Line 1641 asserts the bug (`all(… "tunnel.")`). For the auditor and T09: drop or invert it |
| `data/ssh.rs` `a_burst_of_reports_…_loses_no_audit_entry` (still ignored) | cannot hold as written | As the fix list foresaw. T09: assert either all written or the loss recorded |
| `data/ssh.rs` `reports_that_dont_fit_are_counted_and_the_count_written_down` (new) | **flaky** | `tokio::time::interval`'s first tick fires at once, and `select!` can write `audit.dropped` before the 256 queued reports. The loop stops on that entry, so it can read fewer than 256 (`left: 211` in my full server run; it passed 5 of 5 times alone). Fix in the test: wait for 256 `tunnel.connect` rows too. The product's only change would be `interval_at(now + DROPPED_EVERY)` |
| `control/email.rs` SEC-068 test | sound | 100 accounts. It doesn't cover the reserve being used up (concern above) |
| `control/notify.rs` `a_failed_webhook_does_not_tell_…` | sound for open against closed | Filtered or silent isn't compared (concern above) |
| core `release.rs` both tests | sound | |
| `control/users.rs` `names_lose_what_changes_how_a_line_reads` (new) | sound for `clean_name` | Doesn't reach `device.rs:162` (T07-R-4) |
| `mail.rs` `mail_in_clear_to_another_host_is_said` (new) | sound | |
| `trust` `a_hostile_server_cannot_make_an_ip_address_the_tunnels_hostname` | sound | Passes; controls pass |
| Test author's part B and C tests (TESTS.md) | read, not re-run except those in the server and core binaries | `a_thousand_networks_holding_one_login_each…` pins today's behaviour (its pass is not an invariant). `a_webhook_reaches_any_port_and_path_on_this_machine` pins EXC-19's real edge |

No fixer commit changed an assertion in a trust test: the only lines removed from tests are
`#[ignore]` lines (checked with `git diff 7e14be2..HEAD -- crates | grep '^-'`).

## Candidates

### T07-R-1 The handshake-stage queue keeps an entry for every established connection, so SEC-064's giving way doesn't happen

Severity: **Medium**, as SEC-064, of which it is the unfixed remainder · Attacker: T1 Eve, as in
SEC-064 (about 157 addresses or /64s). No extra precondition on a live server: any established
connection on the public listener is enough, and agents' sessions are established connections
when the management host is served there · Path: `listen.rs:368` the accept ticket is entered in
`setting_up.waiting`, `:384` it is shadowed by the side's ticket and lives until the task ends,
`:228` `make_room` pops the oldest entry (a stale one) and returns true, `:450-455` `accept` waits
for a permit that wasn't freed · What they get: SEC-064 unchanged, with the management host and
every tunnel unreachable while the handshake places are held. Each newcomer uses up one stale
entry and then waits in `accept` with no timeout · Breaks: ISO-Q1, ASVS 15.2.2, 2.4.1, CWE-400 ·
How to test: SEC-064's test, with this before the four connections. A connection with a PROXY header
for `198.51.100.7` completes TLS to `app.t.test`, gets an answer, and is kept (hold `sender`).
Drop it after `held`. Today `during` is `None`, and both controls pass.

### T07-R-2 One request per connection every 25 seconds still holds every place: 157 /64s for the tunnels, 16 for the management host

Severity: Medium (proposed; the management half stops agents from reconnecting, administrators
from signing in and device approvals, which by the letter of the scale is High, "one
unauthenticated client stopping every tenant", with a /60) · Attacker: T1 with 16 IPv6 /64s (one /60)
for the management site (`management.max_connections` 1,024, 64 per client, `mgmt/mod.rs:310-318`).
Each opens 64 TLS connections with SNI the management host, sends `GET /sign-in` on each, and
repeats it every 25 s, about 41 requests/s in all. For the tunnels it takes 157 /64s and about 400
requests/s · Path: `listen.rs` `FirstRequest::call` (`:128`) takes a connection out of `Waiting`
at its first request, and after that nothing asks it to give way. hyper closes an idle keep-alive
only at `header_read_timeout` (30 s), and the site sets `idle_timeout: None`
(`mgmt/mod.rs:318`). New management connections then hit `place`'s `Err(_)` branch and are
dropped. The agent gateway route (`AGENT_CONNECT_PATH`) is on this same site · What they get:
agents that lose their session can't come back, and nobody reaches the management UI or API
· Breaks: ISO-Q1, ASVS 15.2.2, 2.4.1, API4, CWE-770 · How to test:
`a_connection_that_has_asked_keeps_its_place` at size 2 already shows the mechanism. A site test with
`max_connections = 4`, `max_per_client = 2`: two clients (PROXY) each keep two connections that
have asked once. A third client's request to the site must be answered. Options for the owner: a
smaller share per client of the management site, idle connections that give way after their first
answer once places run short (the oldest idle first), or an idle timeout on the site.

### T07-R-3 Release builds let an administrator post to any port and path on the server's loopback (EXC-19 is wider than "for tests")

Severity: Low · Attacker: an administrator, or T7 with an administrator's session ·
Path: `oidc.rs:58` `allowed_url` allows `http://127.0.0.1|localhost|[::1]` with any port and path,
in every build. `control/notify.rs:245` `check_url` takes it, and `post_json` sends a signed JSON
POST and shows the status. Provider discovery and the token endpoint go through the same function
· What they get: requests to services bound to the server's loopback (local admin endpoints,
metrics push gateways, a container runtime's TCP API), with the answer's status shown. Combined
with T07-R-6's timeout text, a port map of the server host · Breaks: CWE-918, ASVS V13
(outbound allowlist) and V12 · How to test: already pinned by
`control/notify.rs` `a_webhook_reaches_any_port_and_path_on_this_machine`. The proposal: allow
plain HTTP to loopback only in debug builds or behind a setting, as EXC-19's wording says.

### T07-R-4 SEC-074 missed two siblings: the device-login machine name and an SSO mail error

Severity: Info · Attacker: T1, who starts a device login (`POST` to the device-login API) with a
name holding U+202E or U+2028 · Path: `control/device.rs:162` filters only `is_control`. The name is
shown on the approval page (`mgmt/accounts.rs:689,700`, escaped but not stripped of direction marks)
and written to the audit detail (`device.rs:244`). Separately, `control/sso.rs:150` logs
`%e.message`, which contains the mail server's reply, without `escape_debug` · What they get: an
approval prompt whose machine name reads backwards or across a line, and a mail server that breaks
one log line · Breaks: ASVS 16.4.1, CWE-117 · How to test: extend
`names_lose_what_changes_how_a_line_reads` to `start_device_login`, and look at `device_request`'s
`agent_name`.

### T07-R-5 The record that audit entries were lost is written under the actor T1 can inflate the most

Severity: Info · Attacker: T1, who inflates the `anonymous` actor with failed sign-ins (rate-limited,
but up to 100,000 per 5 minutes across buckets, from SEC-067's numbers) · Path:
`control/ssh.rs:198` writes `audit.dropped` as `anonymous`, and `store/users.rs` `prune_audit`
trims the largest actors first · What they get: after a burst that loses reports, the entry that
says so is among the first pruned at the next hourly prune · Breaks: ASVS 16.4.2 · How to test:
`audit.dropped`, then 100,001 `login.failed` rows as `anonymous`, then `prune`; it is gone. Fix
option: a system actor of its own (`server`).

### T07-R-6 A webhook's or provider's timeout text still tells a filtered or silent port from a closed one

Severity: Info (SEC-072's remainder; the fixer names timing) · Attacker: an administrator or T7 ·
Path: `oidc.rs:868` "no answer within N seconds" and `request`'s "timed out" against the single
text in `send` · What they get: whether a host or port behind the server is firewalled or silent,
in text, without timing · How to test: SEC-072's test with a third listener that accepts and never
writes. The deliveries read differently.

## Unconfirmed

- **U1. A public tunnel's response under way isn't watched.** If the tunnel turns private, an
  anonymous streaming response (SSE, a long download) keeps going: `data/proxy.rs` gives a public
  route `(None, None)`, so there is no `Admitting` wrapper. WebSockets do go through `revoked`.
  To settle it: a trust test where a public SSE stream flows, the tunnel is registered again as
  private, and the stream must stop.
- **U2. The SEC-064/069 fix costs a mutex per connection three times** (enter, first request, drop)
  on one map per listener. The fixer measured -4% for new connections on macOS, and Linux musl
  wasn't run. `needs-bench` stands.
- **U3. TOML parse errors may quote a line that holds an inline secret** (`client_secret`,
  `password`) in the start-up error. Not traced. To settle it: a config with a syntax error on
  such a line, and read the message.
- **U4. The signing job signs whatever the unprotected build jobs uploaded**, and those jobs use
  `rust-cache` and actions pinned by tag. Same as SEC-075, by reading; nothing new to test here.

## ASVS

**The ASVS 5.0.0 text was not fetched.** The assignment rules out fetching anything from the
internet, so I worked at section level from the chapter structure. Requirement numbers are given
where I am confident of them; the auditor should check them against the text.

| Requirement | Verdict | Evidence |
|---|---|---|
| V11 (release signatures): approved algorithms, keys built in | met | Ed25519 manifest signed in the `release` environment only; binaries trust `RELEASE_KEYS` (`core/release.rs`); the test key only in debug builds (`release.rs:31`, ARCHITECTURE.md:1167). The key inventory and rotation are EXC-24 |
| V11: version comparison as part of downgrade defence | met now | SEC-071 |
| V12.1 TLS on outbound clients | met | rustls with ring and webpki roots for providers, webhooks and GitHub (`oidc.rs` `tls_config`). Mail `starttls` is required TLS (`Tls::Required`), and lettre 0.11.24 fixes the three advisories |
| V12.2/12.3 encrypted service-to-service | met, partly | Plain HTTP only to loopback (T07-R-3). Mail `tls = "none"` is allowed with a warning (SEC-073) |
| V12.3 TLS clients validate certificates | met | `ServerName` from the URL; no `danger` verifiers in the outbound clients |
| V13.1 configuration documentation | met | README's "defaults that loosen" table, `magicpipesd.example.toml` |
| V13.2 backend communication: allowlist of outbound destinations | **not met** | HTTPS to any address, including private and loopback ones, for webhooks and providers (T07-R-3, T07-R-6, SEC-072's proposal) |
| V13.3 secret management | met at L2 for files | 0600 in 0700 under umask 000 (`main.rs` test `secrets_are_private_under_umask_zero`). No vault (n/a for a self-hosted single binary, said in EXC-24's spirit) |
| V13.4 unintended information leakage | met, partly | No version banner was found in what I read. The webhook and provider error oracle is T07-R-6 |
| V14.1 data protection documentation | met, partly | ARCHITECTURE describes what is stored. What a backup holds (sessions and token digests come back on restore) isn't said to the operator: TESTS.md L37, for T08's docs |
| V14.2 sensitive data in URLs and logs | met | Webhook URLs are reduced to their host in errors and logs (`notify.rs:240`, and the SEC-072 log line). Tokens travel in the fragment. A grep found no secret written to a log field |
| V14.2 retention | met, partly | Audit 100,000 rows and an age limit, pruned hourly. The table grows unbounded between prunes (about 600 rows/s from one machine; L29) |
| V14.3 client-side | not reassessed | T03 |
| V16.1 logging inventory | **not met** | No document lists which events go to the audit log and which go to the text log, or at what level (TESTS.md L38 found it by reading). For T08's docs |
| V16.2 log entry content (when, who, where, what) | met | Audit rows carry `at`, `actor`, `action`, `resource`, `detail`; the text log has a level and target |
| V16.3 security events | met, partly | Sign-ins and refusals are recorded. Connection refusals are now counted at `warn` (SEC-074). Data-plane refusals of private tunnels are at `debug` |
| V16.4.1 log encoding | met, partly | `clean_name` and `escape_debug` on mail replies; the remainder is T07-R-4 |
| V16.4.2 log protection | met, partly | SEC-066 fixed; T07-R-5 |
| V16.4.3 separate log system | not met (by design) | Owner's (T06) |
| V16.5 error handling | met | Generic errors to administrators for outbound failures (SEC-072); fail closed for unreadable webhook files (`notify.rs:323`) |
| Top 10:2025 A02 misconfiguration | met, partly | Safe defaults. The NetworkPolicy example is too wide (SEC-076's concern), and base images aren't pinned by digest (TESTS.md) |
| A03 supply chain | **not met** | Actions pinned by tag, no SBOM, provenance or image signatures (SEC-075, proposals). `cargo deny` passes (fixer's run) |
| A04 cryptographic failures | met | As V11 and V12 |
| A08 software and data integrity | met for binaries, not for images | Signed manifest with SHA-256 for binaries; images unsigned (SEC-075) |
| A09 logging and alerting failures | met, partly | T07-R-4, T07-R-5, V16.1 |
| API7 SSRF | **not met** | T07-R-3 (loopback over plain HTTP), HTTPS to private ranges |
| API8 security misconfiguration | met, partly | As A02 |
| Proactive Controls C5 (secure by default) | met, partly | The loopback HTTP default (T07-R-3) |
| C6 (secure communication / components) | met, partly | As A03 |
| C9 (logging and monitoring) | met, partly | As A09 |
| C10 (stop SSRF / handle all errors) | not met | T07-R-3 |
| OWASP CI/CD Top 10 (by reading) | not met: CICD-SEC-3 (dependency chain: tag-pinned actions), CICD-SEC-9 (artifact integrity for images); met: CICD-SEC-2 (signing key only in the `release` environment), CICD-SEC-4 (no `pull_request_target`), CICD-SEC-5 (least-privilege `permissions`) | SEC-075, U4 |
| Kubernetes Top 10 (by reading) | improved by SEC-076: K01 (seccomp, non-root, capabilities), K03 (namespaced Role first), K07 (NetworkPolicy, too wide at egress 443) | `docs/KUBERNETES.md` |
| Docker cheat sheet (by reading) | met: non-root, read-only, `cap_drop: ALL`, `no-new-privileges`; not met: digest pinning, and resource limits are commented out | `Dockerfile`, `docker-compose.yml` |

## Exceptions checked

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-07 | yes | README "Names in public logs" (new) | none (documentation) |
| EXC-19 | **no**: plain HTTP to loopback is allowed in release builds for webhooks and providers, at any port and path, not only for tests; the test release key is debug-only as stated | README "Webhooks" ("HTTP to this machine"), ARCHITECTURE.md:1167 | `oidc.rs` `plain_http_goes_only_to_this_machine_named_plainly`, `notify.rs` `a_webhook_reaches_any_port_and_path_on_this_machine` (T07-R-3) |
| EXC-22 | not measured: LR-40 was not reached by the test author, and I did not measure either | ARCHITECTURE "Bounded resources" | none |

## Not reviewed

- Part B leads that TESTS.md lists as not reached (LR-32, LR-34, LR-40, LR-41, ACME orders per
  agent, a stalled OIDC provider end to end, the SSH gateway's per-client count through a trusted
  proxy): by reading only where they appear above, and not traced.
- `handover.rs`, `upgrading.rs`, `control/upgrades.rs`, `store/mod.rs` and `certs/` beyond the DNS
  responder: not read line by line this turn.
- Vendored assets: I didn't re-check them; the test author's reading stands.
- `scripts/release-*`, `deny.toml` and `Cargo.lock`: only the signing step of `release.yml` read.
- Anything on Linux or Windows; `scripts/bench`; the Settings page in a browser.
- The ASVS text (not fetched; above).
