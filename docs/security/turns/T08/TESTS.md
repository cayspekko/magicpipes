# T08 trust tests

Part A (tests to correct, and tests for what T07's review found) and part B (what two turns did
not reach: ISO-Q3, ISO-Q5, ISO-Q1's gateway, LR-32, LR-34), written by the trust test author on
`claude/magicpipes-security-audit-d49c74` from base `8ad36ce` (with `5f7c4e5`, the assignment, on
top). No product code changed: only `#[cfg(test)]` modules beside the code, `trust.rs` and the test
harness (`tests/common/`). No dependency added. macOS only; nothing was run on Linux.

Run them:

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored        # server candidates and findings
cargo test --locked -p magicpipes-cli --test trust -- --ignored one_member_cannot_take a_provider_that_never_answers_holds_up_no_other one_agent_connection_makes
cargo test --locked -p magicpipes-cli --test trust -- --nocapture one_agents_flood_of_registrations a_provider_that_never_answers_holds_up_no_password a_writable_terminals_unread_input one_client_holds_at_most   # the numbers
```

Gates, run on the final tree: `cargo clippy --locked --workspace --all-targets -- -D warnings`
clean; `cargo test --locked --workspace` passes (server unit 312 passed / 9 ignored, trust 100 /
14, e2e 86 / 8, cli 66, core 50). `cargo deny check` not run (no dependency changed).

Every new test was run alone (the ignored ones with `--ignored`) and failed or passed as the
tables say; the controls passed in each failing one.

## Part A: tests corrected

Exactly what changed in each, and nothing else:

| Test | Where | Change | Result |
|---|---|---|---|
| `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log` | server `control/tests.rs` | Removed the assertion "only the machine's rows are left" (and its `left` binding), which asserted the flaw; removed `#[ignore]` | passes |
| `a_burst_of_reports_while_the_control_threads_are_busy_loses_no_audit_entry` | server `data/ssh.rs` | Reports are now sent with `DataPlane::report` (the producers' path since SEC-070's fix; it used `try_send` on the queue directly, which counts nothing); asserts written + counted in `audit.dropped` entries = 300 sent, waiting up to 20 s for that sum; control: some were written. Removed `#[ignore]`; doc comment says why "none is lost" can't hold | passes |
| `reports_that_dont_fit_are_counted_and_the_count_written_down` | server `data/ssh.rs` | The wait now ends only when both the `audit.dropped` entry and `REPORT_QUEUE` `tunnel.connect` entries are there, in either order (the interval's first tick fires at once, so the count could be written first and the loop stopped there). Assertions unchanged. The product's timer is the fixer's call | passes; full server unit run passed 3 times in a row with it |
| `pooled_connections_carry_only_their_own_tunnels_requests` | `trust.rs` | Waits for both tunnels' certificates (`HostileAgent::cert_ready`, new, a `CertStatus` with `wait_ms: 30000`) before its first request (LR-16) | passes |
| `connections_that_never_finish_their_handshake_leave_the_site_its_places` | server `listen.rs` | Before the four silent connections, a visitor (PROXY `198.51.100.7`) completes TLS to `app.t.test`, is answered (a new control) and keeps the connection open across them; dropped after. Marked `#[ignore = "SEC-064: …"]` | fails: SEC-064 (T07-R-1), `during` is `None` |

The same race as LR-16 (a request right after a registration through a `HostileAgent`) was in
these tests too; each now waits with `cert_ready` after registering: `an_agent_reaches_only_its_own_tunnels_through_every_rpc`
(`wiki`), `with_replicas_on_another_run_serves_beside_and_shows_in_the_run_count` (`site`),
`isolation_in_a_browser_with` (the browser tests: `wiki`, `ci`, both `app`s), `one_more` (W4) and
`EveryKind::register` (`web`, `common/cast.rs`). A name that isn't a web tunnel answers at once, so
the wait costs nothing there. Tests that add through `magicpipes add` already wait.

One more test that was wrong, found in a full run: `mgmt/mod.rs`
`a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket` failed once in three full
server runs, at `.find(…).unwrap()` for `elsewhere`: it looked for a client in another bucket only
among the 254 addresses of `203.0.113.0/24`, and a bucket is chosen per /24 with a random key, so
when that /24 drew the innocent client's bucket there was none. It now looks at one address in each
of 256 /24s (`203.0.n.1`). No assertion changed.

## Added

### Part A: new tests

| Test | Where | Covers | Result |
|---|---|---|---|
| `a_few_clients_that_asked_once_cannot_hold_every_place` | server `listen.rs` | SEC-077, T07-R-2, ISO-Q1: `max_connections = 4`, `max_per_client = 2`, PROXY on; two clients each keep two TLS connections that asked once and were answered; a third client must be answered, on the management site (`m.t.test`) and, in a second listener, on the tunnels' side (`app.t.test`). Controls: answered before and after they close; each of the four was answered | fails on both sides: SEC-077 (`None`) |
| `a_failed_webhook_does_not_tell_a_silent_port_from_a_closed_or_open_one` | server `control/notify.rs` | SEC-072's rest, T07-R-6: a third listener that accepts and never writes. Controls: open and closed read the same (SEC-072's fix), all three reached or refused as set up. Takes 10 s (`WEBHOOK_TIMEOUT`) | fails: SEC-072. Silent: "no answer within 10 seconds"; closed: "127.0.0.1:PORT didn't answer with HTTPS (the server's log says why)" |
| `a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around` | server `control/device.rs` | SEC-074's rest, T07-R-4: a device login named `dev‮xob x ⁦a⁩` (U+202E, U+2028, U+2066/2069); `device_request(..).agent_name` (what the approval page shows) and the `device.deny` audit detail. Controls: the rest of the name kept, the answer audited | fails: SEC-074, both keep every mark |
| `a_mail_servers_reply_cannot_write_a_line_of_the_log` | server `control/sso.rs` | SEC-074's rest, T07-R-4: an account disabled for going quiet (`disable_idle_accounts`), a mail server that refuses `MAIL FROM` with `550 refused<LF>level=ERROR injected=yes` (lettre ends a reply line only at CRLF); the `warn` line is captured with a scoped `tracing` subscriber. Controls: the account is disabled, the warning written | fails: SEC-074, a log line reads `level=ERROR injected=yes` |
| `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins` | server `control/tests.rs` | SEC-070's rest, T07-R-5: 259 reports into the 256 queue, `write_down_dropped_reports` (the `audit.dropped` entry, as `anonymous`), then 100,001 `login.failed` rows as `anonymous`, then `prune()`. Controls: the entry is there before; the prune trimmed the failed sign-ins | fails: SEC-070, the entry is pruned |
| `a_config_error_does_not_quote_a_secret_written_inline` | server `config.rs` | LR-44: `Config::load` on three files with a secret written inline: an unterminated `client_secret = "…` in `[[oidc]]`, a bad value on the line after an SMTP `password = "…"`, and a well-formed `client_secret = "…"` (an unknown field). What `main` prints is the error's `Debug` form. Control: each fails, naming file and line | fails: candidate T08-1 (two of three quote the secret) |

### Part B: what one agent or one stalled peer can use up

| Test | Where | Covers | Result |
|---|---|---|---|
| `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` | `trust.rs` | LR-40, EXC-22, ISO-Q3: one `HostileAgent` connection serves a public tunnel whose app sends without end; Eve sends 224 requests (4 addresses × 56) and reads nothing; the server's RSS (`ps`) before and once the app can write no more. Bound asserted: 128 MiB + 32 MiB. Controls: a reading visitor gets 4 MiB; ≥ 200 streams opened | fails: candidate T08-4. Three runs: +333, +342, +295 MiB (54 MiB → 388, 397, 349 MiB); the app wrote 568–624 MiB; 225 streams; RSS stayed at 351–380 MiB 5 s after the visitors closed |
| `one_agents_flood_of_registrations_leaves_others_their_pings_and_pages` | `trust.rs` | LR-41, ISO-Q3, L29: Mallory's machine, four connections of one run, 250 register-then-remove calls in flight on each for 10 s (40 names, under the 50 tunnels it may own), connecting again when a connection closes; Alice's machine pings and Alice reads `/api/v1/tunnels`, each within 10 s. Controls: answered before; ≥ 1,000 registrations | passes. Before: ping max 1 ms, page max 2 ms. During (two runs): ping median 0 ms, max 44 and 64 ms; page median 2 ms, max 57 and 59 ms; about 24,500 registrations accepted in 10 s. See "Leads settled" for what happened to Mallory's own connections |
| `one_machine_holds_at_most_its_share_of_ports_and_tunnels` | `trust.rs` | ISO-Q3: `max_ports_per_agent = 3` (range of 8), `max_tunnels_per_agent = 6`; Mallory's machine is refused the 4th port and the 7th tunnel with `limit_reached`; Alice's machine still gets a port and a tunnel. Uses the new `Env::with_agent_settings` | passes |
| `one_member_cannot_take_every_public_port_with_several_machines` | `trust.rs` | ISO-Q3 per member: Mallory's three machines, 3 ports each, against a range of 8 (Alice holds 1). Control: Alice's first port | fails: candidate T08-2 (Mallory's machines took 7, Alice's next: `limit_reached`, "no free tcp port left") |
| `one_machine_orders_at_most_its_share_of_new_certificates` | `trust.rs` | ISO-Q3, certificates and ACME orders: ACME mode (`Tls::BrokenAcme`, the harness's ACME stand-in with the directory down), `max_new_certificates_per_day = 3`: the 4th new name is refused `limit_reached`, removing one gives nothing back, Alice's machine still adds a name. Control: the first three accepted | passes |
| `a_provider_that_never_answers_holds_up_no_password_sign_in_or_tunnel` | `trust.rs` | ISO-Q5: provider `idp`'s token endpoint never answers (`hold_token`) while 32 sign-ins through it wait; Carol's password sign-in and a request to Alice's public `site`, each within 10 s. Controls: both before; sign-ins reached the token endpoint | passes. Sign-in 207 ms before, 235 ms during; `site` 2.2 ms before, 2.6 ms during; 16 sign-ins waited at the provider |
| `a_provider_that_never_answers_holds_up_no_other_providers_sign_in` | `trust.rs` | ISO-Q5: the same, and Bob's sign-in through another provider, `idp2`, which answers | fails: candidate T08-3 (refused at once, "The server is busy") |
| `one_client_holds_at_most_its_share_of_authenticated_gateway_connections` | `trust.rs` | ISO-Q1, the gateway's authenticated connections: gateway with PROXY on, a relay that adds PROXY headers (new `proxy_relay`); Carol holds 34 `ssh box` sessions from one IPv4 address, then from 34 addresses of one /64; another client (`198.51.100.20`) still gets a shell. Control: the first ones get a shell | passes: 32 held each time (`max_connections_per_client`), the other client got in |
| `a_shell_tunnel_added_again_never_opens_its_old_terminal` | `trust.rs` | LR-32: a public shell tunnel (`echo OLD-PROGRAM`), pages fetched so a kept connection exists, `remove` then `add` with `echo NEW-PROGRAM`, then four terminals. Control: the old one runs before | passes |
| `a_writable_terminals_unread_input_holds_at_most_its_queue_in_the_agent` | `trust.rs` | LR-34: a writable terminal running `sleep`; with its key, 320 messages of 1 MiB; the agent's RSS. Bound asserted: 256 MiB queue + 64 MiB | passes: 15 MiB → 278 MiB (+263 MiB) with 320 MiB sent; still 278 MiB 5 s after the session closed |

## Candidates

### T08-1 A configuration error quotes the line it is on, a secret written inline included (LR-44)

- **Expected** (ASVS 14.2, 16.2.5, CWE-532): what `magicpipesd` prints when its configuration
  won't load names the file, line and column, never a secret's value.
- **What happened**: an unterminated `client_secret = "…` and a well-formed `client_secret = "…"`
  (not a setting: `client_secret_file` is) are both printed whole, under `TOML parse error at line
  9`, in the message `main` returns. A bad value on the line after an SMTP `password = "…"` doesn't
  quote it (the error quotes only its own line).
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_config_error_does_not_quote -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/config.rs:949` (`toml::from_str(&text).with_context(...)`):
  the `toml` crate's error renders the offending source line, and `main` (`main.rs:94`, returning
  `anyhow::Result`) prints it. Where it lands: the terminal, `journalctl`, `docker logs`, a CI log.
- **Attacker and what they need**: nobody acts; anyone who reads the server's start-up output (log
  shippers, support tickets, a pasted error) learns a provider's client secret or a mail password an
  administrator wrote inline by mistake. Suggested severity: Low (needs that mistake). Fix options:
  print only line and column for parse errors, or the message without the snippet.

### T08-2 One member's machines can take every public port (ISO-Q3)

- **Expected**: one member can't use up what all members share. Ports are limited per machine
  (`max_ports_per_agent`, 10), and each member may have `max_agents_per_user` machines (25).
- **What happened**: with 3 ports per machine and a range of 8, Mallory's three machines took 7
  ports and Alice's next request was refused ("no free tcp port left"). At the defaults one member
  holds 250 ports; nothing counts ports per member.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust one_member_cannot_take_every_public_port -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/registry.rs:383-389` (`room_for_a_port`
  counts the agent's ports only); `config.rs:711`, `:728`, `:820`.
- **Attacker and what they need**: a member allowed public tunnels (`allow_public`) who can enroll
  machines (device login, or tokens an administrator gives); the range is the administrator's.
  Suggested severity: Low. The same arithmetic holds for tunnels (25 × 50) and new certificate
  names in ACME mode (25 × 20 a day against Let's Encrypt's 50 certificates per registered domain
  per week, `registry.rs:323-334`'s own comment): by reading, not tested. A limit per member, or an
  exception (EXC-22's shape) for the owner.

### T08-3 One stalled identity provider holds the server's sign-in exchanges; other providers' sign-ins are refused (ISO-Q5)

- **Expected** (ISO-Q5): a slow or silent provider holds only its own sign-ins.
- **What happened**: with `idp`'s token endpoint silent and 32 sign-ins through it started, 16
  waited at it and Bob's sign-in through `idp2`, which answers, was refused at once with 503 "The
  server is busy. Try again in a moment." Password sign-ins and tunnels were not affected
  (the passing sibling test).
- **Command**: `cargo test --locked -p magicpipes-cli --test trust a_provider_that_never_answers_holds_up_no_other -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/oidc.rs:31` (`MAX_EXCHANGES = 16`) and
  `:147` (`try_acquire` on one semaphore for every provider, `control/mod.rs:357`), held up to
  `FINISH_TIMEOUT` (12 s, `:33`) per sign-in; `mgmt/oidc.rs:104`.
- **Attacker and what they need**: a provider that slows down or stops (an outage, or someone able
  to slow it) is enough: then anyone can keep the 16 places taken, since starting an attempt and
  calling back with any code needs no account. What they get: nobody signs in through any provider,
  GitHub included, while it lasts. Suggested severity: Low. Fix option: places per provider.

### T08-4 One agent connection makes the server hold over 300 MiB, not the 128 MiB EXC-22 states (LR-40)

- **Expected** (EXC-22, ISO-Q3): one agent connection can make the server buffer at most its
  128 MiB connection receive window.
- **What happened**: one `HostileAgent` connection, a public tunnel whose app writes without end,
  224 visitors who read nothing: the server's RSS grew by 295–342 MiB in three runs and stayed there
  after the visitors closed (macOS; allocator retention not separated from live buffers). The
  per-member product is then far above EXC-22's 12.8 GiB estimate (100 connections at the
  defaults).
- **Command**: `cargo test --locked -p magicpipes-cli --test trust one_agent_connection_makes_the_server_hold -- --ignored --nocapture`
- **Likely cause** (not pinned down): the yamux connection window (`magicpipes-core/src/mux.rs:378-382`,
  `MAX_STREAMS × 256 KiB × 2`) plus what sits above it per stream: hyper's read buffer on the pooled
  upstream connection, the response body on its way to a visitor, and rustls' and hyper's write
  buffers toward a visitor who doesn't read, × 224 streams. A heap profile would say which.
- **Attacker and what they need**: a member with one machine allowed a public tunnel (T3), and four
  client addresses. Suggested severity: Medium with EXC-22 (server memory shared by every tenant;
  ×4 connections ×25 machines per member). EXC-22's number needs correcting either way.

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| SEC-064 (T07-R-1) | The test now reproduces it (fails) | listen.rs test |
| SEC-077 | Failing test, both sides | listen.rs test |
| SEC-072's rest (T07-R-6) | Confirmed: a silent port reads differently | notify.rs test |
| SEC-074's rest (T07-R-4) | Confirmed both siblings | device.rs, sso.rs tests |
| SEC-070's rest (T07-R-5) | Confirmed | control/tests.rs test |
| LR-16 | The test's fault (asked before the certificate); fixed there and in five other places | trust.rs |
| LR-44 | Candidate T08-1 | config.rs test |
| LR-40, EXC-22 | Candidate T08-4: the window does fill, and more | trust.rs test |
| LR-41 | Holds: another agent's ping and a management page stayed under 70 ms while one agent made about 2,400 registrations a second. What the flood did to Mallory's own connections: with 250 RPCs in flight per connection the server closed them every few milliseconds (1,350 connections made in 10 s), and refused streams past the gateway's queue of 64 (`mux.rs:73`, `:418`; about 350,000 RPCs got no answer); at 128 in flight the four connections stayed up. Only the flooding agent lost anything. The closing reason isn't logged (`gateway.rs` logs "agent connection closed" without one); by reading, yamux's 256-stream limit counts both directions and the refused streams | trust.rs test |
| ISO-Q3 ports, tunnels | Hold per machine; not per member (T08-2) | trust.rs tests |
| ISO-Q3 certificates, ACME orders | Per machine: `max_new_certificates_per_day` (20) in ACME mode, counted when asked, not given back on removal; two orders at once server-wide (`certs/mod.rs:344`). Own authorities and the dev CA have no budget (`orders_its_own`). Per member: T08-2's arithmetic. By reading, not tested: every new name adds an entry to `CertManager::hosts`, forgotten a week after it is no longer wanted (`certs/mod.rs:273`), so in dev-CA or own-authority mode one agent's churn of new names grows that map for a week with no budget | trust.rs test; `control/registry.rs:323-334` |
| ISO-Q5 providers | Password sign-ins and tunnels hold; other providers don't (T08-3) | trust.rs tests |
| ISO-Q1 gateway, authenticated | Holds: 32 per address and per /64, another client gets a shell | trust.rs test |
| LR-32 | Holds through the honest CLI: `add` refuses other settings on a name in use (`name_conflict`), and after `remove` + `add` (a new tunnel id) every terminal runs the new command. A hostile server reusing a kept connection was not tried | trust.rs test |
| LR-34 | Holds its bound: +263 MiB for 320 MiB of unread input (the queue's 256 MiB). Two notes for the owner: the memory wasn't given back 5 s after the session closed (278 MiB; "the agent stays small … and back there after load"), and the sender needs the write key, which already gives a shell | trust.rs test |
| `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket` | Flaky test (1 in 3 full runs here), fixed in the test | mgmt/mod.rs |

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| ISO-Q1, many IPv6 /64s through a trusted proxy against one listener, end to end at the defaults (10,000 tunnel places, 1,024 management places) | Benchmark-sized (out of scope); the harness's `[public]` and `[management]` sections are fixed. The same mechanism is shown at test size by the SEC-064 and SEC-077 tests | `Env` settings for those sections, then 157 /64s × 64 connections |
| LR-40 and LR-34 on Linux (musl) | Run on macOS only | `scripts/bench` style run under Lima |
| T08-4's breakdown (window vs buffers vs allocator) | Needs a heap profiler | `dhat` or `heaptrack` on a release build |
| ISO-Q5, a DNS client that stalls the DNS-01 responder | Not reached | A TCP client that sends half a query, then another's query timed |
| LR-32 through a hostile server | Not reached; the honest server gives each upgrade its own connection | `HostileServer` opening an upgrade on a kept stream after a re-register |
| ACME orders against a real test authority (Pebble) | Pebble isn't in this environment; `Tls::BrokenAcme` counts orders without completing them | `MAGICPIPES_PEBBLE_*` set, as the ignored Pebble e2e test needs |

**Not reached in any turn, for T09** (the last with a test author): the DNS client stall above;
LR-32 through a hostile server; per-member limits for tunnels and certificate names (T08-2's
arithmetic, untested); the `CertManager::hosts` growth under name churn in dev-CA or own-authority
mode; ISO-Q1 at default sizes; Linux numbers for LR-40 and LR-34.

## Harness added

- `Env::with_agent_settings(tls, top, agents, extra)` (`common/mod.rs`): lines added to the server's
  `[agents]` section (per-agent limits); `build` takes them.
- `HostileAgent::cert_ready(hostname)` (waits for a web tunnel's certificate, as `add` does) and
  `HostileAgent::try_rpc` (an RPC whose missing answer is counted, not a panic), `common/hostile.rs`.
- `EveryKind::register` waits for `web`'s certificate (`common/cast.rs`).
- In `trust.rs`: `resident_kib`, `firehose` (an app with an endless body), `public_port`,
  `a_stalled_provider`, `proxy_relay` (a PROXY-header relay for clients such as `ssh`).
- Server unit tests: a scoped `tracing` capture in `control/sso.rs` tests (`Captured`).
