# T09 trust tests

Written by two trust test authors on `2cf60fb` (the T09 assignment), macOS, Rust 1.99. The first
was cut off when its session ended after `6907f8a`; the second (from `7d3ceff` on) checked what it
left, repeated T09-2 with the real agent, ran part B, and added A8, A11 and A13. Commands were run
from the worktree, the plain `target/` unless a section says otherwise.

## Added

| Test | Where | Covers | Result |
|---|---|---|---|
| `one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish` | `crates/magicpipes-server/src/listen.rs` | SEC-077 (tunnels' side), ISO-Q1, ISO-Q5, A1 | fails: SEC-077 (ignored) |
| `one_network_cannot_hold_every_tunnel_place_with_upgrades_of_its_own` | `listen.rs` | SEC-077 (upgrades), ISO-Q1, ISO-Q5, A1 | fails: SEC-077 (ignored) |
| `four_networks_within_their_shares_still_hold_every_tunnel_place` | `listen.rs` | SEC-077's remainder, a record, A1 | passes (records that the newcomer is refused) |
| `requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side` | `listen.rs` | SEC-083, T08-R-1, A2 | fails: SEC-083 (ignored) |
| `a_requests_head_may_carry_100_kib_of_cookies_and_not_128` | `crates/magicpipes-cli/tests/trust.rs` | SEC-084, EXC-13, ISO-B4, A3 | passes; the edge is not where SEC-084 says (below) |
| `a_config_error_does_not_quote_a_secret_written_as_a_number` | `crates/magicpipes-server/src/config.rs` | SEC-085 (server), A4 | passes: the server takes no secret inline (below) |
| `a_config_json_error_does_not_quote_a_token_written_as_a_number` | `trust.rs` | SEC-085 (agent), A4 | fails: SEC-085 (ignored) |
| `uploads_nobody_reads_hold_no_more_than_the_documented_bound` | `trust.rs` | LR-49, SEC-082, ISO-Q3, A5 | passes (ignored: a measurement, run alone) |
| `every_buffer_full_holds_no_more_than_the_documented_bound` | `trust.rs` | LR-49, SEC-082, ISO-Q3, A5 | fails: candidate T09-2 (ignored) |
| `an_applications_response_head_too_large_is_an_upstream_error` | `trust.rs` | LR-51, A6 | passes |
| `the_record_of_an_ended_session_outlasts_a_flood_of_failed_sign_ins` | `crates/magicpipes-server/src/control/sso.rs` | LR-52, ISO-Q3, ASVS 16.4.2, A7 | fails: candidate T09-1 (ignored) |
| `both_directions_full_on_one_tunnel_do_not_end_its_machines_session` | `trust.rs` | T09-2 with the real agent, ISO-Q5, ISO-Q3, A5 | fails: candidate T09-2 (ignored) |
| `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` | `trust.rs` | SEC-081's rest, ISO-Q5, A8 | fails, a record of the owner's decision (ignored as SEC-081) |
| `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates` | `crates/magicpipes-server/src/certs/mod.rs` | LR-47, ISO-Q3, A11 | fails: candidate T09-3 (ignored) |
| `clients_stalled_in_the_middle_of_a_query_leave_another_client_its_answer` | `crates/magicpipes-server/src/certs/dns.rs` | LR-48 (DNS), ISO-Q5, ISO-Q1, A11 | passes |
| `a_kept_http_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again` | `trust.rs` | LR-48 (agent), ISO-A1, ISO-R4, A11 | passes |
| `a_kept_tcp_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again` | `trust.rs` | LR-48 (agent), ISO-A1, ISO-R4, A11 | fails: candidate T09-4 (ignored) |
| `the_settings_page_says_when_mail_crosses_the_network_in_clear` | `trust.rs` | SEC-073, ASVS 12.2.1, A13 | passes (and looked at in Chrome, below) |

Changed without changing an assertion (LR-53, A10): `listen.rs`
`on_a_side_with_a_limit_requests_that_never_finish_give_way_too` (the limit is 3 s instead of
1.5 s, so the control's window ends about 2.4 s before the newcomer can first be answered, not
0.1 s; the wait for the answer grows from 3 to 5 s), and `e2e.rs` `rdp_stand_in` (binding a port a
stand-in just let go of is tried again for up to 10 s instead of failing at once). Harness: LR-56
below.

## Candidates

### T09-1 `session.ended` is written as `anonymous` and is pruned first under a flood of failed sign-ins (LR-52)

- **Expected**: the record that the server ended a person's session because its provider stopped
  vouching for it outlasts 100,001 failed sign-ins and the hourly prune, as `audit.dropped` now
  does (SEC-070's rest).
- **What happened**: the entry is written with actor `anonymous` and the prune removes it.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored the_record_of_an_ended_session`
- **Likely cause**: `crates/magicpipes-server/src/control/sso.rs:163`
  `self.audit(&Principal::Anonymous, "session.ended", …)`; the prune trims `anonymous` rows first.
  `audit.dropped` was moved to the `server` actor for the same reason.
- **Attacker**: T1, anyone who can fail sign-ins from many addresses, to erase the trace that
  a person's provider revoked them. Info/Low, as SEC-070's rest.

### T09-2 With both directions full, one machine's session ends: every connection fails with ENOBUFS (LR-49)

- **Expected**: Mallory's machine serves a public tunnel whose application answers each head at
  once, sends without end and never reads; Eve opens 224 `POST`s that upload without end and read
  nothing. The machine's session should carry them (at least 200 reach the application), its
  other tunnel should keep answering, and the server's growth should stay under the documented
  ~184 MiB.
- **What happened, test agent** (first author, four runs): the hostile agent's one connection
  closed about 1.4 s after Eve began; 109 to 137 streams opened. Upload only and download only keep
  the session.
- **What happened, real agent** (`magicpipes login`, `add … --public`, its 4 connections; five
  runs): 115 to 157 of the 224 requests reached the application within about 0.5 s; then all four
  connections ended within 0.1 to 0.2 s of each other, the server logged `agent disconnected`, and
  the machine's other tunnel `next` answered `502 agent_offline` until the agent reconnected about
  1 s later (it does, by itself). Server RSS grew 33 to 125-143 MiB.
- **Who ends it**: neither side decides to. Both muxes end on an I/O error from the kernel. With
  `magicpipes_core=debug` on the server (the default test filter hides it), the first error was
  the server's `mux session ended with error error=i/o error: No buffer space available (os error
  55)` in three runs out of four, and the agent's own in the other; the other connections then end
  with `Connection reset by peer`, `peer closed connection without sending TLS close_notify` or
  ENOBUFS again, on both sides. `netstat -m` "requests for memory denied" rose by 166,396 during
  one run (54,388 in the upload-only run, which survives): the flood exhausts macOS's mbufs, and
  ENOBUFS on a session socket is fatal to the whole connection.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust -- --ignored --exact both_directions_full_on_one_tunnel_do_not_end_its_machines_session --nocapture`
  (`MP_KEEP_SERVER_LOG=<file>` keeps the server's log there and the agent's in `<file>.agent`).
- **Likely cause**: `crates/magicpipes-core/src/mux.rs:327` (`Batched::poll_send`, `?` on
  `poll_write`) and the read path: any `io::Error`, ENOBUFS included, ends the yamux session
  (`mux.rs:430`, logged only at `debug` under `magicpipes_core`, which the server's default filter
  doesn't show: why the first author saw no reason). The trigger here is a kernel-wide shortage
  on one machine where the visitors, the server, the agent and the application share loopback.
- **What is not known**: whether it happens with the server on Linux and the agent on another
  machine, as deployed (Linux returns ENOBUFS from TCP sockets far more rarely). It needs the Lima
  VM, or two machines. Until then it is a macOS result: a server on macOS, or an agent on a Mac
  serving such an application, loses every tunnel of the machine for about a second per flood.
- **Attacker**: T1 Eve, unauthenticated, against any public tunnel whose application answers
  before it has read the body and streams a response. ISO-Q5, "public traffic can't starve
  control traffic" (here it ends it).

### T09-3 One machine's churn of names grows the certificate map for a week (LR-47)

- **Expected**: with a certificate authority on the server (dev CA, or `[[tls.authorities]]`, as
  the second production server uses), names no tunnel uses are kept within a fixed bound,
  whatever the churn (256 asserted; nothing is documented).
- **What happened**: 1,000 names, each wanted alone and then given up (as one machine renaming one
  tunnel), leave 1,000 entries in `CertManager::hosts` and 1,000 certificates with their keys in
  the resolver (802 KiB of DER alone), in 0.3 s. Each stays `FORGET_UNWANTED_AFTER`, 7 days. No
  cache files (names issued here aren't cached).
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored a_churn_of_names_keeps --nocapture`
- **Likely cause**: `crates/magicpipes-server/src/certs/mod.rs:540` `ensure` adds an entry for
  every name; `set_wanted` (`:646`) only marks it; `maintain` (`:658`) forgets after a week.
  `max_new_certificates_per_day` counts only ACME orders (`orders_its_own`, `:424`), and nothing
  limits registrations per machine (ledger 9o). With ACME it is bounded by that limit; under a
  DNS-01 wildcard every name shares one entry.
- **Attacker**: T2 Mallory, a member with one machine: registrations and removals in a loop grow
  the server's memory for a week (by reading the registry's speed, millions of names a day).
  ISO-Q3. Low, by my estimate.

### T09-4 A TCP stream a hostile server keeps still reaches a target its user removed (LR-48)

- **Expected**: once the user removes a tunnel (and adds one of the same name to another port), a
  stream the server opened before reaches nothing; it ends.
- **What happened**: for an HTTP tunnel it does (the agent cancels it; the test passes). For a TCP
  tunnel the stream to the old target stays open: an upgrade request written on it 0.5 s after the
  removal came back from the old target (an echo), and the stream was still open 10 s later.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust -- --include-ignored a_kept_`
- **Likely cause**: `crates/magicpipes-cli/src/agent/forward.rs:236-240`, on purpose: "Raw TCP
  connections keep going, as they always have"; the agent leaves ending them to the server
  (ARCHITECTURE.md "Lifecycle policies"), which a hostile server doesn't do.
- **Attacker**: a hostile or compromised server (ISO-A1), keeping access to a TCP target after
  the user removed it, through connections it already had. Info: the target was the user's
  choice when the stream opened; what's lost is that `remove` cuts the server off.

## SEC-077 and SEC-083 (A1, A2): what the tests show

All four `listen.rs` tests use the real `serve_with_site` / `serve` with a TLS site and PROXY
headers from a trusted 127.0.0.1, at test size: 4 places, 2 per client.

- **Requests that never finish** (`…with_requests_that_never_finish`): a download from
  198.51.100.7 starts first (30 KiB, one KiB every 200 ms) and holds one place. Eve, from
  `2001:db8:1:1::1`, `::2`, `2001:db8:1:2::1`, `::2` (two /64s of one /48), sends
  `POST /up` with `content-length: 1000` and three bytes. Three of her four take the remaining
  places (the fourth is dropped). A newcomer from 198.51.100.9 is **not answered in 5 s**; it is
  answered before and once she closes; the download is served to its end (30,720 bytes), so the
  test also fails a fix that cuts innocent requests. Failed in three of three runs.
- **Upgrades** (`…with_upgrades_of_its_own`): the same with four `upgrade: test` requests that her
  application answers 101 and keeps open, holding the connection's limits as the proxy's
  WebSocket bridge does. Three are in place; the newcomer is not answered. Failed three of three.
- **The remainder** (`four_networks_within_their_shares…`, passes): four IPv4 clients on four
  networks, one connection each, within their share of two, each with a request that never
  finishes, hold all four places. **The newcomer is dropped right after its TLS handshake** (no
  answer in 5 s; the listener has no request it may cut on the tunnels' side) and is answered
  once they close. A fix that counts a /48 together does not change this: it is the documented
  number (`max_connections`) being reached by as many networks. The test pins it as a record;
  if a fix changes the edge on purpose, the auditor decides whether its expectation changes.
- **SEC-083** (`requests_renewed_on_kept_connections…`): two places, `busy_gives_way_after`
  1.5 s; Eve's two kept connections each finish their trickled body and start the next request
  in one write every second, and each had at least two answers before the newcomer came (seven
  each by the end). The newcomer is **not answered in 5 s**; it is answered once Eve stops
  renewing. Failed in three of three runs. As T08-R-1 said: no new connection or handshake is
  needed.

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| SEC-084's number (A3) | **The head limit is between 110 and 120 KiB, not 64 KiB.** 100 KiB of `Cookie` is served by the management host and a tunnel, 110 KiB too; 120, 128 and up to 500 KiB get 431; 1,000 KiB gets the connection closed. hyper's `max_buf_size(64 KiB)` is not the exact edge of a head. So EXC-13's edge is about 28 cookies of 4 KiB set for the base domain, not 16 (SEC-084 overstates it), and the existing browser test, which sets 30, is past it | `trust` `a_requests_head_may_carry_100_kib_of_cookies_and_not_128` (passes three of three); the probe values were measured with a loop of sizes 64 to 1,000 KiB, removed from the final test. Chrome part not done (below) |
| SEC-085, the server (A4) | **Dismissed for the server.** Its settings take no secret inline: `[smtp] password`, `[[oidc]] client_secret` are unknown settings (only `password_file`, `client_secret_file`, `secret_file` exist), and serde's unknown-field error names the field, not the value: `line 6, column 1: unknown field \`password\`, expected one of …`. The test asserts that and passes | `config.rs` `a_config_error_does_not_quote_a_secret_written_as_a_number`; `magicpipesd --config` with `password = 83920174` |
| SEC-085, the agent (A4) | **Confirmed.** `config.json` with `"agent_token": 83920174` makes `magicpipes add 8080 --json` print `{"error":{"code":"config_error","message":"parsing config.json: invalid type: integer \`83920174\`, expected a string at line 1 column 74"}}`. `tunnels.json` with a numeric shell `key` does not show it: `Target` is an untagged enum, whose error names no value, and the listing comes back empty without an error | `trust` `a_config_json_error_does_not_quote_a_token_written_as_a_number` (ignored, SEC-085); `crates/magicpipes-cli/src/state.rs:138` |
| LR-49, SEC-082's number (A5) | Three runs of each case, each test alone (`--exact`), growth of the server's resident size: **download only** (the existing test, 224 visitors not reading): 130, 123, 126 MiB alone; 176 MiB in the base's full `trust` run (failing its 160 MiB assertion, below). **Upload only** (application never reads, answers at once, writes nothing; Eve uploads without end): 88, 77, 90 MiB. **Both full**: not measurable, the session closes (T09-2). Largest seen alone: 130 MiB. **What the number should be**: the documented ~184 MiB holds for every case that could be measured (largest 130 MiB alone, 176 MiB under the full suite's load). The test's 160 MiB is below the documented bound and failed once (176 MiB, in the base's full `trust` run, where it shares the machine with 100 other tests; it measures only its own server's RSS, so the extra is that server's allocator under load, not another process). Asserting the documented 184 MiB would test the bound and stop that failure; the auditor decides (I did not change it). The both-directions case, the reviewer's 200-215 MiB, stays unmeasured (T09-2) | `trust` `uploads_nobody_reads_hold_no_more_than_the_documented_bound`, `every_buffer_full_holds_no_more_than_the_documented_bound`, `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window`; numbers printed with `--nocapture` |
| LR-51 (A6) | **A response head over about 72 to 100 KiB is answered 502 `upstream_error`** with the page "The local application closed the connection without a valid response.", and none of the application's headers. 40 KiB and 72 KiB of `Set-Cookie` pass whole (10 and 18 headers). By reading, `data/proxy.rs:613` `upstream_error` records it as `Outcome::LocalUnreachable`, which the pages count under "Couldn't reach app" (not verified on a page). The visitor's message is wrong for this case (the application did answer). Not documented in README or ARCHITECTURE.md | `trust` `an_applications_response_head_too_large_is_an_upstream_error` (passes; prints the four outcomes) |
| LR-52 (A7) | Confirmed: candidate T09-1 | above |
| SEC-081's rest (A8) | **Recorded: two stalled providers hold every code exchange.** With `idp` and `idp3` never answering their token endpoints and 16 sign-ins waiting on each, 8 of each are held (`MAX_EXCHANGES_PER_PROVIDER`, `control/oidc.rs:35`), so the server's 16 exchanges are all taken; Bob's sign-in through `idp2`, which answers, gets **503 within 20 ms** with the sign-in page saying "The server is busy. Try again in a moment.", and works once the providers answer. A held exchange lasts at most `FINISH_TIMEOUT`, 12 s (`control/oidc.rs:72`), so keeping it full takes 16 callbacks every 12 s with any code, no account. The fix is the owner's (ledger 9s); the test stays ignored as SEC-081 | `trust` `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` (failed in two of two runs, as expected) |
| LR-47 (A11) | Confirmed: candidate T09-3 | above |
| LR-48, the DNS responder (A11) | **Holds.** 32 clients stalled mid-query over TCP (length 40, 10 bytes sent) and a resolver asking twice on one connection meanwhile: answered within 1 s both times. On macOS every client is 127.0.0.1, so the per-source share (8) applies and the resolver's connection pushes out a stalled one (7 still open); on Linux the test uses 32 addresses and checks the global admission, **not run** | `certs/dns.rs` `clients_stalled_in_the_middle_of_a_query_leave_another_client_its_answer` |
| LR-48, the agent (A11) | HTTP holds; TCP: candidate T09-4 | above |
| SEC-073 (A13) | **The warning is there and reads well.** The Settings page's Email card for `[smtp] host = "mail.example.test"`, `tls = "none"` shows a warn dot, "Not encrypted" and "Sign-in links and invitations can be read on their way to this mail server."; for `127.0.0.1` it says only "no encryption". Looked at in headless Chrome (pages saved by the test with `MP_SAVE_PAGE`, opened from a file; inline CSS, no script needed) in light and dark at 1180 and 1024 px: legible, the dot is not the only signal (the words are there), nothing overflows. **320 px not judged**: headless Chrome's window has a minimum width above 320, so the screenshot is a crop of a wider page, not a 320 px layout | `trust` `the_settings_page_says_when_mail_crosses_the_network_in_clear` |
| LR-56 (A9) | **The harness's fault, now fixed.** On macOS, Rust's `Command::output()` makes its pipes and then sets close-on-exec, so a child another thread starts at that moment inherits the write end; `output()` then waits for end-of-file until that child exits. A server or agent another test starts lives for the rest of that test, so a `magicpipes add` that has exited still "doesn't return". Reproduced outside the project: `docs/security/turns/T09/piperace.rs` (std only; four threads starting `sleep 3` children while the main thread times `output()` of `/usr/bin/true`): 8 of 748 calls took 3 s with `pre_exec` (fork), 8 of 414 without (posix_spawn). Fix: `common::finished` and `finished_blocking` (`crates/magicpipes-cli/tests/common/mod.rs`) capture stdout and stderr through files and wait for the process, and every `output()` in `common/`, `hostile.rs`, `trust.rs` and `e2e.rs` uses them. The product's `add` did not hang: the agent's log shows the tunnel ready, the TCP probe is bounded by 10 s (`agent/ops.rs:529`) | the experiment; `a_hostile_server_reaches_only_the_targets_its_user_configured` passed in all five regression runs after the fix |
| LR-53 (A10) | Both made independent of timing without changing what they assert (above) | five regression runs |

## Regression (part B)

Run on `7d3ceff` (A1 to A10 and T09-2's real-agent test; A8, A11 and A13 came after), with the
test binaries built once into a separate target directory and run directly, round after round:
server unit tests, then `trust`, then `e2e`, five rounds (14:27 to 14:47 local time). **Other
work ran on the machine meanwhile**: builds and single test runs for A8, A11 and A13 in every round,
headless Chrome in round 4 (the T09-2 floods were before it began), so load is not ruled out as
the cause of the failures below.

| Suite | Runs | Result |
|---|---|---|
| Server unit (`-p magicpipes-server --bin magicpipesd`) | 5 | 322 passed, 6 ignored, every run |
| `trust` | 5 | 104 passed, 16 ignored in runs 2, 3, 5; one failure each in runs 1 and 4 |
| `e2e` | 5 | 86 passed, 8 ignored, every run |
| Core, CLI unit | 1 each (on `3ad7e9a`) | 51 and 66 passed |
| `cargo deny check`, clippy (`--workspace --all-targets -D warnings`) | 1 each (on `3ad7e9a`) | pass |

Every test that failed even once:

| Test | Runs failed | Output | Whose fault |
|---|---|---|---|
| `trust` `a_writable_terminals_key_has_at_least_192_bits` | 1 of 5 (run 1) | `panicked at crates/magicpipes-cli/tests/common/mod.rs:755:9: port 20802 never opened` | The harness, while starting the test's server: the server didn't listen within 15 s and nothing said why (builds of my other tests were running at the time) |
| `trust` `a_connection_joins_only_its_own_agents_runs` | 1 of 5 (run 4) | `port 30394 never opened` (same line) | The same: the harness, while starting the test's server |

Neither failure is in a test's assertion, and the two are different tests with the same harness
message; the ports are below the ephemeral range (`free_port_range`), so another connection taking
the port is unlikely. Not reproduced, and the cause is not known. **Changed** (no assertion):
`Env::start_server` now waits through `wait_for_server_port`, which on a timeout says whether the
server process exited (and how) and includes its log, so the next occurrence names its cause.

### Every finding the ledger marks `verified`, and its test

Rows whose status contains "verified" (SEC-007 and SEC-053 included, as partly so). "5 of 5": the
test exists under that name, is not ignored, and passed in all five regression runs.

| Finding | Test (as the ledger names it) | Exists, not ignored, passed |
|---|---|---|
| SEC-001 | `cargo deny check` | passes (run once, on 3ad7e9a) |
| SEC-002 | `a_taken_port_is_refused_without_naming_whose_it_is` | not ignored; 5 of 5 |
| SEC-003 | `a_machines_token_cannot_turn_a_private_tunnel_public` | not ignored; 5 of 5 |
| SEC-004 | `an_invitations_tags_are_in_the_audit_log` | not ignored; 5 of 5 |
| SEC-005 | `a_member_cannot_publish_names_that_pass_for_the_product` | not ignored; 5 of 5 |
| SEC-006 | `the_management_session_never_reaches_an_application` | not ignored; 5 of 5 |
| SEC-007 (open; its audit half verified) | `an_agents_removals_and_new_tunnels_are_in_the_audit_log`; `a_private_name_stays_private_through_remove_and_add` | first: 5 of 5; second: ignored on purpose (the name half is the owner's) |
| SEC-008 | `a_registration_never_widens_a_ports_allow_list` (one in `trust`, one in `control/tests.rs`) | both exist, not ignored; 5 of 5 each |
| SEC-010 | `a_failed_directory_reload_keeps_no_revoked_access` | not ignored; 5 of 5 |
| SEC-011 | `the_management_hosts_label_is_not_a_tunnel_name` | not ignored; 5 of 5 |
| SEC-012 | `browser_a_names_previous_holder_gains_nothing_from_its_service_worker`; `browser_a_relaying_worker_does_not_keep_the_visitor_out` | exist; ignored as every `browser_` test is (needs Chrome); run once with `--ignored`: both pass |
| SEC-015 | `a_cookie_from_the_second_of_a_sign_out_ends_with_it` | not ignored; 5 of 5 |
| SEC-016 | `pages_magicpipes_serves_on_tunnel_hosts_send_hsts` | not ignored; 5 of 5 |
| SEC-017 | `an_applications_cookie_never_reaches_a_hostname_below_its_own` | not ignored; 5 of 5 |
| SEC-018 | `a_second_revocation_in_one_second_ends_what_was_issued_after_the_first` | not ignored; 5 of 5 |
| SEC-019 | `an_application_cannot_set_magicpipes_own_cookies`; `a_sign_in_state_the_server_did_not_make_is_refused` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-020 | `a_client_cannot_say_which_port_prefix_or_address_it_asked_for` | not ignored; 5 of 5 |
| SEC-021 | `only_the_tunnels_own_page_signs_its_visitor_out` | not ignored; 5 of 5 |
| SEC-022 | `a_full_table_of_throttled_accounts_still_slows_down_the_next`; `a_flood_of_other_addresses_does_not_unblock_a_client` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-023 | `a_waiting_login_outlasts_clients_with_many_addresses` | not ignored; 5 of 5 |
| SEC-024 | `tags_a_rule_gives_are_logged_with_their_source_as_the_actor`; `an_invitation_accepted_through_a_provider_is_logged_as_its_person` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-025 | `data/proxy.rs` `the_error_page_escapes_its_message` (the ledger names no test, only "unit test of `error_page`") | not ignored; 5 of 5 |
| SEC-026 | `a_confirmed_address_gets_its_domains_tag_at_once`; `an_address_confirmed_by_its_emailed_link_gets_its_domain_tag_at_once` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-027 | `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next`; `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing` | first: 5 of 5; second: `browser_`, ignored, run once with `--ignored`: passes |
| SEC-028 | `underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application` | not ignored; 5 of 5 |
| SEC-029 | `a_new_recovery_code_carries_at_least_112_bits` | not ignored; 5 of 5 |
| SEC-030 | `removing_a_provider_ends_what_it_alone_vouched_for` | not ignored; 5 of 5 |
| SEC-031 | `two_organizations_with_one_name_are_told_apart` | not ignored; 5 of 5 |
| SEC-032 | `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it` | not ignored; 5 of 5 |
| SEC-033 | `without_fetch_metadata_a_siblings_post_does_not_sign_a_visitor_out` | not ignored; 5 of 5 |
| SEC-034 | `a_machine_that_never_opens_a_channel_cannot_use_up_a_persons_terminals` | not ignored; 5 of 5 |
| SEC-035 | `a_streaming_response_from_a_private_tunnel_ends_with_the_visitors_access`; `a_streaming_response_from_a_private_tunnel_ends_when_its_cookie_expires` | not ignored; 5 of 5; 5 of 5 |
| SEC-036 | `a_proxy_header_without_a_client_address_matches_no_allow_list` | not ignored; 5 of 5 |
| SEC-037 | `the_rules_list_says_which_organization_a_github_rule_is_bound_to` | not ignored; 5 of 5 |
| SEC-038 | `a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next` | not ignored; 5 of 5 |
| SEC-039 | `removing_a_provider_again_ends_what_a_failed_removal_left` | not ignored; 5 of 5 |
| SEC-040 | `a_hostile_server_cannot_write_lines_into_the_agents_log` | not ignored; 5 of 5 |
| SEC-041 | `magicpipes_connect_shows_no_terminal_controls_from_a_server` | not ignored; 5 of 5 |
| SEC-042 | `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret` | not ignored; 5 of 5 |
| SEC-043 | `the_agents_lock_files_are_its_users_alone_whatever_the_umask` | not ignored; 5 of 5 |
| SEC-044 | `an_ingress_to_an_external_name_service_is_refused` | not ignored; 5 of 5 |
| SEC-045 | `an_identity_header_with_underscores_is_dropped_in_every_spelling` | not ignored; 5 of 5 |
| SEC-046 | `a_sign_in_in_flight_when_its_provider_goes_gives_nothing` | not ignored; 5 of 5 |
| SEC-047 | `cargo deny check` | passes (run once) |
| SEC-048 | `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` | not ignored; 5 of 5 |
| SEC-049 | `a_hostile_server_cannot_choose_where_the_add_probe_connects` | not ignored; 5 of 5 |
| SEC-051 | `the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket`; `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-052 | `one_visitor_cannot_hold_every_archive_download_of_an_agent` | not ignored; 5 of 5 |
| SEC-053 (fixed, verified by reading) | `a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent` | exists, not ignored, "ok" 5 of 5 **but on macOS it returns at once** ("skipped": no `/proc`); it has never run its assertions (Lima not attempted, below) |
| SEC-054 | `an_upgrade_rolled_back_is_not_asked_for_again_at_once` | not ignored; 5 of 5 |
| SEC-056 | `a_writable_terminals_key_has_at_least_192_bits` | not ignored; **4 of 5** (run 1: its server never opened its port, the harness; below) |
| SEC-057 | `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket` | not ignored; 5 of 5 |
| SEC-058 | `a_few_addresses_cannot_use_up_the_servers_mail` | not ignored; 5 of 5 |
| SEC-059 | `a_login_approved_twice_at_once_makes_one_enrollment` | not ignored; 5 of 5 |
| SEC-060 | `a_removed_provider_is_not_left_on_offer_when_the_settings_reload_fails` | not ignored; 5 of 5 |
| SEC-061 | `a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind` | not ignored; 5 of 5 |
| SEC-062 | "three `a_panic_under_the_…_lock_…` unit tests": `a_panic_under_the_device_logins_lock_does_not_stop_every_login`, `a_panic_under_the_client_limiters_lock_does_not_stop_every_check`, `a_panic_under_the_registry_lock_does_not_stop_every_registration` | first two 5 of 5; the third is ignored (SEC candidate T06-35, the owner's), as the ledger says |
| SEC-063 | `a_request_split_anywhere_reads_as_the_whole_request` | not ignored; 5 of 5 |
| SEC-064 | `connections_that_never_finish_their_handshake_leave_the_site_its_places` | not ignored; 5 of 5 |
| SEC-065 | `one_sources_flood_of_udp_queries_leaves_a_resolver_its_answer`; `one_address_with_every_idle_tcp_connection_leaves_another_client_its_answer` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-066 | `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log` | not ignored; 5 of 5 |
| SEC-068 | `an_account_with_no_link_this_hour_gets_one_after_thirty_addresses_used_the_share` | not ignored; 5 of 5 |
| SEC-069 | `a_few_addresses_cannot_hold_every_established_connection` | not ignored; 5 of 5 |
| SEC-070 | `a_burst_of_reports_while_the_control_threads_are_busy_loses_no_audit_entry`; `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-071 | core `release.rs` `a_tenth_release_candidate_is_newer_than_the_ninth` | not ignored; passes (core suite run once) |
| SEC-072 | `a_failed_webhook_does_not_tell_an_open_port_from_a_closed_one`; `a_failed_webhook_does_not_tell_a_silent_port_from_a_closed_or_open_one` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-073 | none in the ledger; T09 adds `trust` `the_settings_page_says_when_mail_crosses_the_network_in_clear` | passes (A13) |
| SEC-074 | `a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around`; `a_mail_servers_reply_cannot_write_a_line_of_the_log` | not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-076 | none (documentation) | nothing to run |
| SEC-077 | `a_few_clients_that_asked_once_cannot_hold_every_place`; `only_a_connection_without_a_request_under_way_gives_way`; `on_a_side_with_a_limit_requests_that_never_finish_give_way_too` | not ignored; 5 of 5; not ignored; 5 of 5; not ignored; 5 of 5 |
| SEC-079 | `a_config_error_does_not_quote_a_secret_written_inline` | not ignored; 5 of 5 |
| SEC-081 | `a_provider_that_never_answers_holds_up_no_other_providers_sign_in` | not ignored; 5 of 5 |
| SEC-086 | `cargo deny check` | passes (run once) |

Reported, not repaired:

- **SEC-053**'s test passes by returning at once on macOS; it has never checked anything.
- **SEC-012** and **SEC-027**'s browser tests are ignored like every `browser_` test; run alone
  with `--ignored` on `3ad7e9a`, all three pass.
- **SEC-025** and **SEC-062** name no test, or an abbreviated one: the tests above are the ones
  that match.
- **SEC-073** had no test; T09 adds one.
- Every other test exists under the ledger's name, is not ignored, and passed every run, except
  SEC-056's one harness failure above.

### Tests named under "Pinned by" (EXCEPTIONS.md) and in a `holds` status (ISOLATION.md) that don't exist

Every backticked name with at least two underscores in those places, checked against every `fn` in
`crates/` and `scripts/` (`git grep`). One name is missing, in two places:

| Where | Name | What exists instead |
|---|---|---|
| EXCEPTIONS.md EXC-13 "Pinned by" (line 138) | `browser_keeps_tunnels_apart` | Split in T03 (the text says so) into `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host`, `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013, ignored) and `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014, ignored) |
| ISOLATION.md ISO-B1 status (line 84) | `browser_keeps_tunnels_apart` | The same |

EXC-13's text also still says SEC-084's 64 KiB and "about 16 cookies"; A3 measured the edge
between 110 and 120 KiB (about 28 cookies).

### Gates at the end (on the commit that adds this report)

`cargo clippy --locked --workspace --all-targets -- -D warnings`: clean. `cargo test --locked
--workspace`: server unit 323 passed / 7 ignored, `trust` 106 / 18, `e2e` 86 / 8, CLI 66, core 51.
`cargo deny check`: passes.

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| SEC-084 in Chrome (A3) | The existing script (`scripts/browser-isolation.mjs`) sets 30 cookies of 4,000 bytes; a run with 16 would need the count passed through `isolation_in_a_browser_with`, and after A3 the interesting count is about 28, not 16. Not done for time | An `opts.bigCookies` in the script (default 30) and an ignored test with 26 and 30 |
| T09-2 on Linux, or across two machines | Lima not attempted (below) | The real-agent test in the VM; better, the server in the VM and the agent and visitors on the Mac |
| LR-47 end to end | The unit test shows the map's growth; how fast one machine can churn names through the registry was not measured | A `trust` test with a hostile agent registering and removing names for 10 s, counting them |
| LR-30, Firefox (A12) | Firefox 149 is installed. The browser scripts speak Chrome's DevTools protocol (12 methods: `Page.navigate`, `Network.getCookies`, `Network.deleteCookies`, `Network.responseReceived`, `Runtime.evaluate`, `Target.*`), which Firefox no longer serves; it speaks WebDriver BiDi. No new dependency is needed (Node 22's `WebSocket` and BiDi's JSON), but each script must be ported to BiDi's commands (`browsingContext.navigate`, `storage.getCookies`, `network.responseCompleted`, `script.evaluate`). Not done | A BiDi port of `browser-isolation.mjs`, then the SEC-012, SEC-013, SEC-014 tests with `MAGICPIPES_BROWSER=firefox` |
| SEC-073 at 320 px (A13) | Headless Chrome won't make a window that narrow | The built-in browser pane, or Chrome with device emulation through the DevTools protocol, as the browser scripts drive it |
| SEC-053 and SEC-082 on Linux (part B) | Not attempted: the Lima VM needs a musl cross-build of the test binaries, a copy into the VM and 15 minutes after boot (the procedure in `scripts/bench/README.md` and the project notes), more than the turn had left | The cross-build of `trust` with the target path kept, then `--exact a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent` and the LR-49 tests in the VM |

## Harness added

- `common::finished(&mut tokio::process::Command)` and `common::finished_blocking(&mut std::process::Command)`:
  `output()` through files (LR-56). Used by `Env::run`, `server_cli`, `enrollment_token`,
  `why_server_wont_start`, `Sshd`, `SshClient::ssh`, `HostileServer::cli_with`, and every direct
  `output()` in `trust.rs` and `e2e.rs`.
- `listen.rs` tests: `test_tls()` (a dev CA, certificates for `app.t.test` and `m.t.test`, a
  client), `tunnels_side_under(Hold, [&str; 4], download)` (the tunnels' side at test size, a slow
  download, Eve's four connections held as `Hold` says, a newcomer).
- `trust.rs`: `deaf_app(writes)`, `what_one_connection_holds_with_uploads(app_writes)`,
  `status_with_cookie_of`, `cookie_heavy_app(kib)`. `MP_KEEP_SERVER_LOG=<file>` makes the T09-2
  test keep the server's log.
- `deaf_app` also counts the connections it accepted; `visible_text(html)` (a page's words);
  `kept_stream_after_remove_and_add(kind)`.
- `Env::server_env` can now set `MAGICPIPESD_LOG` (it was overridden by the default), as the
  real-agent T09-2 test does with `magicpipes_core=debug`.
- `Env::wait_for_server_port` replaces `wait_port`: a server that never listens fails the test
  with its exit status and log.
- The test `the_settings_page_says_when_mail_crosses_the_network_in_clear` saves its two pages to
  `MP_SAVE_PAGE=<dir>` for a look in a browser.

## After the owner's decision on SEC-013 (third test author)

Written after the owner chose the edge rule (the assignment's "Owner approvals in force"), on
`30e2e01`. Only these three things; nothing above was redone.

| Test | Where | Covers | Result |
|---|---|---|---|
| `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel` | `crates/magicpipes-cli/tests/trust.rs` | SEC-013 (the edge rule), ISO-B3, S1 | fails: SEC-013 (ignored), all 21 refusals reach the app today; its controls pass |
| `the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone` | `trust.rs` | SEC-013's controls, ISO-B3 | passes (not ignored: it must pass today and after the fix) |

The stage (`EdgeRule` in `trust.rs`): Alice's private `wiki` (team:a) and Mallory's public `evil`,
each an `evil-app` that records requests and switches `/ws...` to a WebSocket; Carol's real tunnel
cookie for `wiki`. Every request goes on a path of its own, so "reached the application" is exact.

- **Refused** on `wiki` with Carol's cookie (21 cases): `POST`, `PUT`, `PATCH`, `DELETE` each as a
  `fetch` from `evil`'s page (`Origin: https://evil…`, `Sec-Fetch-Site: same-site`), from another
  site (`cross-site`), with `evil`'s `Origin` alone, and with `Sec-Fetch-Site: same-site` alone;
  `POST` also as a form (`Sec-Fetch-Mode: navigate`) from `evil` and from another site; a WebSocket
  handshake from `evil`'s page, with `evil`'s `Origin` alone, and from another site. Each must not
  reach the application and must get a 4xx (or no answer). Today every one gets 200 or 101 and
  reaches it.
- **Allowed**, today and after the fix (38 cases, asserted in both tests): on `wiki` with Carol's
  cookie, each unsafe method and a WebSocket from `wiki`'s own page (`same-origin` with its
  `Origin`), with its own `Origin` alone, and with neither header (a client that isn't a browser);
  a `GET` from `evil`'s page as a `fetch` and as a link; and on the public `evil`, without a
  cookie, all 21 refused shapes, with `wiki`'s `Origin` as the sibling.
- Command: `cargo test --locked -p magicpipes-cli --test trust -- --include-ignored edge_rule a_sibling_or_another_site`.
- Not written, on purpose: the per-tunnel opt-in (its shape is the fixer's; the fixer adds that
  test), and the logout path (already `only_the_tunnels_own_page_signs_its_visitor_out`, SEC-021).
- `magicpipes connect` was not added: its pass upgrades a `GET` on the management host
  (`/api/v1/connect/<name>`, `data::connect`), never a tunnel host, so the edge rule doesn't touch
  it; `e2e` `connect` tests and `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it`
  already fail if a fix breaks it. A browser run of the rule stays with
  `browser_a_sibling_cannot_act_on_another_tunnel`.

**SEC-082's number (LR-49), the auditor's decision**: in
`one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` the assertion's bound
is now `grown <= 184` (the documented ~184 MiB a connection) instead of 160, and nothing else in
the test changed. Its doc comment still reads "128 MiB … plus 32 MiB", which no longer adds up to
the bound; left as instructed, for the auditor to word.

Gates: `cargo clippy --locked --workspace --all-targets -- -D warnings` clean;
`cargo test --locked --workspace`: passes (server unit 323 / 7 ignored, `trust` 107 / 19, `e2e` 86 / 8, CLI 66, core 51), one run.
