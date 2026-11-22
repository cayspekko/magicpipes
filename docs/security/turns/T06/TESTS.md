# T06 trust tests

Workstream W6, shared resources and failure, and the open findings from T05. Written by the trust
test author on `claude/magicpipes-security-audit-d49c74` from base `2b0d08d` (with `5f649cf`, the
assignment, on top). No product code changed: only tests, the harness under
`crates/magicpipes-cli/tests/common/`, and `#[cfg(test)]` modules beside the code. No dependency
added.

Run them:

```bash
cargo test --locked -p magicpipes-cli --test trust                           # the passing ones
cargo test --locked -p magicpipes-cli --test trust -- --ignored              # findings and candidates
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored      # unit candidates (server)
cargo test --locked -p magicpipes-server --bin magicpipesd mutation_tests    # ISO-Q6 mutation tests
cargo test --locked -p magicpipes-core mutation_tests
cargo test --locked -p magicpipes-cli --bin magicpipes mutation_tests
```

Gates run by the author on the commit below, macOS only: `cargo clippy --locked --workspace
--all-targets -- -D warnings` clean; `cargo test --locked --workspace` result in "Gates" at the end.
Every new test was run on its own (the ignored ones with `--include-ignored`) and failed or passed
as the tables say. Not run: `cargo deny check` (no dependency changed), the browser tests, anything
on Linux (SEC-053's test returns on macOS; LR-35's depth is bounded by Linux's longer `PATH_MAX`
there, see below), static-Linux benchmarks (no data-path code changed).

Two workers helped: one wrote the ISO-Q6 mutation tests, one the limiter and control-plane tests;
the author reviewed what they wrote and reran them.

## Added

### The open findings (written first)

| Test | Where | Covers | Result |
|---|---|---|---|
| `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` | trust.rs | SEC-048, ISO-I6: Carol asks Alice's private `wiki` for `/events`, which `evil-app` starts after 3 s (new `Reply::LateDrip`); Root takes team:a once the request reached the app. Controls: the same late stream flowed before; her next request is refused | fails: SEC-048 (the 200 stream goes on past 20 s) |
| `a_hostile_server_cannot_choose_where_the_add_probe_connects` | trust.rs | SEC-049, ISO-A1: `HostileServer` answers `Register` with `public_url = https://localhost:<bystander>`, and once with `authority`/`authority_ca` too. Control: an honest answer is probed at `honest.t.test` | fails: SEC-049 (the bystander got 10 TLS hellos per `add`, which answered `probe_failed`) |
| `the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket` | trust.rs | SEC-051 Unix half, ISO-A4: a process at `MAGICPIPES_SOCKET` answers `status` with a line that never ends. Control: an ordinary answer is shown | fails: SEC-051 (the CLI read all 128 MiB the stand-in wrote; limit asserted: 8 MiB) |
| `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` | trust.rs | SEC-051 Unix half: the stand-in answers `status` with `agent.exe` = another file of the user's, `hand_over` with `unsupported`. Control: with no agent, `--upgrade` replaces the binary it ran as | fails: SEC-051 (a 39 MB signed release was written over `victim`) |
| `one_visitor_cannot_hold_every_archive_download_of_an_agent` | trust.rs | SEC-052, ISO-Q1, S10: Eve (one address) asks `files` for eight archives of a 48 MiB incompressible folder and reads nothing; another visitor asks `files`, and a third `more` (another tunnel of the agent), for a small folder's archive. Control: the small archive arrives before | fails: SEC-052 (both get 503 "too many downloads in progress") |
| `a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent` | trust.rs | SEC-053, ISO-A3: Linux only; the program prints `/proc/$PPID/environ`. Control: `MAGICPIPES_HOME=` is printed | ignored as SEC-053; **not run on Linux** (returns at once on macOS) |
| `an_upgrade_rolled_back_is_not_asked_for_again_at_once` | trust.rs | SEC-054, ISO-A6: `FakeRelease` (now counts downloads) serves a binary that passes `--version` and exits otherwise; the hostile server asks, the agent rolls back; 62 s after the first ask (`ASK_COOLDOWN` has no knob) it asks again. Controls: one download, the binary back byte for byte. About 70 s | fails: SEC-054 (a second download within 20 s) |
| `magicpipes_status_shows_no_terminal_controls_from_a_stored_agent_id` | trust.rs | SEC-041's last string: `config.json` `agent_id` with OSC 0, `ESC[2J`, `\r\n` and a fake line. Control: the id's words are shown | fails: SEC-041 (`main.rs:1179` prints it raw) |
| `a_changed_local_certificate_is_refused_and_reported_until_its_user_adds_it_again` | trust.rs | EXC-10's `--local-https` edge: another app takes the port with another certificate. Eve gets 502, the impostor answers 0 requests, `agent.log` says "a certificate other than the one kept". Controls: served before; the user's `add` again keeps the new one, which serves | passes |
| SEC-023 (`control/device.rs` `a_waiting_login_outlasts_clients_with_many_addresses`) | | already written in T05; untouched | on the fix list |

### W6: shared resources and failure

| Test | Where | Covers | Result |
|---|---|---|---|
| `an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held` | trust.rs | ISO-Q2, ISO-Q1, S10: Mallory's `HostileAgent` (one connection), public `flooded` (app never answers) and `sibling`; Eve from 5 addresses × 70 held requests. A ping and a registration answer within 10 s; no address holds over 64; the connection holds no more than 224. Control: 224 streams were opened | passes. Numbers: 64, 64, 64, 32, 0 per address; 224 in all |
| `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` | trust.rs | ISO-Q2, S10, EXC-18: same flood; another visitor asks `sibling`. Control: it answered before | fails: candidate T06-1 |
| `a_writable_terminals_key_has_at_least_192_bits` | trust.rs | LR-33: the key from `share_url`'s fragment. Control: a key, in the fragment, no query | fails: candidate T06-2 (32 base62 characters, 190.5 bits) |
| `an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack` | cli `agent/serve/mod.rs` | LR-35, ISO-Q5/Q6: folders `a/a/a/…` as deep as the system allows, archived with `archive::add` on a 2 MiB-stack thread (Tokio's blocking default) in a child copy of the test binary (an overflow aborts). Control: the archive holds the deepest file | passes on macOS (477 levels); Linux allows about 2,000 and was not run |
| `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket` | server `mgmt/mod.rs` | LR-17, ISO-Q4, L30 | fails: candidate T06-30 |
| `a_slowed_account_outlasts_a_flood_of_other_accounts` | server `control/users.rs` | ISO-Q4, L30: the account limiter's table filled | passes |
| `an_account_in_a_slowed_bucket_is_slowed_down_not_locked_out` | server `control/users.rs` | ISO-Q4, L30, the account side of LR-17 | passes |
| `a_few_addresses_cannot_use_up_the_servers_mail` | server `control/email.rs` | LR-15, ISO-Q4: 50 IPv6 /64s × 10 requests for links to 170 verified accounts | fails: candidate T06-31 |
| `a_login_approved_twice_at_once_makes_one_enrollment` | server `control/device.rs` | LR-21 | fails: candidate T06-32 |
| `a_removed_provider_is_not_left_on_offer_when_the_settings_reload_fails` | server `control/tests.rs` | LR-23 | fails: candidate T06-33 |
| `a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind` | server `control/oidc.rs` (new `#[cfg(test)]` module) | LR-31, SEC-046 | fails: candidate T06-34 |
| `one_agents_registration_churn_publishes_once_per_change` | server `control/tests.rs` | L29, ISO-Q3: counts publishes for one agent's register/unregister churn | passes (pins one publish per change; prints timings) |
| `a_panic_under_the_client_limiters_lock_does_not_stop_every_check` | server `mgmt/mod.rs` | L34, ISO-Q6 | fails: candidate T06-35 |
| `a_panic_under_the_device_logins_lock_does_not_stop_every_login` | server `control/device.rs` | L34 | fails: candidate T06-35 |
| `a_panic_under_the_registry_lock_does_not_stop_every_registration` | server `control/tests.rs` | L34 | fails: candidate T06-35 |

### ISO-Q6 and L33: seeded mutation tests of every parser in scope

Each module `mutation_tests` has its own SplitMix64 generator, fixed seeds, and a `case` wrapper
that catches a panic and reports the seed, case number and input. Mutations: bit flips, inserts,
deletes, duplicated ranges, truncation, splices of other seeds, runs of up to 2,048 repeated bytes,
extreme numbers, lone surrogates, invalid UTF-8, deep nesting, hostile length prefixes. Each test
takes about a second at most in a debug build. **No parser panicked on any input.**

| Test | Where | Covers | Result |
|---|---|---|---|
| `every_message_survives_a_round_trip_through_a_frame` | core `proto.rs` | `write_frame`/`read_frame` for every `Request`, `Response`, `ServerOpen` variant; `Kind`, `Visibility`, `StreamStatus` round trips | passes |
| `no_json_bytes_panic_the_message_parsers` | core `proto.rs` | serde of `Request`, `Response`, `ServerOpen`, `Unreachable`, `TunnelInfo`; `peer_protocol`, `valid_instance`; nesting to 64 KiB refused without stack overflow (3 × 1,500) | passes |
| `no_stream_bytes_panic_the_frame_and_datagram_readers` | core `proto.rs` | `read_frame_bytes`, `read_frame`, `read_unreachable`, `read_datagram` with lengths 0, `MAX_FRAME`, `MAX_FRAME`+1, `u32::MAX`; never reads past its frame | passes |
| `no_text_panics_the_cidr_parser_and_what_it_accepts_reads_back` | core `cidr.rs` | `Cidr::parse`, `parse_list`; an accepted range reparses and contains itself (3 × 3,000) | passes |
| `a_range_contains_its_own_addresses_and_no_others` | core `cidr.rs` | host bits inside, network bits outside; IPv4-mapped clients | passes |
| `no_text_panics_the_decoders_and_what_is_encoded_comes_back` | core `url.rs` | `encode`, `decode`, `decode_form` | passes |
| `no_text_panics_name_validation_and_a_valid_name_stays_valid` | core `names.rs` | `validate` | passes |
| `no_proxy_header_bytes_panic_the_parser` | server `proxy_header.rs` | `read` (v1, v2 with TLVs, LOCAL, UNSPEC, Unix), `client_addr`; v1 ≤ 107 bytes; an untrusted peer's header is never read | passes |
| `every_client_address_survives_both_header_versions` | server `proxy_header.rs` | v4/v6 addresses through v1 and v2 | passes |
| `no_forwarded_for_header_panics_or_names_an_untrusted_client` | server `forwarded.rs` | `client_ip`, `rewrite`, `parse_entry`, `client_key` | passes |
| `no_query_bytes_panic_the_dns_responder` | server `certs/dns.rs` | `DnsChallenges::respond` at UDP and TCP sizes; answers within the limit, keep id, QR, opcode | passes |
| `no_tcp_stream_bytes_panic_a_dns_connection` | server `certs/dns.rs` | `tcp_connection` over loopback with mutated length-prefixed streams | passes |
| `no_machine_bytes_panic_the_x224_reader` | server `data/desktop.rs` | `read_tpkt`, `negotiated` (the RDP framing parser, T04's leftover) | passes |
| `no_certificate_bytes_panic_the_key_fingerprint` | server `data/desktop.rs` | `key_fingerprint` on mutated certificates | passes |
| `no_page_bytes_panic_the_rdcleanpath_parser` | server `data/desktop.rs` | `RDCleanPathPdu::detect`, `from_der`, `into_enum` as `read_request` calls them | passes |
| `no_websocket_messages_panic_the_rdcleanpath_reader` | server `data/desktop.rs` | the real `read_request` over a WebSocket pair; over `MAX_REQUEST` refused | passes |
| `a_request_split_anywhere_reads_as_the_whole_request` | server `data/desktop.rs` | a valid 63-byte request split at each byte | fails: candidate T06-50 |
| `no_api_server_json_panics_the_object_readers` | cli `agent/kube.rs` | serde of `Ingress`, `Service`, lists, `WatchEvent`, what `ingress.rs` does with an event | passes |
| `no_watch_stream_bytes_panic_the_event_reader_and_any_split_reads_the_same` | cli `agent/kube.rs` | the real `Watch::next` over a chunked answer cut anywhere; a line over 1 MiB refused | passes |

## Candidates

### T06-1 Four client addresses take a whole agent connection's data streams, and its other tunnels with them (EXC-18)

- **Expected** (ISO-Q2, S10): a flood of one tunnel leaves a sibling tunnel on the same agent its
  share.
- **What happened**: with one agent connection, Eve's requests from 203.0.113.1–.4 were given 64,
  64, 64 and 32 streams (224, `MAX_DATA_STREAMS`); a fifth address got none, and another visitor's
  request to `sibling` was answered 503. Control traffic held: a ping and a registration answered
  at once (`an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held` passes).
- **Command**: `cargo test --locked -p magicpipes-cli --test trust a_flooded_tunnel_leaves -- --ignored`
- **Likely cause**: `crates/magicpipes-core/src/mux.rs:65-71` (`MAX_DATA_STREAMS` 224 per connection,
  `MAX_DATA_STREAMS_PER_CLIENT` 64), with no share per tunnel. EXC-18's numbers are right: 3.5
  addresses fill one connection (14 fill four).
- **Attacker and what they need**: T1 Eve, four addresses (or one IPv6 /62: the key is the /64),
  and a public tunnel whose application answers slowly or never; Carol (T3) on a private tunnel
  the same. The owner decides: a per-tunnel share, or accept EXC-18 with this test pinning it.
  Suggested severity: Low (availability).

### T06-2 A writable terminal's key has 190.5 bits (LR-33)

- **Expected** (`CLAUDE.md` "Secrets": ≥ 192 bits): the key in `share_url` has at least 192.
- **What happened**: 32 base62 characters, 190.5 bits. It is in the fragment, as it should be.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust a_writable_terminals_key -- --ignored`
- **Likely cause**: `crates/magicpipes-cli/src/agent/ops.rs:253` (`random_string(32)`); 33 would be
  196.5 bits. **Attacker**: none in practice. Suggested severity: Info.

### T06-30 A blocked overflow bucket locks an innocent client out of password sign-in (LR-17)

- **Expected** (ISO-Q4): a client that never failed is not refused because other networks keep
  its hash bucket blocked.
- **What happened**: with the client table full, `over_limit` is true for the innocent client for
  the rest of the 5 minutes.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_client_that_never_failed -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/mgmt/mod.rs:420-422` falls back to the bucket
  (documented at `:383-386`, so finding or exception is the auditor's call). Reaches the password,
  email-code and provider paths (`mgmt/ui.rs:1021`, `mgmt/codes.rs:95`, `mgmt/oidc.rs:87`).
- **Attacker**: T1 Eve keeping 10,000 clients blocked (100,000 failures every 5 minutes; an
  invalid bearer token counts as a failure, `mgmt/api.rs:67`, and costs no Argon2 hash), then 10
  failures per bucket; IPv6 /48s and IPv4 /24s share 4,096 buckets, so one IPv6 /32 can block
  every IPv4 victim's. Suggested severity: Low.

### T06-31 About 50 addresses use up the server's 500 messages an hour (LR-15)

- **Expected** (ISO-Q4): a few addresses can't use up mail that every sign-in link and invitation
  shares.
- **What happened**: 50 IPv6 /64s (one /58) × 10 requests (each address's limit), for links to 170
  verified accounts (3 each): 500 of 500 counted; the next invitation is refused `rate_limited`.
  Control: an invitation before the flood reached the mail server.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_few_addresses_cannot_use_up -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/email.rs:53-54` (`PER_SERVER`, shared by
  every kind of message, checked in `deliver`).
- **Attacker**: T1, about 170 real addresses for a burst (or about 42 spread over the hour); no
  invitations, sign-in links or confirmations for up to an hour, repeatable. Suggested severity: Low.

### T06-32 A device login approved twice at once makes two enrollments (LR-21)

- **What happened**: 10 of 10 rounds of two concurrent approvals added 2 enrollments each. The
  second's secret is dropped; its row is listed nowhere, counts toward `max_agents_per_user`
  (`store/mod.rs:618-624`, `machines_of`) and is deleted after `enrollment_ttl_secs` (3,600 s) at
  the next enrollment.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_login_approved_twice -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/device.rs:180-204` (`answer_device_login`
  checks under the lock, drops it, calls `create_enrollment`, then marks the login approved).
- **Attacker**: none; a person's own double submit. Suggested severity: Info.

### T06-33 A provider removed while the settings reload fails stays on offer (LR-23)

- **What happened**: after a Remove whose reload fails, the provider is still offered; a second
  Remove answers `Ok(false)` and it is still offered, until the next settings change or a restart.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_removed_provider_is_not_left -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/settings.rs:438` deletes the row, `:449`'s
  reload fails, and the retry finds no row, so `:448` skips the reload (SEC-039's shape).
- **Attacker**: whoever signs in through the removed provider; SEC-046's checks give no session,
  but it turns T06-34's window from seconds into open-ended. Suggested severity: Low.

### T06-34 A sign-in finishing after its provider was removed still leaves things behind (LR-31)

- **What happened**: through a removed provider, the invitation was spent, Sam's account created
  and Kim's identity linked; no session (the control).
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_sign_in_finishing_after -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/oidc.rs:157-162` (`accept_invitation_with`,
  `sso_account`: `create_sso_user`, `link_identity`) run before `sso_session`'s `has_provider`
  check at `:173`. The test repeats `oidc_finish`'s steps after the token exchange (a unit test
  can't drive the exchange). **Attacker**: someone holding an invitation or an identity at a
  provider being removed. Suggested severity: Info.

### T06-35 A panic under a `std` lock that is `.lock().unwrap()`ed stops everyone after it (L34)

- **Expected** (ISO-Q6): what one panic takes down is bounded; a poisoned lock doesn't stop every
  tenant.
- **What happened**: after a deliberate panic while holding each lock, the next call panics at
  `mgmt/mod.rs:421` (every credential check), `control/registry.rs:168` (every registration and
  publish) and `control/device.rs:143` (every device login), until a restart. A handler panic is a
  500, so the server stays up while the feature is gone.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_panic_under_the -- --ignored`
- **Likely cause**: `.lock().unwrap()` on locks reached by remote input. The full list (worker's
  reading): cascade on poison: `control/mod.rs` `state`, `sign_in`, `settings_lock`, `history`,
  `alerts`, `checks`, `outside`; `control/users.rs` `AccountLimiter`; `control/device.rs`;
  `control/email.rs` `Allowance` maps and `waiting`; `control/notify.rs`; `control/upgrades.rs`;
  `mgmt/mod.rs` `FailureLimiter`; `listen.rs:141,153` `PerClient` (every accepted connection);
  `data/pool.rs`; `certs/mod.rs` `exact`, `wildcard`, `provided` (every TLS handshake), `hosts`;
  `certs/acme.rs`; `certs/provided.rs`; `oidc.rs:123-144`; core `mux.rs:138,156`. Recover with
  `into_inner`: the store connection, `data/mod.rs`, `data/connect.rs`, `data/terminal.rs`,
  `certs/dns.rs`, core `fds.rs`.
- **Attacker**: none found: no remote input was found that panics under these locks (the
  mutation tests found no panic), but the search was not exhaustive. Suggested severity: Info
  (defence in depth).

### T06-50 An RDP page's request split across WebSocket messages is refused

- **Expected**: `read_request` reads one DER message "possibly over several WebSocket messages"
  (its doc comment, `data/desktop.rs:179`).
- **What happened**: splits after bytes 1–7 work; splits after bytes 8–62 of a 63-byte request
  return `None` (the page gets 400). Deterministic.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_request_split_anywhere -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/data/desktop.rs:197-199`: `Detected { total_length }`
  with `total_length > buf.len()` falls to `_ => return None` instead of reading more.
- **Attacker**: none; correctness and availability only, no panic. Suggested severity: Info.

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| L28, EXC-22 | By reading, not run: the connection's receive window is `MAX_STREAMS * 256 KiB * 2` = 128 MiB (`mux.rs:380`); an agent opens up to 8 connections (4 by default), so 512 MiB at the default and 1 GiB at 8, per machine. A member's reach is that times `max_agents_per_user` machines (each needs an enrollment an administrator or the device flow grants). That memory fills only if the server can't write to the client while the agent keeps sending; the window per stream is yamux's auto-tuned one, so a slow-reading client holds at most its streams' windows. EXC-22's numbers are right. Not measured: no test makes the server hold that memory (it would need a benchmark-sized flood, out of scope) | `mux.rs:65`, `:380` |
| L29 | Nothing limits how often one agent can make the server publish: every changed register or unregister publishes once (pinned); the only bound is concurrency, 256 streams per connection times its connections, and RPCs call the blocking `register` on the control threads (`gateway.rs:149`), so a flood queues on the registry mutex. Debug build, 201 tunnels: a publish 0.63 ms, register + unregister 1.6 ms; larger tables not measured | `one_agents_registration_churn_publishes_once_per_change` |
| L30 | The account limiter holds (a slowed account outlasts a flood; an honest account in a slowed bucket is slowed, not locked out). The client limiter keeps attackers blocked but locks innocent clients out: T06-30. By reading: the mail `Allowance` evicts the oldest entry even when it used its allowance (`control/email.rs:76-80`), which gains a flooder little | tests above |
| L33 | Mutation tests for every parser in scope: no panic. One candidate (T06-50) | ISO-Q6 table |
| L34 | T06-35 | three poisoning tests |
| LR-15 | Confirmed: T06-31 | |
| LR-17 | Confirmed: T06-30 | |
| LR-21 | Confirmed: T06-32 | |
| LR-23 | Confirmed: T06-33 | |
| LR-31 | Confirmed for the invitation, the account and the identity link: T06-34. The race inside `sso_session` (`mark_email_verified` between the two checks) not tested | |
| LR-33 | Confirmed: T06-2 | |
| LR-35 | Archive recursion is bounded by the path length: `add` opens each entry by its full path (`open_servable` canonicalizes it), which fails past `PATH_MAX`. On macOS that is 477 levels from a temp folder, and a 2 MiB stack holds it (test passes). Linux's `PATH_MAX` is 4,096 (about 2,000 levels): not run there, so open for Linux | `an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack` |
| LR-36 | A test's fault, not a client address refused. rustls sends `AccessDenied` only when the certificate resolver returns nothing (`rustls-0.23.46/src/server/hs.rs:451`); a refusal per client address in `listen.rs:380` drops the TCP connection before TLS, with no alert. Certificates are issued in a task spawned after `Register` answers (`certs/mod.rs:540-567`), and `a_connection_joins_only_its_own_agents_runs` fetched right after registering, so under load it raced the issuance. Fixed in the test: it now waits with `CertStatus` (`wait_ms: 30000`), as the new flood tests do. LR-16 (`pooled_connections_carry_only_their_own_tunnels_requests` failing once in a TLS connect) probably has the same cause; not changed | trust.rs `a_connection_joins_only_its_own_agents_runs` |
| EXC-18 | Numbers right (64 per address, 224 per connection, so 3.5 addresses fill one); one member reaches it with any public tunnel whose application is slow; a sibling tunnel is shut out: T06-1. Control traffic is not | the two flood tests |

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| SEC-053 on Linux; LR-35 at Linux's depth | No Linux run this turn (macOS only) | Run both tests on Linux (Lima, as the benchmarks do) |
| SEC-051: a socket or pipe served by another user; the socket file's owner check | One uid on this machine; the Windows half is deferred to the owner | A second local user (or root in a VM) |
| ISO-Q1 for the management host counted apart, the DNS responder (L31), UDP flows by forged source (L32), the SSH gateway's authenticated connections per client (T04's leftover), many IPv6 /64s from different addresses | Not written for time. Loopback gives 127.0.0.0/8 and `::1` only; many /64s are shown here through a trusted proxy's header, not real sources | Tests through `trusted_proxies` / PROXY headers as `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway` does |
| ISO-Q3 beyond publish rate: the most connections with the largest windows, slow reads, RPC floods, ACME orders, certificates, ports | Not written for time; memory needs a flood beyond "just over each limit" | `HostileAgent` with 8 connections and a reader that never reads, measuring the server's RSS |
| ISO-Q5: a stalled provider, mail server, webhook receiver, DNS client or database, with everything else measured meanwhile | Not written for time (SEC-034's stalled sshd and SEC-052's stalled client are covered) | `FakeOidc`/`FakeSmtp` held open, as SEC-046's test holds the token endpoint |
| ISO-Q4: `data` `use_code` table | Not written for time | A unit test filling it |
| LR-32 (a shell tunnel's kept connection after it is added again) | Not written; by reading the server gives every upgrade its own connection | An e2e with a pooled connection held across `add` |
| LR-34 (256 × 1 MiB of queued input per writable terminal session) | Not written; measuring the agent's memory needs a flood | A program that never reads its input, and the agent's RSS |
| L34 poisoning of the `mux.rs` and certificate locks | Three locks were poisoned; the rest are listed in T06-35 | The same test shape per lock |
| V16 (what a flood does to the logs and audit trail) | Not looked at | Count log lines per refused connection under the flood tests |

## Harness added

- `tests/common/hostile.rs`: `Reply::LateDrip(Duration, String)`, an event stream that starts after
  a silence (SEC-048).
- `tests/common/mod.rs`: `FakeRelease::downloads`, binaries served (SEC-054).
- `trust.rs`: `read_head`; `FakeIpc` and `fake_agent` (a stand-in at `MAGICPIPES_SOCKET`); `cli_at`;
  `archive_folder`, `get_from` (a request from an address the trusted proxy names); `env_wait`;
  `https_app` (a local HTTPS app with a certificate of its own); `Flooded` / `flooded()` (an agent
  connection with every data stream held).
- `magicpipes-server/src/control/tests.rs`: `fixture_in` and `Fixture::stop` are `pub(crate)`; new
  `with_saved_providers`.

## Gates

Author's runs on the commit with this report (macOS):

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo test --locked --workspace --no-fail-fast`: every binary passed (e2e 86, core 48, server
  277 with 10 ignored, cli unit 62) except `trust`, with 82 passed, 19 ignored and **1 failed**:
  `a_hostile_server_cannot_write_lines_into_the_agents_log` (T05's) panicked at
  `tests/common/hostile.rs:612` ("the agent never connected" within 30 s). It passes alone (0.7 s).
  An earlier full run failed instead in e2e `public_applications_never_get_our_cookies` at
  `tests/common/mod.rs:712` ("port never opened" within 15 s), which also passes alone. Both are
  start-up waits under the load of the whole suite, now about 3 minutes for `trust`; neither is a
  test this turn wrote. A lead for T09 (with LR-16): the harness's fixed start-up waits under load.
- `cargo deny check`: not run (no dependency changed).
