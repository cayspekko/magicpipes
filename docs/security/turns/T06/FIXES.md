# T06 fixes

Fixer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` from `c1375c6` (the fix list). Not
pushed. Every finding on the list is fixed except SEC-062's registry lock, whose test stays ignored
(reason below). Each test lost only its `#[ignore]` line. Before-fix failures are the auditor's
reproduction on `dfd24f0` (fix list header); I did not re-run each test against the unfixed code.
One commit per finding, plus a sibling commit for SEC-048 and a fix-up for SEC-041.

| Finding | Outcome | Commit | Test |
|---|---|---|---|
| SEC-051 (Unix half) | fixed | `7f058c7` | `trust` `the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket`, `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` |
| SEC-049 | fixed (host; the port is a proposal) | `7fd536d` | `trust` `a_hostile_server_cannot_choose_where_the_add_probe_connects`; new unit `agent::ops::tests::the_probe_goes_only_to_the_tunnels_own_hostname` |
| SEC-048 | fixed (data path; needs-bench, see Measurements) | `8263ead`, `2933ef4` (sibling) | `trust` `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` |
| SEC-052 | fixed (agent data path; needs-bench) | `ca2e52d` | `trust` `one_visitor_cannot_hold_every_archive_download_of_an_agent`; new unit `agent::serve::archive::tests::a_client_and_a_tunnel_each_get_a_share_of_the_downloads` |
| SEC-054 | fixed | `35b9d8b` | `trust` `an_upgrade_rolled_back_is_not_asked_for_again_at_once`; new unit `agent::upgrades::tests::each_failed_upgrade_doubles_the_wait_for_the_next` |
| SEC-057 | fixed | `712f314` | `mgmt/mod.rs` `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket`; new `fresh_networks_in_a_blocked_bucket_share_one_attempt` |
| SEC-058 | fixed | `3e354ea` | `control/email.rs` `a_few_addresses_cannot_use_up_the_servers_mail` |
| SEC-060 | fixed | `f11d8cf` | `control/tests.rs` `a_removed_provider_is_not_left_on_offer_when_the_settings_reload_fails` |
| SEC-023 | fixed | `7c51bb3` | `control/device.rs` `a_waiting_login_outlasts_clients_with_many_addresses` |
| SEC-041 (last string) | fixed | `eac4784`, `13a2f64` | `trust` `magicpipes_status_shows_no_terminal_controls_from_a_stored_agent_id` |
| SEC-053 | fixed for an agent the CLI starts; README corrected for `agent run`; **test not run (Linux only)** | `2334ed7` | `trust` `a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent` |
| SEC-061 | fixed | `c9cb3e7` | `control/oidc.rs` `a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind` |
| SEC-059 | fixed | `276e984` | `control/device.rs` `a_login_approved_twice_at_once_makes_one_enrollment` |
| SEC-063 | fixed | `16aca5b` | `data/desktop.rs` `a_request_split_anywhere_reads_as_the_whole_request` |
| SEC-056 | fixed | `80cc79f` | `trust` `a_writable_terminals_key_has_at_least_192_bits` |
| SEC-062 | fixed for the client limiter and device logins (and 13 other locks); **not fixed for the registry** (test left ignored) | `6ae80f9` | `mgmt/mod.rs` `a_panic_under_the_client_limiters_lock_does_not_stop_every_check`, `control/device.rs` `a_panic_under_the_device_logins_lock_does_not_stop_every_login`; ignored: `control/tests.rs` `a_panic_under_the_registry_lock_does_not_stop_every_registration` |

## SEC-051 (Unix half)

- **Cause**: `ipc::call` read answer lines with `lines()` (no limit); `platform::ipc_connect` sent
  requests to whatever served the socket; `upgrading::binary` replaced the path the answer's
  `agent.exe` named.
- **What changed**: `crates/magicpipes-cli/src/ipc.rs`: answers are read with `read_until` under
  `take(MAX_ANSWER + 1)`, `MAX_ANSWER` = 4 MiB (an `agent_protocol` error past it).
  `platform.rs` (`unix_ipc::ipc_connect`): before anything is sent, the socket file's owner
  (`metadata().uid()`) and the peer (`peer_cred().uid()`) must both be this user; otherwise the
  CLI says so on stderr and treats the agent as not running. `upgrading.rs` `binary`: always this
  binary (`upgrade::exe`); if the running agent says it runs another file (canonicalized), it
  refuses with `upgrade_not_possible`, naming that file (escaped with `shown`). `main.rs`: `status`
  also escapes `started_at`.
- **What one uid could test**: the size limit and the `--upgrade` path (the two tests); that our
  own socket is accepted (every e2e test). Not testable here: a socket owned or served by another
  uid being refused (needs a second user).
- **Siblings checked**: the agent's side already checks the peer uid and reads at most 64 KiB in
  5 s (`agent/mod.rs` `handle_ipc`); `agent/takeover.rs` reads lines from a socketpair between the
  agent and the child it started (not reachable by anyone else); `--upgrade --rollback` and
  `--check` go through the same `binary`. The Windows half is untouched (deferred to the owner);
  nothing Windows-only changed, and the edited code is portable.
- **Docs**: README `MAGICPIPES_SOCKET` row (a directory only you can write to; what the CLI
  ignores; `--upgrade` replaces only itself).

## SEC-049

- **Cause**: `agent/ops.rs` saved `TunnelInfo.public_url` as sent and `probe.rs` connected to it,
  trusting `authority_ca` for that connection.
- **What changed**: `agent/ops.rs` `foreign_address`, checked right after `Register` for HTTP
  tunnels (with the `differs` checks): `public_url` must be `https://<hostname>[:port]` with no
  user info, path or query; the hostname must be the custom one asked for (or kept by an existing
  custom tunnel), or exactly one label under the base domain from enrollment; an `authority_ca`
  needs an `authority` the hostname is under. Otherwise the new tunnel is unregistered and `add`
  fails with `protocol` before anything connects.
- **What remains (proposal)**: the port. The agent doesn't know the server's public HTTPS port
  (`public.url_port`, which differs from the management port it enrolled with), so a hostile server
  still chooses the port the probe connects to on the tunnel's own hostname, which the operator's
  DNS resolves. Pinning it needs the port in the enrollment answer or the handshake: an additive
  wire change (a new optional field and a protocol version), for the owner.
- **Siblings checked**: the TCP probe (`probe::tcp`) connects to the host of `tcp://host:port`
  and the server-chosen `public_port`, a TCP connection with no bytes. The host is
  `ports.public_host` (any name or address the operator configures; the tests use `localhost`), so
  the agent can't check it without the same wire change: left, part of the proposal. SSH, RDP and
  VNC tunnels aren't probed by the agent.
- **Tests run**: e2e `custom_hostnames`, `an_authority_for_the_base_domain_issues_every_tunnels_certificate`,
  `names_under_a_wildcard_get_certificates_from_the_servers_ca` pass.

## SEC-048

- **Cause**: `data/proxy.rs` subscribed to `dp.generation` when the response head arrived, so a
  publish between the admission and the head counted as seen.
- **What changed**: the receiver is taken just before `gate::check`, for private tunnels only, and
  handed to `Admitting`. No new operation: the same `subscribe` moved earlier; the first frame
  checks the table only if something was published since the admission.
- **Siblings checked**: `revoked` (upgrades), `ports.rs`, `ssh.rs` (both watchers), `connect.rs`,
  `terminal.rs` all subscribe and then check the table before waiting. `desktop.rs` `pump` did
  not: access was checked in `open_stream`, then the RDP/VNC handshake ran, then `pump`
  subscribed. Fixed in `2933ef4`: `pump` checks once after subscribing (e2e `rdp_desktops`,
  `vnc_desktops` pass). No test was written for that sibling.
- **Measurements**: see below.

## SEC-052

- **Cause**: `agent/serve/archive.rs` had one semaphore of 8 for the whole agent.
- **What changed**: the semaphore became `HOLDERS`, a fixed array of 8 `(client, tunnel)` digests
  under a `Mutex` (it never grows: 8 × 16 bytes plus the lock, whatever the number of clients). A
  download needs a free place, fewer than 2 held by its client and fewer than 6 by its tunnel;
  otherwise the same 503. The tunnel is the stream's tunnel id (`Site::tunnel_id`, new, set in
  `agent/forward.rs`). The client is the request's `X-Forwarded-For` chain, each entry normalized
  (IPv6 to its /64), as a keyed SipHash digest (`RandomState`, so no one picks a digest equal to
  someone else's).
- **Why that client key**: the server sends no `peer` with HTTP streams (`ServerOpen::Data { peer:
  None }`), and pooled connections carry many clients' requests, so the stream can't say who asks.
  The server's own view of the client is the rightmost untrusted entry of the chain, which the agent
  can't find without the server's `trusted_proxies`. With no trusted proxy (the default) the server
  starts the chain itself, so the whole chain is exactly the client's address. Behind a trusted
  proxy that passes on what its clients send, a client varying its own `X-Forwarded-For` counts as
  several clients (its per-client share can be evaded; the per-tunnel share of 6 still leaves 2 to
  the agent's other tunnels), but never as someone else. Proposal for the owner: the server could
  send the client key it computed in a header only its own agent reads, but apps of every tunnel
  would see it, a product change.
- **Memory**: one more `String` (the tunnel id) per static tunnel stream, and the fixed table.
- **Numbers**: ARCHITECTURE "Bounded resources" now says 2 per client and 6 per tunnel of the 8.
  README had no number for archives; not changed.
- **Siblings checked**: the file and listing paths hold no blocking thread. Shell tunnels have
  their own per-tunnel limits (`max_clients`, spawn rate).

## SEC-054

- **What changed**: `agent/upgrades.rs` `listen`: after a failed upgrade the server asked for (the
  binary rolled back, or any other failure), the next ask is taken only after 10 minutes, doubling
  per further failure up to 24 hours; a success resets it. It is in memory, so an agent that took
  over (a successful upgrade, or the user's own `--upgrade`, which hands over to a new process)
  starts afresh, as does a restart.
- **Siblings checked**: `--upgrade` from the CLI is the user's own command, taken each time.
- **Docs**: README "Upgrades the server asks for"; ARCHITECTURE on `ServerOpen::Upgrade`.

## SEC-057

- **Cause**: a blocked overflow bucket refused every client in it.
- **What changed**: `mgmt/mod.rs` `FailureLimiter`: a bucket is now a `Bucket` with its count,
  the last 16 clients that failed in it (keyed digests) and a `next` time. While it is blocked it
  refuses the clients it remembers; others share one failed attempt per 30 s (`BUCKET_SPACING`,
  i.e. 10 per 5 minutes, what an unblocked bucket allows). Only a failure that was let through
  moves `next`, so refused attempts of remembered clients can't keep everyone else waiting. A
  client that never failed may try once `next` has passed (the test checks it may at once, since
  Eve's control failure was a remembered client's). The table's own rules (SEC-022) are unchanged:
  `a_flood_of_other_addresses_does_not_unblock_a_client` and `limiter_memory_is_bounded` pass.
- **What it costs**: an honest client in an attacked bucket may wait up to 30 s, and one failure
  there blocks it for the rest of the bucket's window (it joins the remembered). Memory: up to
  4,096 buckets of about 170 bytes.
- **Siblings checked**: `control/users.rs` `AccountLimiter` already slows instead of refusing
  (its tests pass).
- **Docs**: ARCHITECTURE "Security model" limiter paragraph.

## SEC-058

- **What changed**: `control/email.rs`: `links`, a server-wide allowance of 300 sign-in links an
  hour, checked in `answer_sign_in_request` before `deliver` (which still counts the 500). Anyone
  asking for links without signing in can use at most 300 of the 500; invitations, confirmations,
  alerts and test messages always have 200.
- **Docs**: README (emailed sign-in links), ARCHITECTURE "Bounded resources", and a comment in both
  `magicpipesd.example.toml` and `docker/magicpipesd.toml` `[smtp]` (not settings).
- **Siblings checked**: alert digests (`notify.rs`) and disabled-account notices (`sso.rs`) are
  caused by the server or administrators, not by anonymous requests.

## SEC-060

- **What changed**: `control/settings.rs` `delete_oidc_provider` takes the provider off the
  in-memory `SignIn` first (`withdraw_provider`, under `settings_lock`, no database read), and
  reloads whether or not it found the row. `SignIn` is now `Clone`.
- **Sibling fixed**: `delete_smtp` had the same shape (row deleted, reload failed, a second Remove
  answered `false` and reloaded nothing, so the removed mail server kept sending). It now drops the
  mailer from memory (unless the configuration file has one) and always reloads. No test written
  for it; the existing mail tests pass.
- **Siblings checked**: `delete_certificate` changes the certificate store directly; its reload
  only writes the generated configuration.

## SEC-023

- **What changed**: `control/device.rs` `evict_for`: when the table is full, the newcomer pushes
  out a waiting login of the network (IPv4 /24, IPv6 /48) holding the most, if it holds more than
  the newcomer's network: the oldest of the client there holding the most. Before, the unit was the
  client (address or /64), so a thousand addresses each holding one could push anyone out.
- **The rule's edges**: pushing out someone else's waiting login now takes a thousand networks
  holding one each (a /24 or /48 apiece); below that, a flood only pushes out its own networks'.
  A newcomer whose network holds as many as the busiest is refused, so a flood from one network
  can't keep others out either. Approved logins are never pushed out. All three table tests pass.
- **Docs**: ARCHITECTURE "Bounded resources".

## SEC-041 (last string)

- **What changed**: `main.rs` `status` prints `server` and `agent_id` through `shown`. `enroll`
  refuses (`protocol`) an answer whose `agent_id`, `agent_token` or `base_domain` holds anything
  but ASCII letters, digits, `_`, `-` (and `.` for the token and domain), or is empty or over 255
  bytes. `13a2f64` fixes my first version, which refused the real `<id>.<secret>` token (found by
  the trust suite).
- **Siblings checked**: `login`'s own output already escaped these; `started_at` in `status`
  (from the agent) is now escaped too (`7f058c7`).

## SEC-053

- **Cause and the limit of the fix**: on Linux `/proc/<pid>/environ` shows a process's initial
  environment block; `remove_var` (unsafe in the 2024 edition, and only before threads start)
  changes `environ` but doesn't erase that block, so removing the variables inside the agent would
  not have fixed this.
- **What changed**: `client.rs` `spawn_detached` and `agent/takeover.rs` start detached agents
  without `MAGICPIPES_TOKEN` and `MAGICPIPES_API_TOKEN` (a detached agent reads neither). That
  covers every agent the CLI starts, the test's case.
- **What remains**: an agent the user starts in the foreground (`magicpipes agent run`, as in a
  container) keeps the environment it was given. The README now says so and recommends
  `MAGICPIPES_TOKEN_FILE`. EXC-03's text (auditor's file) already says a key holder reaches the
  agent's environment on Linux; I didn't edit it.
- **Not run**: the test returns at once on macOS; it was not run on Linux.

## SEC-061

- **What changed**: `store/users.rs` `create_sso_user_through` and `link_identity_through` check
  `has_provider` in the same transaction (or connection lock) as their write; `store/email.rs`
  `accept_invitation` with `AcceptWith::Identity(issuer, subject, fixed)` checks it in its
  transaction first and answers the new `Accepted::NoProvider` (the invitation stays).
  `control/oidc.rs` `sso_account` checks once before anything (a clean `Refused` with a log line).
  The old `create_sso_user` and `link_identity` remain for unit tests only (`#[cfg(test)]`); two
  store unit tests gained the `fixed` argument.
- **Siblings checked**: the proxy-auth path goes through `sso_account` (its issuer is in
  `fixed_issuers`); `finish_sso_login` writes only after `sso_session`'s check; `mark_email_verified`
  between the two checks (LR-31's untested race) now follows a check too, and the session's own
  transaction checks again.

## SEC-059

- **What changed**: `control/device.rs` `answer_device_login` moves the login to a new state,
  `Answering`, under the lock before making the enrollment or pass; a second answer finds no
  waiting login (`not_found`). If making it fails, the login waits again. A poll sees `Answering`
  as pending.
- **What a person sees**: a double submit now gets "this login code is unknown or has expired" on
  the second request while the first succeeds (before, both said done).

## SEC-063

- **What changed**: `data/desktop.rs` `read_request` reads on when the DER header says more is
  coming (`Detected { total_length }` above what it has), within `MAX_REQUEST` and
  `REQUEST_TIMEOUT` as before.

## SEC-056

- **What changed**: `agent/ops.rs`: a new writable terminal key is 33 base62 characters (196
  bits). An existing tunnel keeps its key on re-add, and the key is compared as bytes with no
  length rule, so links already shared keep working.
- **Sibling fixed**: the OIDC `state` and `nonce` (`oidc.rs`, 32 → 33). Left: the generated
  temporary password (20 characters, about 119 bits), a password someone types once and must
  change, not a stored secret; for the auditor.

## SEC-062

Recovered with `unwrap_or_else(PoisonError::into_inner)` (same cost when not poisoned: the branch
`unwrap` already takes). Each holds data that is valid after an interrupted update, because each
change under the lock is one map operation or one counter:

| Lock | Why usable after a panic |
|---|---|
| `mgmt/mod.rs` `FailureLimiter` `map`, `overflow` | counters; worst case one failure uncounted |
| `control/users.rs` `AccountLimiter` `map`, `overflow` | the same |
| `control/device.rs` `DeviceLogins.map` | each entry's state is replaced whole; one left `Answering` expires in 10 minutes |
| `control/email.rs` `Allowance.map`, `MailState.waiting` | counters; an `Option` taken once |
| `listen.rs` `PerClient` (acquire and the slot's `Drop`) | per-client counts; a panic in `Drop` while poisoned would have aborted the process |
| `data/pool.rs` `Pool.idle` | idle connections; a stale one fails its next request and isn't reused |
| core `mux.rs` `Group.clients` (acquire and `DataSlot::drop`) | per-client stream counts, as `PerClient` |
| `certs/mod.rs` `exact`, `wildcard`, `provided` (every TLS handshake) and `hosts` | maps of certificates and per-host status, each replaced whole |
| `oidc.rs` provider metadata `cache` | a cache, refetched when stale |

Left as they were (`.unwrap()`, so a panic there still stops their callers until a restart):

- **`control/mod.rs` `state` (the registry)**: its test stays ignored. One operation updates
  several maps together after persisting (`tunnels`, `sessions` and their lanes, `dir`,
  `host_keys`, `cert_orders`) and then publishes; interrupted, memory can disagree with the
  database and with the published table (a tunnel persisted but not in memory, a lane half
  added), and authorization reads that state. Recovering safely would mean rebuilding it from the
  database and publishing again under the lock, a design change I didn't make: for the auditor and
  the owner. Failing every later caller there is fail-closed.
- Not changed because not reached by this turn's tests and not inspected one by one: `control/mod.rs`
  `sign_in`, `settings_lock`, `history`, `alerts`, `checks`, `outside`; `control/notify.rs`;
  `control/upgrades.rs`; `certs/acme.rs`; `certs/provided.rs`. The mutation tests found no remote
  input that panics under any of them.
- Locks on the traffic path (`listen.rs`, `pool.rs`, `mux.rs`, `certs`) got no added cost.

## Measurements

Data-path changes this turn: SEC-048 (`data/proxy.rs`, private tunnels' branch: the same
`subscribe`, earlier), its sibling and SEC-063 (`data/desktop.rs`), SEC-052 (`agent/forward.rs`,
`agent/serve/`: a tunnel id cloned per static-tunnel stream, a short lock per archive), SEC-062
(`listen.rs`, `data/pool.rs`, `mux.rs`: `unwrap_or_else(into_inner)` in place of `unwrap`).

macOS (Apple silicon) only, release builds: `scripts/bench/build.sh base c1375c6` (the fix list)
and `build.sh new` (`6ae80f9`), `compare.sh base new`, `traffic` suite, alternating, 3 rounds,
**run twice**. (`build.sh` with a revision builds in `/tmp`, outside the directory that pins the
toolchain, so it needs `RUSTUP_TOOLCHAIN=1.99-aarch64-apple-darwin`.) Raw results:
`target/bench/results/traffic-20261122-055919` and `traffic-20261122-060618`.

```text
test                                run 1: base → new             run 2: base → new
small_c16 (req/s)                   49,898 → 50,258  +1% (overlap)   49,950 → 50,205  +1% (overlap)
small_c64 (req/s)                   54,730 → 54,742  +0% (overlap)   54,855 → 55,106  +0% (overlap)
small_c150 (req/s)                  54,656 → 54,301  -1% (overlap)   54,695 → 54,922  +0% (overlap)
small_c400 (req/s)                  54,157 → 53,804  -1% worse       53,991 → 53,996  +0% (overlap)
new_connections_c16 (req/s)         14,743 → 14,810  +0% (overlap)   14,835 → 14,187  -4% (overlap)
download_1 (MB/s)                   2,342 → 2,232    -5% (overlap)   2,347 → 2,352    +0% (overlap)
upload_1gib (ms median)             507.8 → 530.1    +4% (overlap)   519.8 → 503.5    -3% (overlap)
iperf_reverse (Gbit/s)              19.2 → 18.7      -3% (overlap)   18.8 → 18.0      -4% worse
small_during_downloads (ms median)  1.80 → 1.85      +3% (overlap)   1.18 → 2.69   +128% (overlap, ±100%)
small_file_c16 (req/s)              23,798 → 24,068  +1% (overlap)   23,846 → 23,928  +0% (overlap)
listing_c16 (req/s)                 800.7 → 802.3    +0% (overlap)   759.7 → 801.7    +6% better
management_c8 (req/s)               106,714 → 106,053 -1% worse      106,659 → 107,460 +1% better
memory_server_after_all_of_it (MB)  87.5 → 94.2      +8% (overlap)   86.4 → 87.9      +2% (overlap)
memory_agent_after_all_of_it (MB)   42.0 → 41.0      -2% (overlap)   41.1 → 40.9      -1% (overlap)
```

Every other line of both runs is within ±1% with overlapping runs. Outside the noise in one run
and not the other: `small_c400` −1% (run 1), `management_c8` −1% then +1%, `iperf_reverse` −4%
(run 2; raw ports don't pass through any code changed here), `listing_c16` +6% (run 2). None
repeats, so I read them as noise; `small_during_downloads` varies by ±31% to ±100% within a run.
What the suite doesn't cover: its tunnels are public, so `Admitting` and SEC-048's private branch
aren't on its path; no archive download, no desktop. Not measured: static Linux (musl), a shaped
link, private-tunnel requests. So SEC-048 and SEC-052 are **needs-bench** on Linux.

## Gates

On `6ae80f9` (every fix; this report adds no code), macOS:

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo deny check`: advisories, bans, licenses, sources ok.
- `cargo test --locked --workspace --no-fail-fast`: everything passed (core 48, server 287 with 1
  ignored, cli unit 65, e2e 86 with 8 ignored, bench 3) except two `trust` tests, 90 passed and
  10 ignored: `a_hostile_server_cannot_choose_where_the_add_probe_connects` and
  `a_hostile_server_cannot_write_lines_into_the_agents_log` (the same flake TESTS.md reports),
  both at `tests/common/hostile.rs:612`, "`magicpipes add` didn't finish" in 120 s although each
  agent's log shows the `add` answered within 5 s. Both pass alone, and a second run of the whole
  `trust` suite passed: 92 passed, 10 ignored (the six the fix list keeps ignored: SEC-007,
  SEC-009 twice, SEC-013, SEC-014, SEC-055; and four browser tests that need Chrome). SEC-062's
  registry test is the server's one ignored unit test.
- A likely cause of that flake, for T09 (by reading, not proven): both tests' CLIs started their
  detached agents in the same millisecond. On macOS, Rust's `Command` creates a child's pipes and
  marks them close-on-exec in two steps, so a process forked by another test thread in between
  inherits the other test's stdout pipe; its detached agent then keeps that pipe open, and the
  other test's `output()` never sees the end. `platform::detach` could close every descriptor
  above 2 in the child before `exec`.

## Proposals for the owner

1. **SEC-049's port**: send the public HTTPS port (`public.url_port`) and the ports' public host in
   the enrollment answer or the handshake (optional fields, a protocol version), so the agent can
   pin the probe's port and check the TCP probe's host too.
2. **SEC-052's client key**: a server-set header with the client key for the agent's own built-in
   servers would make the per-client share exact behind trusted proxies; apps would see it too.
3. **SEC-062's registry**: rebuild the registry state from the database (and publish) when its
   lock is found poisoned, or accept that a panic there needs a restart.

## Not run

- SEC-053's test on Linux (it returns on macOS), and LR-35's depth on Linux.
- A second uid for SEC-051 (a socket owned or served by another user).
- The browser tests: nothing changed sign-in pages, cookies, redirects or CSPs (SEC-061 changed
  what the provider callback writes, not its responses).
- Static Linux benchmarks and a shaped link.
- Anything on Windows.
