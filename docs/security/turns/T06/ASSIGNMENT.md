# T06 assignment: W6 shared resources and failure

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `2b0d08d` (`Security audit T05: verdict`; the reviewer diffs from here).
- **Scope** (under `crates/magicpipes-server/src/` unless a crate is named): `listen.rs`,
  `data/pool.rs`, `data/ports.rs`, `control/sessions.rs`, `control/registry.rs`, `certs/dns.rs`,
  `gateway.rs`, every limiter and bounded table (`control/device.rs`, `control/email.rs`, the
  sign-in limiters, `data` `use_code`); `crates/magicpipes-core/src/mux.rs`; every parser of
  remote bytes: `crates/magicpipes-core/src/` `proto.rs`, `cidr.rs`, `url.rs`, `names.rs`,
  the server's `proxy_header.rs`, `forwarded.rs`, `certs/dns.rs`, `data/desktop.rs`, and
  `crates/magicpipes-cli/src/agent/kube.rs`. For the open findings also `data/proxy.rs`,
  `crates/magicpipes-cli/src/` `agent/probe.rs`, `agent/ops.rs`, `ipc.rs`, `platform.rs`,
  `upgrading.rs`, `agent/serve/archive.rs`, `agent/shell/`, `agent/upgrades.rs`,
  `agent/takeover.rs`, `main.rs`, and the server's `control/oidc.rs`.
- **Attackers and entry points**:
  - T1 Eve from one address, from many addresses, and from many IPv6 /64s (the harness has
    loopback: 127.0.0.0/8 and what `::1` allows; say what can't be shown with it), against every
    listener: tunnels, the management host, public ports (TCP and UDP), the SSH gateway, the
    DNS responder, the agent gateway.
  - T3 Carol, authorized on `wiki`, flooding it (scenario S10).
  - T2 Mallory with her own machines: `HostileAgent` (`tests/common/hostile.rs`) with the most
    connections, the largest windows, slow reads, registration churn and RPC floods.
  - A silent or slow peer of each kind: client, agent, application (`EvilApp`), provider
    (`FakeOidc`), mail server (`FakeSmtp`), webhook receiver, DNS client, a stuck database.
  - T5 a hostile server flooding an agent (`HostileServer`), for the agent's memory.
- **Invariants to test**: ISO-Q1 (one client address can't hold every connection or stream of
  a listener, a tunnel or an agent; the management host's places are counted apart; above each
  limit, not just below; behind a trusted proxy and not), ISO-Q2 (a tunnel's traffic can't keep
  control traffic or a sibling tunnel's share from getting through: saturate one tunnel's
  streams, then RPCs, pings, checks and a sibling tunnel on the same agent still answer),
  ISO-Q3 (one agent can't use up what agents share: tunnels, ports, certificates, ACME orders,
  RPC and publish rate, receive-window memory, connections), ISO-Q4 (one user or client can't
  use up shared sign-in resources or reset others' limits by filling a table: every bounded
  table, what eviction does to a throttled attacker and to an innocent user), ISO-Q5 (a slow or
  silent peer holds only its own place: with each stalled peer, everything else is measured
  meanwhile), ISO-Q6 (input from the network never panics, and what one panic would take down
  is known: mutate every parser of remote bytes in the scope with a generator written in the
  tests, seeded and reproducible, on the pinned toolchain and without a new dependency; and a
  deliberate panic under each shared `std` lock that remote input can reach, in a test build,
  to show what stops afterwards). Scenario S10.
- **Leads to settle**: L28 to L34 (AUDIT-PLAN.md "W6"); LR-15 (about 50 addresses use up the
  500 messages an hour); LR-17 (with the client table kept full, a blocked overflow bucket is a
  5-minute password lock-out); LR-21 (a device login approved twice at once); LR-23 (a settings
  reload that fails after a provider is removed leaves it usable in memory); LR-31 (a sign-in
  finishing after its provider was removed still consumes an invitation or makes an account);
  LR-32 (a shell tunnel's kept connection after the tunnel is added again); LR-33 (the write
  key is 190.5 bits); LR-34 (a writable terminal session queues up to 256 MiB of input); LR-35
  (archive recursion has no depth limit); LR-36 (the TLS `AccessDenied` alert that fails
  `a_connection_joins_only_its_own_agents_runs` under load: find which limit answers, and
  whether it is a test's fault or a client address being refused where it shouldn't be); T04's
  leftovers: the gateway's limit of authenticated connections per client, and the RDP framing
  parser (with L33).
- **Open findings without a test** (files in `docs/security/findings/`). Write these first; each
  file's "How to see it" says what the test does:
  - SEC-048: a revocation published between the admission and the response head.
  - SEC-049: `Register` answered with a `public_url` on another host and port, and with
    `authority_ca` set.
  - SEC-051, the Unix half: what one uid can show (a size limit on an IPC answer; a socket at
    `MAGICPIPES_SOCKET` served by something that isn't the agent; `--upgrade` told another path).
  - SEC-052: eight stalled archive requests from one client, then another client's.
  - SEC-053: on Linux only (skipped elsewhere; say so): a writable terminal reads
    `/proc/$PPID/environ`.
  - SEC-054: an upgrade asked for again after every rollback.
  - SEC-041's last string: `magicpipes status` with an `agent_id` holding escape sequences
    (stored at `login` from the server's answer).
  - EXC-10's `--local-https` edge: a changed local certificate is refused and reported (should
    pass).
  - SEC-023 has its test (`control/device.rs`
    `a_waiting_login_outlasts_clients_with_many_addresses`); it goes on this turn's fix list.
- **ASVS chapters to assess** (reviewer, from the 5.0.0 text): V2 (validation and business
  logic: 2.4 anti-automation and limits), V15 (15.2 resources, 15.4 safe concurrency), V16
  (logging: what a flood does to the logs and the audit trail, 16.4) at Level 2. Top 10:2025
  A06 (insecure design, for limits) and A10 (mishandling of exceptional conditions). API
  Security 2023 API4 (unrestricted resource consumption). Proactive Controls C3.
- **Exception candidates to check**: EXC-18 (four client addresses can hold one agent
  connection's 224 data streams, and 14 all four connections'), EXC-22 (each agent connection
  may buffer up to 128 MiB on the server, 512 MiB at the default four): are the numbers right,
  what does one member reach with the machines they may enroll, and is it documented.
- **Out of scope this turn**: configuration and logging content (T07), dependencies (T07),
  anything on Windows, load beyond what shows a limit (no benchmark-sized floods: a test sends
  just over each limit).
- **Owner approvals in force**: none. Not decided by the owner, so not to be built: a rule
  about who may take a released name, an edge rule for cross-origin requests between tunnels,
  what a password reset removes, a required second factor, what an API token's `connect`
  connection follows, binding a GitHub rule when it is made, new limits that change documented
  numbers (propose them instead).
- **Data-path fixes** (`data/`, `listen.rs`, `mux.rs`, `agent/forward.rs`, `agent/serve/`) are
  measured with `scripts/bench` (alternating builds; re-run before calling a difference noise)
  or reported `needs-bench`. The agent stays small: a fix in the agent says what it does to
  memory. A new limit must match what can be in flight (`CLAUDE.md` "Performance rules").
- **Gates when this turn began** (auditor, on `bbbe17e`, the same code as the base): clippy,
  `cargo test --locked --workspace` (`trust` 81 passed), `cargo deny check` and the six ignored
  `browser_` e2e tests pass. Ignored tests that fail as expected: `trust`
  `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013),
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014),
  `a_private_name_stays_private_through_remove_and_add` (SEC-007),
  `a_password_reset_ends_what_an_intruder_added` and
  `a_password_reset_ends_an_ssh_key_an_intruder_added` (SEC-009): they stay ignored.
  `control/device.rs` `a_waiting_login_outlasts_clients_with_many_addresses` (SEC-023) is
  this turn's to fix.
- **The trust suite takes three minutes.** Keep new tests short: a limit is shown by going one
  over it, a timeout by a test configuration that shortens it where the configuration allows.

## Fix list

Auditor, 2026-11-22, after reproducing every ignored test on `dfd24f0` (`trust -- --ignored
--test-threads 1`: 14 fail as the table and the owner's list say; server unit `-- --ignored`: 10
fail; `cargo deny check` passes). Highest severity first. Each test is `#[ignore]`d with its
finding's or candidate's id; a fix removes that line and changes nothing else in the test.

| # | Finding | Severity | Test | Notes for the fixer |
|---|---|---|---|---|
| 1 | SEC-051 (Unix half) | Low | `trust` `the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket`, `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` | Also: before sending anything the CLI checks the peer is its own user (`peer_cred`) through `platform.rs`; say what you could test of that with one uid. Leave the Windows half (no way to compile or test it here): don't write Windows code blind beyond what keeps it compiling. README: `MAGICPIPES_SOCKET`'s directory must be the user's own |
| 2 | SEC-049 | Low | `trust` `a_hostile_server_cannot_choose_where_the_add_probe_connects` | An architecture rule (`CLAUDE.md`, the server names a tunnel, never an address). Custom hostnames the user asked for and a server CA (`authority_ca`) must keep working: e2e covers them |
| 3 | SEC-048 | Low | `trust` `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` | Data path, private tunnels only: one table check on the first frame, or the receiver taken before admission. Measure as SEC-035 was |
| 4 | SEC-052 | Low | `trust` `one_visitor_cannot_hold_every_archive_download_of_an_agent` | A share per client address and per tunnel; no table that grows with clients (the agent stays small: say what it does to memory). Documented numbers in the README change only if you say so in FIXES.md |
| 5 | SEC-054 | Low | `trust` `an_upgrade_rolled_back_is_not_asked_for_again_at_once` | A back-off after a rollback, reset by a successful upgrade or the user's own `--upgrade` |
| 6 | SEC-057 | Low | `mgmt/mod.rs` `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket` | As the account limiter does (slowed, not refused). The attacker's own entries stay blocked: SEC-022's tests must keep passing |
| 7 | SEC-058 | Low | `control/email.rs` `a_few_addresses_cannot_use_up_the_servers_mail` | Shares within the documented 500 an hour; README and the example configuration say what they are |
| 8 | SEC-060 | Low | `control/tests.rs` `a_removed_provider_is_not_left_on_offer_when_the_settings_reload_fails` | |
| 9 | SEC-023 | Low | `control/device.rs` `a_waiting_login_outlasts_clients_with_many_addresses` | From T03. If the table can't both stay bounded and keep a waiting login, say which and why, and propose an exception instead of fixing |
| 10 | SEC-041 (last string) | Low | `trust` `magicpipes_status_shows_no_terminal_controls_from_a_stored_agent_id` | Also refuse or escape the id when `login` stores it |
| 11 | SEC-053 | Info | `trust` `a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent` (Linux only: it can't be run here) | If the variables can be removed from the agent's own environment safely (before any thread starts; note the 2024 edition's rules for `remove_var`), do it; otherwise correct the README and say so. Either way FIXES.md says the test was not run |
| 12 | SEC-061 | Info | `control/oidc.rs` `a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind` | |
| 13 | SEC-059 | Info | `control/device.rs` `a_login_approved_twice_at_once_makes_one_enrollment` | |
| 14 | SEC-063 | Info | `data/desktop.rs` `a_request_split_anywhere_reads_as_the_whole_request` | Within `MAX_REQUEST` and the existing timeout |
| 15 | SEC-056 | Info | `trust` `a_writable_terminals_key_has_at_least_192_bits` | Existing links keep working |
| 16 | SEC-062 | Info | `mgmt/mod.rs` `a_panic_under_the_client_limiters_lock_does_not_stop_every_check`, `control/device.rs` `a_panic_under_the_device_logins_lock_does_not_stop_every_login`, `control/tests.rs` `a_panic_under_the_registry_lock_does_not_stop_every_registration` | Last, and with care: recover only where the data is usable after an interrupted update; for the registry say why it is (or leave that test ignored with the reason, and the auditor decides). List in FIXES.md every lock you changed and every one you left, with the reason. Locks on the traffic path: no added cost |

Not on the list (their tests stay ignored): SEC-055 (`a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share`:
excepted under EXC-18, the owner's), SEC-007's name half, SEC-009 (two tests), SEC-013, SEC-014.
SEC-050 and SEC-051's Windows half are deferred to the owner.

If the list is too long for one pass, do it in this order and report what is left; a finding
left open goes to T07.
