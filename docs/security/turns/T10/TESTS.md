# T10 trust tests

Written by one trust test author on `9d73c12` (the T10 assignment; product code as of `1efb5a7`),
macOS, Rust 1.99. Commands were run from the worktree, plain `target/`. No product code was
changed; every hunk in a product file is inside a `#[cfg(test)]` module.

## Added

| Test | Where | Covers | Result |
|---|---|---|---|
| `one_members_port_tunnel_cannot_hold_every_port_connection` | `crates/magicpipes-cli/tests/trust.rs` | SEC-091, ISO-Q1, A3 | fails: SEC-091 (ignored as the record) |
| `a_sign_in_refused_as_its_provider_goes_changes_nothing` | `crates/magicpipes-server/src/control/oidc.rs` | SEC-092, ASVS 6.8, A4 | fails: SEC-092 (ignored as the record) |
| `a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain` | `crates/magicpipes-server/src/store/settings.rs` | SEC-093, fail closed, A5 | fails: SEC-093 (ignored as the record) |
| `every_session_ended_by_an_io_error_is_logged_as_failed` | `trust.rs` | LR-57, SEC-088, A6 | passes: 100 of 100 logged |

Moved without changing an assertion (A1): `both_directions_full_on_one_tunnel_do_not_end_its_machines_session`
is now in its own test binary, `crates/magicpipes-cli/tests/flood.rs` (run it with
`cargo test -p magicpipes-cli --test flood`). Not ignored. Its helpers `deaf_app` and
`resident_kib` moved from `trust.rs` to `crates/magicpipes-cli/tests/common/flood.rs`, unchanged.

Changed ignore reasons, no assertion changed: `every_buffer_full_holds_no_more_than_the_documented_bound`
(was "SEC candidate T09-2"; now passes, see A2) and `uploads_nobody_reads_hold_no_more_than_the_documented_bound`
now both say "LR-49: a measurement that floods the machine, run alone with --ignored".
A7: the doc comment of `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window`
now names the documented 184 MiB (128 MiB window plus up to 256 KiB for each of 224 streams,
ARCHITECTURE.md), not "128 + 32".

## Candidates

None new. The three tests for open findings fail as their findings say:

- **SEC-091**: with `[ports] max_connections = 8`, Mallory holds 8 echoed connections to her
  `--allow-any` TCP tunnel; Alice's tunnel then echoes nothing and her application sees no new
  connection (`echoed false, her application saw 0 new`). The control (Alice echoes before) passes.
  With `max_connections = 9` (changed for one run only, then put back) the whole test passes, so
  the shared limit is what refuses her.
  `cargo test -p magicpipes-cli --test trust -- --ignored --exact one_members_port_tunnel_cannot_hold_every_port_connection`
- **SEC-092**: a trigger on the database (made through a second connection) deletes the
  provider's row as the sign-in's first write to `users` starts, which is inside the window
  `control/oidc.rs` `sso_session` leaves between its check and `create_session_through`. The
  sign-in is refused (the control) but the account comes out `email_verified true, disabled false`.
  The control through a provider still there signs in, verifies and enables.
  `cargo test -p magicpipes-server --bin magicpipesd -- --ignored a_sign_in_refused_as_its_provider_goes_changes_nothing`
- **SEC-093**: the stored rule is read as `email_domains: ["example.com", "blocked.example"]`.
  One detail the finding leaves out: the table has `CHECK (kind IN ('bootstrap_admin', 'email_domain'))`
  (`store/mod.rs`, migration 4), so a later release can add a kind only by rebuilding the table
  without the CHECK. The test does that rebuild first, as such a release would. Until then the
  row cannot be written at all, which makes SEC-093 less likely, not wrong.
  `cargo test -p magicpipes-server --bin magicpipesd -- --ignored a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain`

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| LR-61 (A1) | **Confirmed, and fixed in the tests.** The flood takes the machine's network buffers: other loopback senders fail with ENOBUFS while it runs | Below |
| LR-59 (A2) | **The stand-in agent now waits as the real one does; the test passes**: 112, 103 and 111 MiB of growth in three runs alone, against the documented 184 | Below |
| LR-57 (A6) | **Not seen**: 100 sessions ended by a reset, `agent connection failed` logged 100 times. The race read in `gateway.rs` was not hit in this run on macOS. That does not prove it can't happen | `every_session_ended_by_an_io_error_is_logged_as_failed`; the last line logged: `error="decode error: i/o error: Connection reset by peer (os error 54)"` |

### LR-61

A stand-in for "a test in the middle of a large download": a small Python server on
127.0.0.1 that sends a 64 MiB file with `sendall` and logs each send error with its errno. Beside it,
a `curl` loop downloaded the file again and again. The Python server and the scripts live in the
session's scratchpad, not in the repository.

| Run beside the download loop | Downloads complete | Cut short | ENOBUFS at the sender |
|---|---|---|---|
| Nothing (60 s, `python -m http.server`) | 1,951 | 0 | — |
| The flood test, 3 times (`http.server`) | 663 | 35, in three bursts, one per flood run | (not logged by `http.server`) |
| The flood test, once (logging server) | 516 | 12 | **12, all `ENOBUFS [Errno 55] No buffer space available`** |
| `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` | 741 | 0 | 0 |
| `an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held` | 449 | 0 | 0 |
| `one_agents_flood_of_registrations_leaves_others_their_pings_and_pages` | 779 | 0 | 0 |
| `an_applications_response_head_too_large_is_an_upstream_error` | 415 | 0 | 0 |
| All of `trust` except the flood test | 5,461 | 0 | 0 |
| All of `e2e` | 2,313 | 0 | 0 |

`curl` said `(18) transfer closed with N bytes remaining to read`. This is how
`magicpipes --upgrade` failed against `FakeRelease` ("error reading a body from connection"). The
flood test is the only test in the default suite that shows this. The two LR-49 measurements
(`--ignored`) flood the machine too, and stay ignored.

The fix keeps the test in the default suite, not ignored: it is now the only test in its own
binary, `tests/flood.rs`. `cargo test` runs test binaries one after another, so nothing else from
this suite runs beside it. (`cargo nextest` or another runner that runs binaries in parallel would
break this. The workspace doesn't use one.) The file's header says why it is there. After the move:
five full runs, all clean (below).

### LR-59

`HostileAgent::connect` now does what `magicpipes-cli/src/https.rs` does: `set_nodelay`, and
`magicpipes_core::mux::Patient` (public) around the TCP stream, below TLS. The gateway upgrade
moved into a shared `upgrade` function in `common/hostile.rs`, which `reset_session` (LR-57) also uses.
It does not set the real agent's `SEND_QUEUE` (`platform::limit_send_queue` is in the binary,
not reachable from tests; it limits the agent's kernel queue, not the server's memory).

`cargo test -p magicpipes-cli --test trust -- --ignored --exact every_buffer_full_holds_no_more_than_the_documented_bound --nocapture`,
three times, alone:

| Run | Server RSS before → after | Growth | Eve uploaded / application wrote | Streams |
|---|---|---|---|---|
| 1 | 53 → 165 MiB | 112 MiB | 593 / 632 MiB | 225 |
| 2 | 53 → 157 MiB | 103 MiB | 620 / 629 MiB | 225 |
| 3 | 53 → 164 MiB | 111 MiB | 540 / 556 MiB | 225 |

All within 184 MiB, macOS only. The test stays ignored as a measurement that floods the machine.
The bound was not changed.

## Five full runs (A8)

`cargo test --locked --workspace --no-fail-fast`, five times on `b3e94b1`. **All five passed,
with no failure in any run.** Each run: server unit 333 passed / 4 ignored (the two from before
and SEC-092's and SEC-093's), `trust` 110 / 17, `flood` 1 / 0, `e2e` 87 / 8, CLI unit 67, core 54,
bench 1 and 2. `cargo clippy --locked --workspace --all-targets -- -D warnings` is clean.
`trust` went from 110 / 16 to 110 / 17: the flood test moved out (−1 passing), LR-57's test came in
(+1 passing), and SEC-091's came in ignored (+1 ignored). Ignored tests run alone:
SEC-091, SEC-092, SEC-093 fail as above, and `every_buffer_full_…` passes as above. The other
ignored tests were not rerun this turn.

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| The exact LR-61 failure (`magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` beside the flood) | Not repeated in pairs. The download-loop stand-in shows the cause directly, and five full runs after the move are clean | Many paired runs of the two tests on `1efb5a7` |
| LR-59 on Linux | Lima not used this turn | The LR-49 tests in the VM with a musl build |
| LR-57's race, made to happen | A reset is read by the mux before the gateway reaches `failure()` every time here. Forcing the other order needs a hook in `gateway.rs` or `mux.rs`, which is product code | A unit test beside `mux::spawn` that drives the inbound channel's end and the failure in the other order |

## Harness added

- `crates/magicpipes-cli/tests/flood.rs`: a test binary for tests that use up the machine's
  network buffers. One test in it.
- `crates/magicpipes-cli/tests/common/flood.rs`: `deaf_app` and `resident_kib` (moved from `trust.rs`).
- `crates/magicpipes-cli/tests/common/hostile.rs`: the stand-in agent's socket is `Patient`, with
  nodelay. Adds `upgrade` (shared) and `reset_session` (ends a session with a TCP reset).
- `trust.rs`: `echoed_port_connection`.
