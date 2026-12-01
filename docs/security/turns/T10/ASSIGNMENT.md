# T10 assignment: closure, kept small

The last turn. After it the auditor runs the final gates and writes `FINAL-REPORT.md`, whatever
is open. So this turn does only what makes the end state reliable and honest: a test suite that
passes every time, and tests for the three findings T09's review left without one.

- **Base commit**: `1efb5a7` (the T09 verdict).
- **Scope**: `crates/magicpipes-cli/tests/` (`trust.rs`, `common/`), `#[cfg(test)]` modules in
  `magicpipes-server` (`data/ports.rs`, `control/oidc.rs`, `store/settings.rs`), and for the
  fixer `control/oidc.rs`, `store/settings.rs`, `gateway.rs`.
- **Read first**: `docs/security/LEDGER.md` ("Now"; leads LR-57, LR-59, LR-61),
  `turns/T09/VERDICT.md`, and `findings/SEC-091-*.md`, `SEC-092-*.md`, `SEC-093-*.md`.

## Part A (test author)

1. **The suite must pass every time (lead LR-61).** One of the auditor's three full runs on
   `171f677` failed: `trust` `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says`,
   in its control, got "error reading a body from connection" from the test's own release server
   (`common::FakeRelease`). The suspect is `both_directions_full_on_one_tunnel_do_not_end_its_machines_session`,
   which T09's fix un-ignored: it floods loopback until this Mac's kernel runs short of network
   buffers, and whatever runs beside it then may get ENOBUFS on a socket that has no retry.
   Find out whether that is so (the flood beside a test that is in the middle of a large
   download, repeated). Then make the suite reliable **without changing what any test
   asserts**: a flood that takes the whole machine's buffers must not run beside other tests.
   If the way to do that is to ignore it again with a reason that says "passes; run alone",
   do that and say so: the auditor runs it alone in the gates. Do the same for any other test
   that is a machine-wide flood.
2. **The stand-in agent's retry (lead LR-59).** `every_buffer_full_holds_no_more_than_the_documented_bound`
   still fails because `HostileAgent`'s stream ends on ENOBUFS where the real agent now waits
   (`magicpipes_core::mux::Patient`, if it is public; otherwise say what is missing). Give the
   stand-in agent the same patience, run the test alone three times and report the server's
   growth against the documented 184 MiB. Don't change the bound; report.
3. **SEC-091** (Medium, no test): the reviewer's test (`findings/SEC-091-*.md`): `[ports]
   max_connections = 8`, Eve's TCP tunnel whose application never closes holds 8 connections,
   Ann's TCP tunnel must still accept one. Expected to fail; it stays ignored as the record,
   the fix is the owner's.
4. **SEC-092** (Low, no test): a sign-in refused because its provider was removed between the
   first check and the session's transaction changes nothing: `email_verified` and `disabled`
   as before. Expected to fail.
5. **SEC-093** (Info, no test): a stored sign-in rule of an unknown kind is not read as an
   allowed domain. Expected to fail.
6. **Lead LR-57**, if it is cheap: a session ended by an I/O error 100 times; count the
   server's `agent connection failed` warnings. Expected: 100.
7. The doc comment of `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window`
   says "128 + 32 MiB" beside a bound of 184: correct the comment.
8. When all that is in: the whole workspace suite **five times**, and every test that failed
   even once, with its output.

## Part C (reviewer)

This turn's fixes only, and one question about the whole: with everything the audit changed in
place, is there anything in `git diff 2c5803b..HEAD` (product paths) that the T09 review flagged
as a concern and that this turn's tests now show to be wrong? Nothing else: the audit ends here.

## For every part

- **Out of scope**: anything on Windows; pushing, tagging, release keys, registries, CI
  secrets; any request to a host other than this computer.
- **Owner approvals in force**: SEC-013's edge rule (built in T09). Nothing else. Not to be
  built: every item in the ledger's "For the owner" (SEC-091's share per client is one of
  them), any new dependency, wire or schema change, or change to CI workflows.
- **Data-path fixes** are measured with `scripts/bench` or reported `needs-bench`. Nothing on
  this turn's fix list should touch the data path.
- **Gates when this turn began** (auditor, on `171f677`): clippy, `cargo deny check` and the
  six ignored `browser_` e2e tests pass. `cargo test --locked --workspace` passes in two of
  three full runs (server unit 333 / 2 ignored, `trust` 110 / 16, `e2e` 87 / 8, CLI 67, core
  54); one run failed as item 1 says. Ignored tests that fail and stay ignored: `trust`
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014),
  `a_private_name_stays_private_through_remove_and_add` (SEC-007),
  `a_password_reset_ends_what_an_intruder_added` and
  `a_password_reset_ends_an_ssh_key_an_intruder_added` (SEC-009),
  `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` (SEC-055),
  `the_add_probe_connects_only_at_the_servers_own_port` (SEC-049),
  `one_member_cannot_take_every_public_port_with_several_machines` (SEC-080),
  `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` (SEC-081),
  `a_kept_tcp_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again` (SEC-090),
  `every_buffer_full_holds_no_more_than_the_documented_bound` (item 2); server unit
  `a_panic_under_the_registry_lock_does_not_stop_every_registration` (SEC-062),
  `an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` (SEC-067).

## Fix list

Added by the auditor at triage, on `fb5f342`. Both tests were reproduced failing by the auditor
on that commit. One commit per finding. Nothing here touches the data path.

| # | Finding | Severity | Test | Notes |
|---|---|---|---|---|
| 1 | SEC-092 | Low | `control/oidc.rs` `a_sign_in_refused_as_its_provider_goes_changes_nothing` | A sign-in that is refused changes nothing: the email's verification and the account's re-enabling happen inside the session's transaction, or are undone with it. Correct the comment near `control/oidc.rs:218` if it still says what the code doesn't do |
| 2 | SEC-093 | Info | `store/settings.rs` `a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain` | An unknown kind is skipped and logged (CLAUDE.md "Fail closed"). Look for the same shape in the other stores that read a kind or a role from the database |

Not on the list: SEC-091 (Medium): its test `one_members_port_tunnel_cannot_hold_every_port_connection`
fails and stays ignored as the record; a share per client and per machine of `[ports]
max_connections` is a new documented number, which is the owner's. Lead LR-57 (the warning
missed by a race) was not hit in 100 tries and stays a lead.
