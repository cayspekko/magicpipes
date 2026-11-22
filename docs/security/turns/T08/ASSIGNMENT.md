# T08 assignment: two High findings and a failing gate first, then W8 zero-trust parity and policy

W8 is design work whose output is decisions and proposals (AUDIT-PLAN.md "W8"). Before it, this
turn has code to deal with: T07 ended with two High findings open and the workspace test gate
failing. **Order of work for the test author: part A, then part B.** T09 is the last turn with
a test author, so say in TESTS.md what was not reached.

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `8ad36ce` (`Security audit T07: verdict`; the reviewer diffs from here).

## Part A (test author): tests to correct, and tests for what T07's review found

**Tests that are wrong.** The auditor asks for these changes; make them and nothing else in
those tests, and say in TESTS.md exactly what changed:

- `crates/magicpipes-server/src/control/tests.rs`
  `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log`
  (SEC-066): the line that asserts "only the machine's rows are left" (about line 1641) asserts
  the flaw. Remove it. The test should then pass; remove its `#[ignore]`.
- `crates/magicpipes-server/src/data/ssh.rs`
  `a_burst_of_reports_while_the_control_threads_are_busy_loses_no_audit_entry` (SEC-070): "no
  entry is lost" can't hold without the data plane waiting. Assert instead that every report is
  either written or counted in an `audit.dropped` entry (written + counted = sent). It should
  then pass; remove its `#[ignore]`.
- `crates/magicpipes-server/src/data/ssh.rs`
  `reports_that_dont_fit_are_counted_and_the_count_written_down` (the fixer's, T07): it fails in
  every full run of the server's unit tests and passes alone (the interval's first tick fires
  at once, so the count can be written before the queued reports; the loop stops there).
  **This is what makes `cargo test --locked --workspace` fail.** Make the test wait for all it
  expects, whatever the order. If the product's timer should also change, that is the fixer's.
- `crates/magicpipes-cli/tests/trust.rs` `pooled_connections_carry_only_their_own_tunnels_requests`:
  it failed again with a TLS `AccessDenied` alert in the auditor's full run (lead LR-16: it asks
  before its tunnels' certificates are issued). Make it wait for them, as
  `a_connection_joins_only_its_own_agents_runs` does since T06. Look for the same race in other
  trust tests that request right after registering.
- `crates/magicpipes-server/src/listen.rs`
  `connections_that_never_finish_their_handshake_leave_the_site_its_places` (SEC-064): it passes
  although the finding isn't fixed, because its control connection closes before the flood.
  Add what T07's review describes (T07-R-1): one connection to a tunnel that completes its
  handshake, gets an answer, and is **kept open** across the four silent connections. It must
  then fail on today's code; mark it ignored with SEC-064's id.

**New tests** (files in `docs/security/findings/`; each one's "How to see it" says what the
test does):

- SEC-077 (High): two clients each keeping two connections that have asked once and been
  answered, on the management site at `max_connections = 4`, `max_per_client = 2`; a third
  client's request must be answered. And the same on the tunnels' side.
- SEC-072's rest: a third listener that accepts and never writes; the delivery's text must read
  like the other two.
- SEC-074's rest: a device login's machine name with U+202E and U+2028 (the approval page and
  the audit detail); `control/sso.rs:150`'s log line with a mail server's reply holding a line
  break.
- SEC-070's rest (T07-R-5): `audit.dropped` is written as `anonymous`, the actor an
  unauthenticated client inflates most, so it is among the first pruned: after it, 100,001
  `login.failed` rows as `anonymous`, then `prune()`; the entry must remain.
- Lead LR-44: a configuration file with a syntax error on a line that holds a secret written
  inline (`client_secret = "…`, a password): does the start-up message quote the secret?

## Part B (test author): what two turns did not reach

ISO-Q3 and ISO-Q5 are still `unknown` in `ISOLATION.md` for want of these. Each needs its
control and a number in TESTS.md:

- Lead LR-40 (EXC-22): a `HostileAgent` with one connection, streams to a client that never
  reads, the agent sending as fast as the window allows: the server process's memory before and
  after (resident size from `ps`), and whether the 128 MiB window fills. One connection only.
- Lead LR-41: one agent's flood of register and unregister calls (4 connections × 256 in
  flight) while another agent's ping and a management page are timed.
- What one agent can use up of what agents share: ports (`max_ports_per_agent`), tunnels
  (`max_tunnels_per_agent`), certificates and ACME orders (`certs/`: read what bounds orders per
  agent and per hour, and test it against the test authority the harness uses).
- ISO-Q5: an identity provider that never answers (`FakeOidc` held open) while another person
  signs in with a password and a tunnel request is timed.
- ISO-Q1: the SSH gateway's authenticated connections per client; many IPv6 /64s through a
  trusted proxy's header against one listener.
- Leads LR-32 (a shell tunnel's kept connection after the tunnel is added again: does an
  upgrade on it reach the old terminal?) and LR-34 (a writable terminal session's queued input
  with a program that never reads: the agent's memory).

## Part C (reviewer, with the fixes): W8 zero-trust parity and policy

- **Scope**: the whole product against NIST SP 800-207's tenets and what Zscaler Private
  Access, Cloudflare Access and ngrok publish today. AUDIT-PLAN.md "Zero-trust parity" has the
  table, written from memory: **check each vendor claim against its current public
  documentation** (fetching public documentation and the OWASP standards' text is allowed: it
  is not a request to a MagicPipes server; nothing about this project goes into a query). For
  each row say: what the others document (with the page), what MagicPipes does today (with the
  test or code that shows it, from this audit's turns), and whether it holds, is a gap worth
  closing, or is an exception. Put this in REVIEW.md under "## Parity": the auditor builds
  `turns/T08/PARITY.md` from it.
- **Also for the reviewer**: lead LR-46 (T07's ASVS table for V13, V14 and V16 was at section
  level: check it against the 5.0.0 text, requirement by requirement, at Level 2); ASVS V8 and
  V15 as a whole now that every turn has reported; Top 10:2025 A06 (insecure design); OWASP SAMM
  Design (Threat Assessment, Security Requirements) and Proactive Controls C4 (security from the
  start): does `docs/ARCHITECTURE.md` state a threat model, and is `docs/security/` enough of
  one; exception candidates EXC-02 (the server ends TLS and its operator can read traffic),
  EXC-15 (no device posture), EXC-23 (credentials as wide as their user), EXC-24 (ASVS Level 2
  requirements not met with no attack traced: list them from every turn's REVIEW.md), and
  EXC-11 (Windows, which could not be tested: what would an honest entry say).
- **Invariants**: ISO-B3, ISO-R5, ISO-I8 (state where each stands and what decision is the
  owner's), and those still `unknown`: ISO-Q3, ISO-Q5 (part B).

## For every part

- **Out of scope**: anything on Windows; pushing, tagging, release keys, registries, CI
  secrets; benchmark-sized floods.
- **Owner approvals in force**: none. Not decided by the owner, so not to be built: every item
  in the ledger's "For the owner", and any new dependency, wire or schema change, or change to
  CI workflows. **One exception to "propose, don't change documented numbers"**: SEC-064 and
  SEC-077 are High and must be fixed. If closing SEC-077 needs a documented number to change
  (the management host's share per client, an idle time-out), build the smallest such change,
  say exactly what changed and why nothing smaller works, and it goes to the owner to confirm.
- **Data-path fixes** (`data/`, `listen.rs`, `mux.rs`, `agent/forward.rs`, `agent/serve/`) are
  measured with `scripts/bench` (alternating builds; re-run before calling a difference noise)
  or reported `needs-bench`. The accept path was last measured 4% slower for new connections
  (T07, not rerun): measure it against the T07 base (`7e14be2`) as well as this turn's.
- **Gates when this turn began** (auditor, on `c3310ae`, the same code as the base): clippy,
  `cargo deny check` and the six ignored `browser_` e2e tests pass. **`cargo test --locked
  --workspace` fails** on the two tests named in part A. Ignored tests that fail and stay
  ignored: `trust` `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013),
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014),
  `a_private_name_stays_private_through_remove_and_add` (SEC-007),
  `a_password_reset_ends_what_an_intruder_added` and
  `a_password_reset_ends_an_ssh_key_an_intruder_added` (SEC-009),
  `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` (SEC-055, EXC-18),
  `the_add_probe_connects_only_at_the_servers_own_port` (SEC-049, the owner's wire change);
  server unit `a_panic_under_the_registry_lock_does_not_stop_every_registration` (SEC-062, the
  owner's), `an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` (SEC-067, EXC-26).

## Fix list

Auditor, 2026-11-22, after reproducing every ignored test on `a8255a0` (server unit `-- --ignored`:
9 fail as the table and the owner's list say; `trust -- --ignored`: the three new candidates
and the owner's fail; the whole server unit suite passes, so the workspace test gate's failing
test of T07 is corrected). Highest severity first. Each test is `#[ignore]`d with its finding's
or candidate's id; a fix removes that line and changes nothing else in the test.

| # | Finding | Severity | Test | Notes for the fixer |
|---|---|---|---|---|
| 1 | SEC-064 | High | `listen.rs` `connections_that_never_finish_their_handshake_leave_the_site_its_places` | T07's fix (`9320450`) left the setting-up entry of every established connection in the waiting list (`listen.rs:368`, shadowed at `:384`): read `turns/T07/REVIEW.md`, T07-R-1. The accept path of every connection: measure against `7e14be2` (before T07's change) as well as this turn's base |
| 2 | SEC-077 | High | `listen.rs` `a_few_clients_that_asked_once_cannot_hold_every_place` (the management site and the tunnels' side) | A connection that isn't in the middle of a request gives way when places run short, the one idle longest first; a request in flight on the management host can't hold a place without end (head, body, answer). If a documented number has to change, build the smallest change, say exactly what and why nothing smaller works: it goes to the owner. `a_connection_that_has_asked_keeps_its_place` (T07's fixer's) pins what this finding removes: it is a fixer's unit test, so change it with the fix and say so. Say what an attacker can still do, with numbers at the defaults |
| 3 | SEC-082 | Medium | `trust` `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` | Find where the memory above the window sits (a heap profile needs no new dependency in the product: a development tool run outside the build, or counting buffers by reading). Bring it within the documented 128 MiB if that costs no throughput (measure). If it can't be, leave the test ignored, and give in FIXES.md the true bound per stream, per connection, per machine and per member, and correct README, `magicpipesd.example.toml` and ARCHITECTURE.md to it: the auditor has the test's number changed in T09 |
| 4 | SEC-081 | Low | `trust` `a_provider_that_never_answers_holds_up_no_other_providers_sign_in` | Places per provider within the 16 |
| 5 | SEC-079 | Low | `config.rs` `a_config_error_does_not_quote_a_secret_written_inline` | File, line, column and the message; no source text. Other places that print a parse error with its source (the agent's `config.json`, `tunnels.json`, `MAGICPIPES_TUNNELS`) |
| 6 | SEC-070 (rest) | Info | `control/tests.rs` `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins` | An actor of the server's own for what the server writes about itself. The timer's first tick (`interval_at`) if you judge it right; the test no longer depends on it |
| 7 | SEC-072 (rest) | Info | `control/notify.rs` `a_failed_webhook_does_not_tell_a_silent_port_from_a_closed_or_open_one` | One text for every delivery that got no answer, a time-out included |
| 8 | SEC-074 (rest) | Info | `control/device.rs` `a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around`, `control/sso.rs` `a_mail_servers_reply_cannot_write_a_line_of_the_log` | Look once more for the same two shapes elsewhere: a name from a client cleaned only of control characters; a `%` log field holding a remote peer's text |
| 9 | SEC-076 (rest) | Info | none (documentation) | The NetworkPolicy example's egress rule for port 443 names where it may go (the server's address), not everywhere |

Not on the list: SEC-080 (a limit per member: the owner's), SEC-075, SEC-067 (EXC-26), SEC-055
(EXC-18), SEC-062's registry lock, SEC-049's port, SEC-007's name half, SEC-009, SEC-013,
SEC-014, SEC-050 and SEC-051's Windows half.

The gates must pass when you finish: `cargo test --locked --workspace` failed on T07's head
because of a test added with a fix. Run the whole workspace suite at the end, more than once.
