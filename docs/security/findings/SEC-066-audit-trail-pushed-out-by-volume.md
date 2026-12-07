# SEC-066 A member's machine can push every earlier entry out of the audit log

- **Severity**: Medium (one tenant destroys the record of what others, or an intruder using an account, did)
- **Status**: verified (T08): its own test, corrected by T08's test author, passes. The rest (no rate on a machine's registrations) is fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`): the owner decided on 2026-12-03 to add a cap per minute (ledger "Decided after the final report", 9), see "After the audit"
- **Found**: T06, by the reviewer (candidate T06-R-4; with lead L29); the auditor read the lines
- **Breaks**: ASVS 16.4.2 (logs protected from modification), 16.4.3 · ISO-Q3 · CWE-779, CWE-400
- **Attacker**: T2 Mallory with one enrolled machine: registration churn is not rate-limited (about 600 audit rows a second on one connection). T1 Eve with about 10,000 addresses through failed passwords, more slowly
- **Where**: `crates/magicpipes-server/src/store/users.rs:26` (`MAX_AUDIT_ROWS` 100,000) and `:656` (`prune` keeps the newest 100,000 whatever they are); `control/registry.rs:375`, `:518`, `:280`, `:253` (one row per `tunnel.create`, `tunnel.remove`, `tunnel.change`, `tunnel.allow_kept`); the hourly prune at `control/mod.rs:416`

## What happens

About 50,000 register and unregister cycles take minutes; at the next hourly prune every earlier entry is gone: administrators' actions, sign-ins, `tunnel.sign_in`, `ssh.connect`. Between prunes the table grows without a bound but time.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd one_machines_registrations_cannot_push -- --ignored
```

Reproduced by the auditor on `b8199ab`. As first written: No test yet. A server unit test with a test-sized limit: write one administrator's entry, run the limit's worth of register and unregister calls for one agent, call `prune()`, and expect the administrator's entry to remain.

## What it should do

What one actor writes can't push out what others wrote: each actor (a machine, an anonymous source) is pruned within a share of its own before anyone else's rows are touched, and a machine's registrations are rate-limited (which also bounds lead L29's publishes). Shipping the log elsewhere is the owner's (16.4.3).

## Fix

`44eafab`: the audit log is pruned from whoever wrote the most, so one actor's rows can't push out the others'.

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); `store::users` `the_audit_log_is_pruned_from_whoever_wrote_the_most` passes. The finding's own test was not run in a form that can pass.

T08: the test's wrong line was corrected (`a8255a0`); `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log` passes in the auditor's three full runs on `31b9b38`.

## After the audit

Fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), commit `d6cafc8`: a machine adds, changes or removes at most `[agents] max_registrations_per_minute` tunnels a minute (`control/registry.rs` `Allowance`, `spend_registration`): unset, 60, or `max_tunnels_per_agent` if that is more, so a machine can always bring all its tunnels back at once; 0 turns it off. The allowance refills evenly. Counted: a new tunnel, a changed one, a refused widening of an allow-list (`tunnel.allow_kept`, which writes a row), and a removal. Past it a registration is refused with `rate_limited` and writes nothing. Not counted: registering a tunnel again as it is, which an agent does for every tunnel when it reconnects. A removal is counted but never refused, so taking a tunnel down always works.

At the default that is one audit row a second per machine where it was about 600. `control/tests.rs` `a_machines_registrations_have_a_rate` passes (the fixer, 2026-12-03, macOS); the finding's own test turns the rate off for its 500 cycles (`max_registrations_per_minute = 0`), since its subject is the pruning.

What it leaves: a member's 25 machines each have their own allowance; an administrator's removals through the API aren't counted.
