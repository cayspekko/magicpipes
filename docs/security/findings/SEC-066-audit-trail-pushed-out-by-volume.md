# SEC-066 A member's machine can push every earlier entry out of the audit log

- **Severity**: Medium (one tenant destroys the record of what others, or an intruder using an account, did)
- **Status**: open (T07 fix list)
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

## Verification
