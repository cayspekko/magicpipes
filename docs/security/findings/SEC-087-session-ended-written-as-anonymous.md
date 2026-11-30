# SEC-087 The record that the server ended someone's session is written as `anonymous`, and a flood of failed sign-ins pushes it out of the audit log

- **Severity**: Low (the trace of a revocation is lost; nothing is read or changed)
- **Status**: open (T09 fix list)
- **Found**: T09, by test (candidate T09-1; lead LR-52, from T08's fixer)
- **Breaks**: ISO-Q3 · ASVS 16.4.2 · CWE-778
- **Attacker**: T1, anyone who can fail sign-ins from many addresses
- **Where**: `crates/magicpipes-server/src/control/sso.rs:163` `self.audit(&Principal::Anonymous, "session.ended", …)`; the prune trims `anonymous` rows first (SEC-066's rule)

## What happens

When a provider stops vouching for a person, the server ends their sessions and writes `session.ended` with the actor `anonymous`. Failed sign-ins are written as `anonymous` too, and the hourly prune removes the oldest `anonymous` rows first, so 100,001 failed sign-ins remove the entry. `audit.dropped` had the same fault and was moved to the actor `server` in T08 (SEC-070).

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored the_record_of_an_ended_session
```

Reproduced by the auditor on `30e2e01`.

## What it should do

What the server does on its own is written as the server's own actor, which no flood of anonymous entries pushes out: `session.ended`, and the idle `user.disable` if it has the same shape (ledger 9a).

## Fix

## Verification
