# SEC-087 The record that the server ended someone's session is written as `anonymous`, and a flood of failed sign-ins pushes it out of the audit log

- **Severity**: Low (the trace of a revocation is lost; nothing is read or changed)
- **Status**: verified (T09)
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

`7c77570` (T09): `session.ended` written by the server's own re-check, and the idle `user.disable`, are written as the actor `server` (`store::SERVER_ACTOR`). An administrator's own `session.ended` keeps the administrator.

## Verification

T09: `the_record_of_an_ended_session_outlasts_a_flood_of_failed_sign_ins` and `an_account_disabled_for_going_idle_is_written_as_the_servers_doing` pass (the auditor's three full runs and the ignored browser run on `171f677`). Reviewer: verified.
