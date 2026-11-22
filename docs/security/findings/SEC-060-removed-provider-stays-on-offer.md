# SEC-060 A provider removed while the settings reload fails stays on offer

- **Severity**: Low (needs the reload to fail; then the removed provider is offered until the next settings change or a restart, though it gives no session since SEC-046)
- **Status**: verified (T06)
- **Found**: T06, by test (candidate T06-33; lead LR-23 from T03's review)
- **Breaks**: `CLAUDE.md` "Fail closed" · ISO-I6 · CWE-460
- **Attacker**: whoever signs in through the removed provider
- **Where**: `crates/magicpipes-server/src/control/settings.rs:438-449`: the row is deleted, the reload fails, and a second Remove finds no row and skips the reload (SEC-039's shape)

## What happens

After a Remove whose reload fails, the provider is still offered on the sign-in page and still starts sign-ins; pressing Remove again changes nothing.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_removed_provider_is_not_left -- --ignored
```

## What it should do

A Remove always reloads what is on offer, whether or not it found a row, and a failed reload leaves nothing on offer that the database no longer has.

## Fix

`f11d8cf`: a removed provider (or mail server) is withdrawn from what is on offer under the same lock as the reload, whether or not the reload succeeds.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
