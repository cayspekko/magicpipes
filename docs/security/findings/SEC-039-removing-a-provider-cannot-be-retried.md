# SEC-039 If ending a removed provider's sessions fails, removing it again does nothing

- **Severity**: Info (needs a database error or a crash at one moment)
- **Status**: verified (T05)
- **Found**: T04, by the reviewer (a concern on SEC-030's fix)
- **Breaks**: `CLAUDE.md` "Fail closed" · ISO-I6 · CWE-460
- **Attacker**: none directly; a person the administrator meant to sign out stays signed in
- **Where**: `crates/magicpipes-server/src/control/settings.rs` `delete_oidc_provider`: the
  provider's row is deleted, then `end_what_a_source_vouched_for` runs in separate steps; a
  second Remove answers "already gone"

## What happens

If the step that ends the sessions fails after the row is gone, the administrator sees an error,
but nothing can be retried: the provider is already gone, and its sessions, their tunnel cookies
and its rules' tags last their age. Lead LR-25 is the related case of a sign-in in flight.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd removing_a_provider_again -- --ignored
```

Reproduced by the auditor on `ddc51d4`. As first written: No test yet. A unit test in `control/tests.rs` that removes a provider with the session-ending
step made to fail (or run as two calls), then checks what a second Remove ends.

## What it should do

The sessions end before or with the row (one transaction, or sessions first), so a failure
leaves the provider in place to remove again.

## Fix

`58ad3a5`: Remove deletes the row if it is there and then ends every session and rule match whose source has no provider, so a repeated Remove finishes what a failed one left.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
