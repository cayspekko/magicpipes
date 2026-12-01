# SEC-092 A sign-in that finishes while its provider is being removed still marks the email verified and re-enables the account

- **Severity**: Low (no session is made; the window is the few milliseconds between two database writes, while an administrator removes the provider)
- **Status**: verified (T10) by the fixer's test and the reviewer's reading. **The test author's own test stays ignored and fails, at its stage, not at the finding**: it removes the provider with a database trigger, which now runs inside the sign-in's transaction and is rolled back with it. It needs rewriting (the auditor's decision; no test author ran after the fix)
- **Found**: T09, by the reviewer (candidate T09-R-1; lead LR-43's rest)
- **Breaks**: ASVS 6.8 · CWE-367
- **Attacker**: a person with an account at provider P, signing in at the moment an administrator removes P (because P is no longer trusted, say)
- **Where**: `crates/magicpipes-server/src/control/oidc.rs:217-233`: the provider is checked at `:220`; `mark_email_verified` (`:225`) and `finish_sso_login` (`:229`, `store/users.rs:258-267`) commit; only then does `create_session_through` check the provider again inside its transaction and refuse (`:238`)

## What happens

The sign-in is refused, but two lasting changes were already made on the word of the provider being removed: the person's email counts as verified, so tag rules by email domain now apply to them, and an account disabled for going idle is enabled again. The code's comment at `:218` says the opposite.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored a_sign_in_refused_as_its_provider_goes
```

Reproduced by the auditor on `fb5f342` (T10). As first written: No test yet. Proposed by the reviewer: in `control/oidc.rs` tests, a provider row deleted between the first check and `create_session_through`; assert that `email_verified` and `disabled` are unchanged when the sign-in is refused.

## What it should do

Both writes happen inside the session's transaction, so a refused sign-in changes nothing.

## Fix

`d9a39f5` (T10): verifying the email, recording the sign-on (an idle account enabled, a temporary password ended) and making the session happen in one transaction (`store/users.rs` `create_session_through`), which checks the provider before and after its writes and is rolled back if it is gone. The audit entry and the refresh come only after it commits.

## Verification

T10: reproduced failing by the auditor on `fb5f342`. After the fix, the fixer's `a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing` (the same trigger; asserts the sign-in is refused, the account unchanged and no session; with a control) passes in the auditor's full runs on `bfe474e`. The original `a_sign_in_refused_as_its_provider_goes_changes_nothing` now fails only at "the stage: the provider went": the trigger's deletion is undone with the transaction. Reviewer: verified; the fixer's test is not vacuous (it fails with the old code and without the final check); a removal from a second connection (two servers on one database during an upgrade) makes the sign-in fail with an error and change nothing, by a check against SQLite directly, not through two servers.

The auditor's decision: verified, on the fixer's test and the reviewer's reading. By the letter of the audit's rule a finding's own test must pass; this one can't under any fix that does what the finding asks, so the ledger says so and the test is left ignored for whoever next works on these tests: its stage should delete the provider before the call instead of by trigger.
