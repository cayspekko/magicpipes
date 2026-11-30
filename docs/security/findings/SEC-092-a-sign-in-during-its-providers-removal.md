# SEC-092 A sign-in that finishes while its provider is being removed still marks the email verified and re-enables the account

- **Severity**: Low (no session is made; the window is the few milliseconds between two database writes, while an administrator removes the provider)
- **Status**: open; listed. **No test yet**: found by reading in the last fix turn
- **Found**: T09, by the reviewer (candidate T09-R-1; lead LR-43's rest)
- **Breaks**: ASVS 6.8 · CWE-367
- **Attacker**: a person with an account at provider P, signing in at the moment an administrator removes P (because P is no longer trusted, say)
- **Where**: `crates/magicpipes-server/src/control/oidc.rs:217-233`: the provider is checked at `:220`; `mark_email_verified` (`:225`) and `finish_sso_login` (`:229`, `store/users.rs:258-267`) commit; only then does `create_session_through` check the provider again inside its transaction and refuse (`:238`)

## What happens

The sign-in is refused, but two lasting changes were already made on the word of the provider being removed: the person's email counts as verified, so tag rules by email domain now apply to them, and an account disabled for going idle is enabled again. The code's comment at `:218` says the opposite.

## How to see it

No test yet. Proposed by the reviewer: in `control/oidc.rs` tests, a provider row deleted between the first check and `create_session_through`; assert that `email_verified` and `disabled` are unchanged when the sign-in is refused.

## What it should do

Both writes happen inside the session's transaction, so a refused sign-in changes nothing.

## Fix

## Verification
