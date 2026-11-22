# SEC-061 A sign-in that finishes after its provider was removed still spends an invitation, makes an account or links an identity

- **Severity**: Info (no session results; SEC-046's remainder)
- **Status**: verified (T06)
- **Found**: T06, by test (candidate T06-34; lead LR-31 from T05's review)
- **Breaks**: ISO-I6 · CWE-367
- **Attacker**: someone holding an invitation, or an identity at a provider that is being removed
- **Where**: `crates/magicpipes-server/src/control/oidc.rs:157-162` (`accept_invitation_with`, `sso_account`: `create_sso_user`, `link_identity`) run before `sso_session`'s check that the provider exists (`:173`)

## What happens

Through a provider removed during the sign-in, the invitation is spent, an account is created and an identity is linked; only the session is refused.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_sign_in_finishing_after -- --ignored
```

## What it should do

The provider is checked before anything is written, in the same transaction as the first write, so a sign-in through a removed provider leaves nothing.

## Fix

`c9cb3e7`: each write of a provider sign-in checks, in its own transaction, that the provider still exists; an invitation is kept.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
