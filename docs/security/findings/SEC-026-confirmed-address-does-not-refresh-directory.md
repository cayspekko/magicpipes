# SEC-026 A single sign-on that confirms an account's address doesn't reload the directory

- **Severity**: Info (fails closed: an email-domain rule's tag arrives late, never early)
- **Status**: verified (T04)
- **Found**: T03, by test (while settling lead LR-03)
- **Breaks**: `CLAUDE.md` "After any change to users, tags, roles or agents, call
  `ControlPlane::refresh`" · CWE-696
- **Attacker**: none
- **Where**: `crates/magicpipes-server/src/control/oidc.rs:179` (`mark_email_verified` without a refresh)

## What happens

After a sign-in through a provider confirms an account's address, an email-domain tag rule gives
its tag only after the next change anyone makes.

## How to see it

`trust` `an_address_no_provider_verified_reaches_no_account_and_no_tag` makes a change before its
control for this reason. The fixer adds a test that the tag is there at once.

## What it should do

The directory is refreshed when the address is confirmed.

## Fix

`abe1cda`: `sso_session` refreshes after `mark_email_verified`.

## Verification

Reviewer: verified with a concern (T03-R-3: the sibling `confirm_address`).

T04, `4997ea1`: `confirm_address` refreshes after `mark_email_verified`. T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`).
