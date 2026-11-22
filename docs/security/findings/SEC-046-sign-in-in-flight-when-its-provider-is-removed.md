# SEC-046 A sign-in in flight when its provider is removed still makes a session and gets the rule's tag

- **Severity**: Low (a window of seconds, at the moment an administrator removes the provider; SEC-030's remainder)
- **Status**: verified (T05); left as lead LR-31: an account or a spent invitation can remain from such a sign-in, with no session
- **Found**: T05, by test (candidate T05-7; lead LR-25 from T04's review)
- **Breaks**: ISO-I6 · ASVS 7.4.1 · CWE-613, CWE-367
- **Attacker**: someone whose sign-in through the provider is waiting on its token endpoint when the provider is removed
- **Where**: `crates/magicpipes-server/src/control/oidc.rs:136-170` (`oidc_finish` → `sso_session` → `match_tag_rules`): nothing checks after the token exchange that the provider still exists, and the removed issuer's rules stay, so they match again

## What happens

Mallory's sign-in is held at the provider's token endpoint while an administrator removes the provider, then released: she gets a working session, and the removed provider's rule gives her its tag again.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_sign_in_in_flight -- --ignored
```

## What it should do

A sign-in finishes only if its provider still exists when the session is made (checked with the session's creation, not before the exchange), and a rule whose issuer has no provider matches nobody.

## Fix

`58ad3a5`, `dd867a3`: the session and its rule matches are made in transactions that first check the provider still exists; a rule whose issuer has no provider matches nobody.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
