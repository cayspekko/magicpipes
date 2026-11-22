# SEC-056 A writable terminal's key has 190.5 bits

- **Severity**: Info (no attack; `CLAUDE.md` asks at least 192 bits of every secret)
- **Status**: verified (T06)
- **Found**: T06, by test (candidate T06-2; lead LR-33 from T05's review)
- **Breaks**: `CLAUDE.md` "Secrets: ≥192 bits of randomness" · ASVS 11.5.1
- **Attacker**: none in practice
- **Where**: `crates/magicpipes-cli/src/agent/ops.rs:253` (`random_string(32)` over 62 symbols)

## What happens

The key in a writable terminal's link is 32 base62 characters: 190.5 bits. It is in the URL's fragment, as it should be.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_writable_terminals_key -- --ignored
```

## What it should do

New keys have at least 192 bits (33 characters give 196.5). Links already made keep working.

## Fix

`80cc79f`: new keys are 33 characters (196 bits); the OpenID Connect state and nonce too. Existing links keep working.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
