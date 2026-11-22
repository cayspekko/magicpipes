# SEC-056 A writable terminal's key has 190.5 bits

- **Severity**: Info (no attack; `CLAUDE.md` asks at least 192 bits of every secret)
- **Status**: open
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

## Verification
