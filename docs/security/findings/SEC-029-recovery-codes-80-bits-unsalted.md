# SEC-029 Recovery codes are 80-bit secrets stored as unsalted SHA-256

- **Severity**: Info (needs a copy of the database and about 2^80 guesses per code)
- **Status**: open
- **Found**: T03, by review (candidate T03-R-4); by reading
- **Breaks**: ASVS 6.5.2 · `CLAUDE.md` "Secrets: at least 192 bits of randomness" · CWE-916
- **Attacker**: someone with a copy of the database
- **Where**: `crates/magicpipes-server/src/totp.rs:109-134`

## What happens

A recovery code is 16 symbols of 32 (80 bits), stored as `sha256_hex` with no salt. The
repository's own rule for digest-only storage is 192 bits.

## How to see it

Read `totp.rs`; the fixer adds a unit test of a new code's length.

## What it should do

New recovery codes carry at least 112 bits, or are stored with the password hash and a salt.
Codes people already hold keep working.

## Fix

## Verification
