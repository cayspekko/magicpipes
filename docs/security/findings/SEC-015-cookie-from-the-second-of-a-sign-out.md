# SEC-015 A tunnel cookie issued in the same second as "sign out everywhere" keeps working

- **Severity**: Medium (ISO-I6 broken; using it needs a stolen management session and a loop)
- **Status**: open
- **Found**: T02, by test (candidate T02-1)
- **Breaks**: ISO-I6 · ASVS V7 (session termination) · CWE-613
- **Attacker**: whoever holds a stolen management session, minting tunnel cookies in a loop
- **Where**: `crates/magicpipes-server/src/store/users.rs:381` (`sessions_valid_after =
  unix_now()`), `crates/magicpipes-server/src/data/gate.rs:128`, `:142` (`issued_at >=
  valid_after`); the same comparison in `data/connect.rs:109`, `:118` and `data/desktop.rs:67`

## What happens

Whole seconds on both sides and `>=`: a cookie issued in the second of a sign-out everywhere, a
password change or reset, or sign-in codes being turned on, is still admitted, for up to
`session_max_age_secs`.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_cookie_from_the_second_of_a_sign_out_ends_with_it -- --ignored
```

## What it should do

Nothing issued before a revocation survives it, on every path that compares with
`sessions_valid_after` (tunnel cookies, connect passes, desktop and terminal sessions,
management sessions), and a sign-in right after the revocation still works.

## Fix

## Verification
