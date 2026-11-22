# SEC-018 A second revocation in the same second spares what was issued after the first

- **Severity**: Low (needs two revocations within one second and an attacker signing in between)
- **Status**: verified (T03)
- **Found**: T02, by review (candidate T02-R-4; what SEC-015's fix left); no test yet
- **Breaks**: ISO-I6 · ASVS 7.4.1, 7.4.3 · CWE-613
- **Attacker**: someone who can sign in as the victim again at once (holds the password), when
  the victim or a script revokes twice in one second (sign out everywhere, then a password change)
- **Where**: `crates/magicpipes-server/src/store/users.rs` (about `:304`, `:364`, `:381`: every
  revocation writes `sessions_valid_after = unix_now()`); `tunnel_auth.rs` `issued_after`, `outlives`

## What happens

By the reviewer's reading (not yet run): revocation 1 at second T writes T. The attacker signs in
and gets a tunnel cookie issued as T+1. Revocation 2, still in second T, writes T again.
`outlives(T+1, T)` is true, so the cookie, and connect passes and terminal start times issued the
same way, survive the second revocation.

## How to see it

No test yet (T03 writes it): revoke, issue with `cookie_after`, revoke again in the same
`unix_now()`, assert `outlives` is false.

## What it should do

Every revocation moves `sessions_valid_after` forward: `max(unix_now(), stored + 1)`.

## Fix

`4f7d6b5`: every revocation writes `MAX(now, sessions_valid_after + 1)`. Reviewer's note (Info, lead LR-18): many revocations in one second move the account's time ahead of the clock.

## Verification

T03: reviewer verified (`turns/T03/REVIEW.md`); the auditor reran the gates and this finding's test on `50b2ffd` (`turns/T03/VERDICT.md`).
