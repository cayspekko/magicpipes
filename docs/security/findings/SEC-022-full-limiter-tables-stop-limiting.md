# SEC-022 When a sign-in limiter's table is full, it stops limiting: new accounts aren't counted, and blocked clients are let back in

- **Severity**: Medium (ISO-Q4 broken: the one defence against password guessing from many
  addresses can be switched off; a complete attack still needs a guessable password)
- **Status**: verified (T03); the lock-out it can now cause is lead LR-17 for T06
- **Found**: T03, by test (candidates T03-1 and T03-2; lead L30)
- **Breaks**: ISO-Q4 · ASVS V6 (6.3.1, anti-automation for credentials), V2 (2.4.1) · CWE-307
- **Attacker**: T1 Eve with many addresses (an IPv6 /48 is 65,536 /64s)
- **Where**: `crates/magicpipes-server/src/control/users.rs:73-95` (`AccountLimiter::failed`: with
  10,000 throttled accounts in the table a new account's failure returns without being recorded);
  `crates/magicpipes-server/src/mgmt/mod.rs:387-396` (`FailureLimiter::reject`: when full, the
  oldest entry goes, blocked or not)

## What happens

1. Eve keeps 10,000 made-up account names throttled (10 failures each per 15 minutes, spread
   over about 3,400 /64s to stay under the per-client limit). From then on failures against a
   real account are never counted, so it is never slowed down: guessing is bounded only by the
   per-client limiter, which the same /48 spreads thinly. Each failure also costs the server an
   Argon2 hash on the control threads (for T06).
2. The per-client limiter does the opposite: 10,000 other addresses failing once each push a
   blocked client's entry out, and it may try again.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_full_table_of_throttled -- --ignored
cargo test --locked -p magicpipes-server --bin magicpipesd a_flood_of_other_addresses -- --ignored
```

## What it should do

A full table never means "not limited". Both limiters behave alike and stay bounded: what
doesn't fit is still slowed down (for example counted together), and an entry that is being
slowed down is not forgotten before its time. The cost to honest people while an attack fills
the table is stated in the report, because one way to get this wrong is to let Eve lock everyone
out of signing in.

## Fix

`6c0cb35`: both limiters forget only entries that aren't slowed or blocked; what doesn't fit is counted in 4,096 buckets chosen by a keyed hash. Cost while an attack keeps a table full is in `turns/T03/FIXES.md`.

## Verification

T03: reviewer verified (`turns/T03/REVIEW.md`); the auditor reran the gates and this finding's test on `50b2ffd` (`turns/T03/VERDICT.md`).
