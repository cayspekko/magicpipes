# SEC-057 With the client limiter's table kept full, a client that never failed is locked out of sign-in

- **Severity**: Low (an attacker with about 10,000 addresses keeps other networks from signing in with a password, a code or a provider for as long as the flood lasts)
- **Status**: verified (T06) for a client arriving when the bucket lets one through; an attacker can keep that one attempt spent: SEC-067
- **Found**: T06, by test (candidate T06-30; lead LR-17 from T03's review, on SEC-022's fix)
- **Breaks**: ISO-Q4 · ASVS 2.4.1, 6.3.1 (a limiter must not become a lock-out) · CWE-645
- **Attacker**: T1 Eve, keeping 10,000 client entries blocked (an invalid bearer token counts as a failure and costs the server no password hash), then ten failures in a victim's bucket; IPv6 /48s and IPv4 /24s share 4,096 buckets
- **Where**: `crates/magicpipes-server/src/mgmt/mod.rs:420-422` (a client that doesn't fit the table is judged by its overflow bucket, and a blocked bucket refuses); used by the password, emailed-code and provider paths (`mgmt/ui.rs:1021`, `mgmt/codes.rs:95`, `mgmt/oidc.rs:87`)

## What happens

SEC-022's fix made clients that don't fit a full table share counters by bucket. A blocked bucket then refuses every client in it for five minutes, including one that never failed. The account limiter, fixed the same turn, slows such an account down instead of refusing it (`an_account_in_a_slowed_bucket_is_slowed_down_not_locked_out` passes).

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_client_that_never_failed -- --ignored
```

## What it should do

A client judged by a shared bucket is slowed down, not refused: as the account limiter does. An attacker's own entries stay blocked.

## Fix

`712f314`: a blocked overflow bucket lets one client that never failed through every 30 seconds instead of refusing them all.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
