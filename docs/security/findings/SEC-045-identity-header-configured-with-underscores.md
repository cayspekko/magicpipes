# SEC-045 An identity header configured with `_` lets its `-` spelling through

- **Severity**: Info (needs an administrator to have configured such a name, and an application that reads the header itself)
- **Status**: verified (T05); `needs-bench` on Linux
- **Found**: T05, by test (candidate T05-6; lead LR-27, on SEC-028's fix)
- **Breaks**: ISO-I4 · ASVS 4.1.3 · CWE-348
- **Attacker**: T1 Eve
- **Where**: `crates/magicpipes-server/src/data/proxy.rs:575-584` (identity names compared exactly after `_` → `-` on the client's name only); `config.rs:112-119` accepts `_` in the configured name

## What happens

With `user_header = "X_Auth_User"`, a client's `X-Auth-User` reaches the application, which a server that maps both spellings to `HTTP_X_AUTH_USER` reads as the proxy's.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd an_identity_header_with_underscores -- --ignored
```

## What it should do

Both names are compared with `_` read as `-`, so every spelling of a configured identity header is dropped.

## Fix

`fde3809`: a configured identity header and a client's header are compared with `_` read as `-` on both sides.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
