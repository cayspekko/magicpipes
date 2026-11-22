# SEC-016 The pages MagicPipes serves on tunnel hosts send no Strict-Transport-Security

- **Severity**: Low (a missing layer; needs an attacker on the visitor's network path)
- **Status**: verified (T02); `needs-bench` on static Linux
- **Found**: T02, by test (candidate T02-2; lead L08)
- **Breaks**: ISO-B7 · ASVS V12, V3 · CWE-319
- **Attacker**: someone between the visitor and the server, when the visitor follows an `http://` link
- **Where**: `crates/magicpipes-server/src/data/gate.rs:205` (`own_page`), `:102` (`redirect`),
  `data/proxy.rs:615` (`error_page`); only `mgmt/mod.rs:281` sets the header

## What happens

The management host sends `Strict-Transport-Security: max-age=31536000`. The sign-in redirect,
the 401 page, `/.magicpipes/callback`, `callback.js`, the exchange, `/.magicpipes/logout` and the
421 page on a tunnel host send none.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust pages_magicpipes_serves_on_tunnel_hosts_send_hsts -- --ignored
```

## What it should do

Every response the server writes itself on a tunnel host carries the header the management host
sends. Whether to add it to applications' own responses is the owner's choice, not this fix.

## Fix

`4e0746a`: every response MagicPipes writes itself on a tunnel host carries `Strict-Transport-Security: max-age=31536000`. Pages the agent writes and applications' responses are untouched.

## Verification

T02: reviewer verified (`turns/T02/REVIEW.md`); the auditor reran the gates and this finding's test on `eb5e46c` (see `turns/T02/VERDICT.md`).
