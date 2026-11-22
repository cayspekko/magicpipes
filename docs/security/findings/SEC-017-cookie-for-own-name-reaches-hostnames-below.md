# SEC-017 An application's cookie for its own hostname reaches another member's hostname below it

- **Severity**: Low (needs a custom hostname or wildcard name below another member's tunnel name)
- **Status**: verified (T02) for `Set-Cookie`; `needs-bench` on static Linux
- **Found**: T02, by test (candidate T02-3)
- **Breaks**: ISO-I5, ISO-B4 · ASVS V3 (cookies) · CWE-565
- **Attacker**: T2 Mallory, whose tunnel's hostname is the parent of someone else's
- **Where**: `crates/magicpipes-server/src/data/gate.rs:72-89` (`without_shared_domain` knows
  only the base domain and the management host)

## What happens

Mallory's `app.<base>` answers `Set-Cookie: own=1; Domain=app.<base>`. It passes unchanged, and
browsers send it to Alice's custom hostname `qshop.app.<base>`.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust an_applications_cookie_never_reaches_a_hostname_below_its_own -- --ignored
```

## What it should do

An application's cookie stays on its own host: a `Domain` attribute is never kept where another
tunnel's hostname could lie below it, without the data path looking anything up per request
beyond the published route table.

## Fix

`dd331b6`: `RouteTable::below` counts hostnames below each domain; a `Domain` is taken off a cookie when another hostname lies below it. Not covered: a cookie set by script, or set before the hostname below existed (the names rule, with SEC-012).

## Verification

T02: reviewer verified (`turns/T02/REVIEW.md`); the auditor reran the gates and this finding's test on `eb5e46c` (see `turns/T02/VERDICT.md`).
