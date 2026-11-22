# SEC-006 A management session cookie sent to a tunnel host is passed on to the application

- **Severity**: Low (defence in depth: a browser never sends this cookie to a tunnel host)
- **Status**: verified (T02); `needs-bench` on static Linux
- **Found**: T01, by test (candidate T01-5)
- **Breaks**: ISO-I7 ("Management session: never sent to or accepted by a tunnel"), ISO-I5 ·
  ASVS V7 · CWE-200
- **Attacker**: T3: the owner of an application, when a visitor's client sends the management
  cookie to a tunnel host (a script or a client that isn't a browser, or a future change to the
  cookie's scope)
- **Where**: `crates/magicpipes-server/src/data/gate.rs:40-41` (`strip_cookies` knows only the
  tunnel and state cookies)

## What happens

A request to Alice's public `site`, and to her private `wiki` with a valid tunnel cookie,
carrying `__Host-mp_session=<live session>; theirs=1` reaches the application with both cookies.
The tunnel does not accept the session as a credential (a private tunnel still answers 401).

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust the_management_session_never_reaches_an_application -- --ignored
```

## What it should do

Every cookie MagicPipes sets for itself is removed before a request goes to an application, on
the pooled, upgraded and probe paths, public and private.

## Fix

`5caadb7`: `strip_cookies` removes the management host's cookies (`MANAGEMENT_COOKIES` in `tunnel_auth.rs`) by exact name on every path through `proxy::proxy`.

## Verification

T02: reviewer verified (`turns/T02/REVIEW.md`); the auditor reran the gates and this finding's test on `eb5e46c` (see `turns/T02/VERDICT.md`).
