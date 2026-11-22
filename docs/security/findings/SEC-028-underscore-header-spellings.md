# SEC-028 Underscore spellings of forwarding and identity headers reach applications

- **Severity**: Low (depends on an application server that reads `_` and `-` as the same)
- **Status**: verified (T04); `needs-bench` on Linux
- **Found**: T03, by review (candidate T03-R-2 and its U-2; what SEC-020's fix left); no test yet
- **Breaks**: ISO-I4 · ASVS 4.1.3 · CWE-348
- **Attacker**: T1 Eve on a public tunnel, or a signed-in visitor of a private one
- **Where**: `crates/magicpipes-server/src/forwarded.rs:76` (exact names);
  `data/proxy.rs:576` (strips only names starting with `x-magicpipes-`)

## What happens

`X_Forwarded_Prefix`, `X_Forwarded_For`, `X_Real_IP`, `X_Original_URL` and `X_MagicPipes_User`
pass to the application. Servers that map both spellings to one variable
(`HTTP_X_FORWARDED_PREFIX`: Puma before 6.4.3, CVE-2024-45614, some Gunicorn and CGI set-ups)
read them as the real header; for `X_MagicPipes_User` that could be a forged identity beside the
server's own header.

## How to see it

No test yet (T04 writes it): extend `trust` `a_client_cannot_say_which_port_prefix_or_address_it_asked_for`
and `identity_headers_reach_an_application_only_from_the_server` with the underscore spellings.

## What it should do

A name that differs from one the server strips or sets only by `_` for `-` is stripped too, on
requests, upgrades and probes; or every header name with `_` from a client is dropped, as nginx
does by default. The fixer says which and why.

## Fix

`81f6638`: a client's header whose name, with `_` read as `-`, is a forwarding header, an `x-magicpipes-*` header or a configured identity header is dropped, from every peer. Other names with `_` pass (`api_key`).

## Verification

T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`). Left as leads: an identity header configured with `_` in its own name, and request trailers (LR-27).
