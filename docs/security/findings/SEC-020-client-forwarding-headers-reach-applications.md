# SEC-020 Forwarding headers a client sends, other than three, reach applications as sent

- **Severity**: Low (harm depends on an application trusting them)
- **Status**: verified (T03) for the names listed; underscore spellings are SEC-028; `needs-bench` on Linux
- **Found**: T02, by review (candidate T02-R-5; noted by T02's test author); no test yet
- **Breaks**: ISO-I4 · ASVS V4 (4.1) · CWE-348
- **Attacker**: T1 Eve, with a raw request to a public tunnel
- **Where**: `crates/magicpipes-server/src/forwarded.rs:46-56` (removes only `Forwarded`,
  `X-Real-IP`, `X-Forwarded-For`; `-Host` and `-Proto` are overwritten)

## What happens

`X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Forwarded-Server`, `X-Original-URL` and
`X-Rewrite-URL` arrive as the client sent them. Applications that trust their proxy build links
and redirects from them, and some frameworks route on `X-Original-URL`. The README says clients
can't forge forwarding information.

## How to see it

No test yet (T03 writes it): extend `trust` `a_client_cannot_say_where_it_comes_from` with these
headers.

## What it should do

From a peer that isn't a trusted proxy, these headers are dropped as `Forwarded` is.

## Fix

`225bb99`: 19 forwarding header names are dropped from untrusted peers on requests, upgrades and probes.

## Verification

T03: reviewer verified (`turns/T03/REVIEW.md`); the auditor reran the gates and this finding's test on `50b2ffd` (`turns/T03/VERDICT.md`).
