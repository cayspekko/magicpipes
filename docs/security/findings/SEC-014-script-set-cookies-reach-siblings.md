# SEC-014 A page on one tunnel sets cookies for its siblings and pushes out the management session

- **Severity**: Medium (one tenant degrading another; fixation only where an application trusts a
  cookie it didn't set)
- **Status**: excepted (EXC-13, proposed in T02, awaiting the owner)
- **Found**: T02, by test (candidate T02-5; lead L10)
- **Breaks**: ISO-B4 · ASVS V3 (cookies) · CWE-565, CWE-384
- **Attacker**: T3 or T2: any page under the base domain
- **Where**: the browser. Cookies set by script never pass through the server
  (`keep_cookies_to_the_tunnel` in `crates/magicpipes-server/src/data/gate.rs` sees headers only)

## What happens

In Chrome a script on `wiki` sets `tossed=1; Domain=<base>`; the next request to `ci` and to the
management host carries it. 300 such cookies push out the visitor's `__Host-mp_session` and
tunnel cookies (Chrome keeps 180 per registrable domain). 120 KB of cookies did not make the
management host refuse the visitor.

## How to see it

`browser_keeps_tunnels_apart` (see SEC-012), the lines starting `ISO-B4 (T02-5)`.

## What it should do

Only the deployment changes what a browser does here: a base domain on the Public Suffix List,
or a management host outside the base domain's registrable domain. The documentation should say
so to operators, and say to application owners that a cookie they didn't set may arrive. Whether
the server can do more (for example strip from requests any cookie the application's host didn't
set) is a proposal. The rest is EXC-13's.

## Fix

`964e8e2`: documentation (README "Choosing the names", ARCHITECTURE "Cookies don't cross tunnels"). The behaviour is the browser's; see EXC-13.

## Verification

The documentation was read by the reviewer. The exception is not accepted until the owner signs it.
