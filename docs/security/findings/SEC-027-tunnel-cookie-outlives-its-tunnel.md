# SEC-027 A tunnel cookie is bound to the hostname, not the tunnel: one from a name's earlier private tunnel admits its holder to the next and skips SEC-012's measures

- **Severity**: Medium (SEC-012's outcome under narrower conditions: the visitor must still hold
  a cookie from an earlier private tunnel on the name, by default for up to 12 hours)
- **Status**: verified (T04)
- **Found**: T03, by review (candidate T03-R-1); lead L11 said the cookie names a hostname and a
  user, not a tunnel; no test yet
- **Breaks**: ISO-B5, ISO-R5, pair P10, scenario S8 · ASVS 7.2.1, 3.5.4 · CWE-664
- **Attacker**: T2 Mallory, who holds the name as a public tunnel between two private tunnels
  that the victim may use
- **Where**: `crates/magicpipes-server/src/data/gate.rs` `check` (about `:201`: `cookie_user`
  first; the marker check, the worker replacement and `Clear-Site-Data` only for a visitor without
  a cookie); `tunnel_auth.rs` `verify_cookie` (about `:213`, `:243`: bound to the host only)

## What happens

By the reviewer's reading (not yet run): Carol holds a live cookie for `app.<base>` from private
tunnel A. The name goes to Mallory as a public tunnel; Carol opens it once and its worker
registers. The name becomes private tunnel B, which Carol may use. Her old cookie admits her to B
at once, so nothing that SEC-012's fix added runs, and Mallory's worker reads B's pages as Carol.

## How to see it

No test yet (T04 writes it). Without a browser: keep a visitor's `__Host-mp_tunnel` from before
`remove wiki` and `add wiki`, then `GET /` with it; today the new tunnel answers 200. End to end:
a third case of `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` in which
Carol signs in to A before Mallory's public period.

## What it should do

A cookie, code or pass issued for one tunnel is no use on another tunnel that later holds the
same hostname: it is bound to the tunnel as well as the host, and one that isn't is treated as
not signed in. Tokens issued before the change may simply stop working once (a sign-in again).

## Fix

`0dd204c`, `45585ce`: a code and a cookie are bound to `host/tunnel id` (`tunnel_auth::tunnel_scope`); the gate checks them against the route's tunnel id. A cookie made by 0.2.0 no longer verifies: its visitor signs in again once. A cookie from the name's earlier tunnel still says who asks, only to refuse someone the new tunnel doesn't admit (SEC-038 is what that leaves).

## Verification

T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`). The Chrome test `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing` passes. `needs-bench` on Linux.
