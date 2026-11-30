# SEC-013 A page on one tunnel acts on another private tunnel as its visitor

- **Severity**: High (any page the visitor opens under the base domain; then requests to every
  private application the visitor may use, and reading from WebSockets that don't check `Origin`)
- **Status**: verified (T09). The owner chose the edge rule on 2026-11-30; the opt-in's shape (a wire field, a migration, a CLI flag) is for the owner to see. What remains: a browser that sends neither `Sec-Fetch-Site` nor `Origin` on a form `POST` (Internet Explorer 11, Firefox before 70) passes as "not a browser"; a `GET` that changes something is outside the rule; a tunnel added with `--allow-cross-site` has no protection (EXC-13)
- **Found**: T02, by test (candidate T02-4; lead L05; with L09)
- **Breaks**: ISO-B3, scenario S1 · ASVS V3 (cross-origin requests), V4 (WebSocket origin) ·
  CWE-352, CWE-1385
- **Attacker**: T3: a script in a tunnel the visitor uses, or T2 Mallory's own public tunnel
- **Where**: nothing on the data path looks at `Origin` or `Sec-Fetch-Site` for tunnel traffic
  (`crates/magicpipes-server/src/data/proxy.rs:64-123`, `data/gate.rs` `check`); the tunnel
  cookie is `SameSite=Lax` (`data/gate.rs:96`) and every tunnel is same-site with every other

## What happens

Carol is signed in to `wiki` and `ci`. A script on `wiki` sends `POST https://ci.<base>/act`
with credentials and opens `wss://ci.<base>/...`. Both reach ci's application as
`x-magicpipes-user: carol@example.com`. The POST's answer can't be read (ISO-B1 holds), but the
WebSocket's messages can, because ci's server, like most, doesn't check `Origin`. Also (L09):
`/.magicpipes/logout` answers any method from any origin, so a sibling signs the visitor out.

## How to see it

`browser_keeps_tunnels_apart` (see SEC-012), the lines starting `ISO-B3 (T02-4)`; and `trust`
`a_sibling_can_sign_a_visitor_out_of_a_tunnel`, which pins today's logout behaviour.

## What it should do

The owner decides between an edge rule for private tunnels (refuse requests with unsafe methods
and WebSocket handshakes whose `Origin` or `Sec-Fetch-Site` shows another origin, unless the
tunnel opts in) and an exception that tells application owners they must check `Origin`
themselves. The fixer writes the proposal with what each would break, and fixes what needs no
decision (the logout path; the documentation that today says nothing of this).

## Fix

`964e8e2`: documentation only (README "What an application behind a tunnel still does itself").

`662bef8` (T09), the edge rule: a private tunnel answers `403 forbidden` to a request with an unsafe method (anything but `GET`, `HEAD`, `OPTIONS`, `TRACE`) or an upgrade when `Sec-Fetch-Site` is `same-site` or `cross-site`, or, without that header, when `Origin` isn't the tunnel's own; a request with neither header passes. `data/gate.rs` `from_another_origin`, checked in `data/proxy.rs` right after the visitor is admitted: two headers and a flag on the route, no lock, no database.

The opt-in: `magicpipes add … --allow-cross-site` (HTTP kinds), the Kubernetes annotation `magicpipes.io/cross-site: allow`. Carried by an optional wire field `RegisterTunnel::cross_site` (no protocol version bump: an older peer that ignores it behaves as it always did), migration 19 (`tunnels.cross_site`, default 0, so the rule is on for every existing tunnel and for older agents), IPC version 13, and `"cross_site": true` in the API's tunnel JSON when set. Changing it is audited as `tunnel.change`.

## Verification

Not verified.

T09: reproduced failing by the auditor on `0246eff` (all 21 requests reached the application). After the fix: `trust` `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel` and `the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone` (38 allowed cases) pass, `e2e` `a_private_tunnel_takes_changes_from_other_origins_only_when_added_with_allow_cross_site` passes, and in Chrome `browser_a_sibling_cannot_act_on_another_tunnel` passes (the auditor's three full runs and the ignored browser run on `171f677`). Reviewer: verified, with one concern (browsers that send neither header); it found no way round by method, upgrade, redirect, header spelling or HTTP/2 (not served), and old agents and servers keep working (`turns/T09/REVIEW.md`).
