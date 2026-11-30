# SEC-013 A page on one tunnel acts on another private tunnel as its visitor

- **Severity**: High (any page the visitor opens under the base domain; then requests to every
  private application the visitor may use, and reading from WebSockets that don't check `Origin`)
- **Status**: open (High). **The owner chose the edge rule on 2026-11-30** (ledger, "For the owner" 2); T09's fix list. The logout is SEC-021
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

## Verification

Not verified.
