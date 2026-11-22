# SEC-021 Any page signs a visitor out of a tunnel: `/.magicpipes/logout` answers any method from any origin

- **Severity**: Low (a nuisance: within a live management session the next visit signs back in)
- **Status**: open
- **Found**: T02, by test (lead L09; split from SEC-013 because it needs no decision by the owner)
- **Breaks**: ISO-B3 · ASVS 3.5.1, 3.5.3 · CWE-352
- **Attacker**: T3 or T2: any page the visitor opens
- **Where**: `crates/magicpipes-server/src/data/gate.rs` (the reserved `/.magicpipes/logout` path)

## What happens

`GET`, `POST`, `PUT` and `DELETE /.magicpipes/logout` with another tunnel's `Origin` and
`Sec-Fetch-Site: same-site` clear the tunnel cookie; in Chrome a sibling's `no-cors` fetch signs
the visitor out. `trust` `a_sibling_can_sign_a_visitor_out_of_a_tunnel` pins this as it is, which
kept T02's fixer from changing it.

## How to see it

`cargo test --locked -p magicpipes-cli --test trust a_sibling_can_sign_a_visitor_out_of_a_tunnel`
passes today. T03's test author replaces it with a test of what should hold.

## What it should do

Signing out takes a `POST` that the browser marks as coming from the tunnel's own origin
(`Sec-Fetch-Site: same-origin`, or no such header from a client that isn't a browser); anything
else gets a page with a sign-out button and changes nothing.

## Fix

## Verification
