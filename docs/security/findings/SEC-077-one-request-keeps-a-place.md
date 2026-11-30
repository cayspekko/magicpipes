# SEC-077 A connection that sends one request every 25 seconds keeps its place: 16 addresses hold the management host

- **Severity**: High (one unauthenticated client stops the management host for everyone: with one IPv6 /60, which an ordinary connection has, and about 41 requests a second, nobody reaches the management pages or API, agents that lose their session can't come back, device logins can't be approved, and nobody new can sign in to a private tunnel. For the tunnels' listener it takes 157 /64s, one /56, and about 400 requests a second)
- **Status**: verified (T09). **Two documented behaviours changed, for the owner to confirm** (ledger 9m): the management host's 2 s rule (T08), and `max_connections_per_client` now counts an IPv6 /48 as one client on every listener and the SSH gateway (T09). What remains is not this finding: as many separate networks as there are places (157 /48s or IPv4 addresses at the defaults), each within its share, still fill the tunnels' listener; recorded by a test and proposed under EXC-26
- **Found**: T07, by the reviewer (candidate T07-R-2, on SEC-069's fix); the fixer's own test `a_connection_that_has_asked_keeps_its_place` shows the mechanism at size 2
- **Breaks**: ISO-Q1, ISO-Q5 · ASVS 15.2.2, 2.4.1 · API Security API4 · CWE-770, CWE-400
- **Attacker**: T1 Eve with 16 IPv6 /64s (or 16 addresses): 64 TLS connections each to the management host's name, one `GET /sign-in` on each, repeated every 25 seconds
- **Where**: `crates/magicpipes-server/src/listen.rs` `FirstRequest::call` (`:128`) takes a connection out of `Waiting` at its first request, and nothing asks it to give way after that; hyper closes an idle kept-alive connection only at `header_read_timeout` (30 s), and the management site sets `idle_timeout: None` (`mgmt/mod.rs:310-318`: `management.max_connections` 1,024, 64 per client). The agents' gateway route is on the same site

## What happens

SEC-069's fix makes a connection that has sent nothing give way when places run out. A connection that has sent one request is never asked to. Sixteen client addresses each keeping 64 such connections hold all 1,024 places of the management host; new connections are dropped.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_few_clients_that_asked_once -- --ignored
```

Reproduced by the auditor on `a8255a0` (it fails on the management side and on the tunnels' side). As first written: No test yet. A site test in `listen.rs` with `max_connections = 4`, `max_per_client = 2`: two clients (PROXY header) each keep two connections that have asked once and been answered; a third client's request to the site must be answered. Controls: answered before, and after they close.

## What it should do

When places run short, a connection that is not in the middle of a request gives way too, the one idle longest first; a request in flight on the management host has a deadline for its head, its body and its answer, so a place can't be held by a request that never ends. If the documented numbers must change to close it (the share per client of the management host), the change is proposed to the owner with the fix.

## Fix

`ea1be90` (T08): a connection gives way when it has no request under way (the one idle longest first), not only before its first request; `accept` asks again every second; the management host closes an answer nobody reads after 30 s.

`4410997` (T08): on the management host, when every place is taken and none is idle, the request under way longest, past 2 s, is closed for the newcomer. Upgraded connections (agents' sessions, terminals, desktops) are never cut. **A new documented behaviour, for the owner to confirm** (ledger 9m).

Not changed: the tunnels' side and the ACME port have no such limit, because a request to an application may last as long as the application takes.

`ce69665` (T09): connections per client are counted per IPv4 address or IPv6 /48 (`forwarded::network_key`), not per /64, in `listen.rs` `PerClient` (the tunnels' side, the management host, the plain HTTP port) and the SSH gateway (its 8 unauthenticated connections per client too). No request is cut to make room on the tunnels' side. Other per-client counts (streams on an agent's session, rate limits, device logins, UDP flows) still use the /64.

## Verification

T08: reproduced failing by the auditor on `a8255a0`. On `31b9b38`, `a_few_clients_that_asked_once_cannot_hold_every_place`, `only_a_connection_without_a_request_under_way_gives_way` (replaces T07's `a_connection_that_has_asked_keeps_its_place`, which asserted the flaw) and `on_a_side_with_a_limit_requests_that_never_finish_give_way_too` pass in the auditor's three full runs and the reviewer's.

Reviewer (`turns/T08/REVIEW.md`): the management host's fix is verified; an agent's session and an open terminal can't be cut, and a cut request leaves nothing half done. What remains there is SEC-083.

**Not fixed on the tunnels' side** (fixer and reviewer agree, by reading; no test yet): at the defaults (10,000 places, 64 a client, `body_idle_timeout_secs` unset) 157 /64s, one /56, each keeping 64 requests whose bodies never finish hold every place. Against someone else's application it takes one byte a connection a minute (the 60 s wait for an answer otherwise ends the request); with a tunnel of the attacker's own it takes nothing (their application trickles, or answers 101, which takes the connection out of both lists for good). That is the finding's effect at nearly the finding's cost, so the finding stays open at High. What it should do now: one network allocation must not be able to hold every place of the tunnels' listener with requests that never finish; T09 writes the test and tries a fix; a documented number that changes goes to the owner.

T09: tests written and reproduced failing by the auditor on `30e2e01`: `listen.rs` `one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish` and `one_network_cannot_hold_every_tunnel_place_with_upgrades_of_its_own` (two /64s of one /48 hold the places; a newcomer is not answered in 5 s; a slow download from another network is a control that must be served to its end). `four_networks_within_their_shares_still_hold_every_tunnel_place` passes and records the remainder: as many separate networks as there are places, each within its share, still fill the listener.

T09: both tunnels'-side tests pass, and `four_networks_within_their_shares_still_hold_every_tunnel_place` still passes unchanged (the auditor's three full runs and the ignored browser run on `171f677`; the reviewer's run). The fixer saw both tests fail again with the key put back to /64. Reviewer: verified, with a concern for the owner: carriers that number many subscribers out of one /48 now share 64 connections, as everyone behind one IPv4 address already did. Measured with the turn's other data-path fixes (`turns/T09/FIXES.md`).
