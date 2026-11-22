# SEC-077 A connection that sends one request every 25 seconds keeps its place: 16 addresses hold the management host

- **Severity**: High (one unauthenticated client stops the management host for everyone: with one IPv6 /60, which an ordinary connection has, and about 41 requests a second, nobody reaches the management pages or API, agents that lose their session can't come back, device logins can't be approved, and nobody new can sign in to a private tunnel. For the tunnels' listener it takes 157 /64s, one /56, and about 400 requests a second)
- **Status**: open (T08 fix list)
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

## Verification
