# SEC-065 The DNS responder has one global rate, so one address can starve the certificate authority's validation queries

- **Severity**: Medium (one unauthenticated address degrades every tenant where the server answers DNS-01 itself: new wildcard and base-domain certificates fail at once, and existing ones expire if it is kept up through the renewal window)
- **Status**: verified (T07); what remains is stated: forged queries for a name with a live challenge use the whole rate, and a few sources reconnecting quickly can push out a resolver's TCP connection
- **Found**: T06, by the reviewer (candidate T06-R-3; lead L31); the auditor read the lines
- **Breaks**: ISO-Q1, ISO-Q5 · `CLAUDE.md` "One public client must not be able to use up a resource shared with others" · ASVS 15.2.2, 2.4.1 · API4 · CWE-770
- **Attacker**: T1 Eve from one address (forged sources work too): about 400 UDP queries, then 200 a second; or 32 idle TCP connections
- **Where**: `crates/magicpipes-server/src/certs/dns.rs:42-43` (`RATE` 200 a second, `BURST` 400, one bucket for everyone, `allow` at `:143`, checked for every UDP packet and TCP query); `:38` `MAX_TCP_CONNECTIONS` 32 with no share per client, each held up to 8 queries and 10 seconds of idling apiece

## What happens

The responder answers anyone on port 53 from one token bucket. A steady 200 queries a second from one address uses all of it, and the certificate authority's resolvers get no answer, so DNS-01 orders fail. Thirty-two idle TCP connections from one address shut out DNS over TCP.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd one_sources_flood_of_udp_queries -- --ignored
cargo test --locked -p magicpipes-server --bin magicpipesd one_address_with_every_idle_tcp_connection -- --ignored
```

Reproduced by the auditor on `b8199ab`. As first written: No test yet. Unit tests in `certs/dns.rs`: from one UDP socket send 401 queries without reading, then a query from a second socket must be answered within a second; 32 idle TCP connections from one address, then another connection's query must be answered.

## What it should do

A share per source network within the total, for UDP and TCP both, in a fixed-size table (forged sources can then use up only shares, never the queries for names that have a challenge waiting: a query for a name with a live challenge is answered first). The reflection bound (answers are no larger than queries need) stays.

## Fix

`3f2d528`: a share of the rate per source, a reserve for queries about a live challenge, and a share of TCP connections per source, in a fixed-size table.

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); the auditor reran this finding's test on `c3310ae` (`turns/T07/VERDICT.md`). On macOS the UDP test passes through the reserve, not the share (one loopback address).
