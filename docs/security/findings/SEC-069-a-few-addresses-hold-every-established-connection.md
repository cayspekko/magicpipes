# SEC-069 About 157 client addresses hold every connection place of the public listener

- **Severity**: Medium (every tenant's tunnels are unreachable while the attacker reconnects every 30 seconds; the management host has places of its own once a connection is established). The arithmetic is the documented limits' own (10,000 places, 64 per client address); see SEC-064 for the same in the handshake and for how the auditor reads the scale
- **Status**: verified (T07) for connections that have sent nothing; a connection that sends one request keeps its place: SEC-077 (High)
- **Found**: T07, by test (candidate T07-1; lead LR-42 from T06's review)
- **Breaks**: ISO-Q1 · ASVS 15.2.2, 2.4.1 · API4 · CWE-400, CWE-770
- **Attacker**: T1 Eve with about 157 addresses or IPv6 /64s (one /56), each holding 64 connections that send no request, reconnecting every `header_read_timeout` (30 s)
- **Where**: `crates/magicpipes-server/src/listen.rs` `admit`, `client_slot`: `max_per_client` per address within one `max_connections` count; a connection that has sent nothing counts like one that is serving

## What happens

At test size (4 places, 2 per client) two addresses holding idle connections shut out a third client's request. At the defaults that is 10,000 / 64 = 157 addresses.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_few_addresses_cannot_hold_every_established -- --ignored
```

## What it should do

When the listener's places run out, a connection that hasn't yet sent a request (or finished its handshake: SEC-064) gives way to a new one, the one that has waited longest first, so clients that speak at once get through and the documented numbers don't change. If that can't be had without a cost on the accept path, the limit goes to the owner as an exception (EXC-26).

## Fix

`9320450`: when a listener's places run out, the connection that has waited longest without sending a request gives way to the newcomer. No documented number changed. `needs-bench`: new connections measured 4% slower on macOS (±3%), not run again.

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); the auditor reran this finding's test on `c3310ae` (`turns/T07/VERDICT.md`).
