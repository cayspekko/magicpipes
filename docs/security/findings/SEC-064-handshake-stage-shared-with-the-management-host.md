# SEC-064 Connections still in their TLS handshake share one count, so the management host isn't counted apart

- **Severity**: High (re-rated in T07; it was Medium in T06). One unauthenticated client stops every tenant: about 157 addresses, which one IPv6 /56 gives, and about 1,000 connections a second. The auditor first read that as more than "one client"; the reviewer's work in T07 showed an ordinary IPv6 allocation is enough
- **Status**: verified (T08)
- **Found**: T06, by the reviewer (candidate T06-R-2); the auditor read the path
- **Breaks**: ISO-Q1, ISO-Q5 · ASVS 15.2.2, 2.4.1 · API Security API4 · CWE-400
- **Attacker**: T1 Eve with about 157 addresses or IPv6 /64s, opening 64 connections each to the public HTTPS listener, never finishing the handshake, and reconnecting every 10 seconds
- **Where**: `crates/magicpipes-server/src/listen.rs:278-295`: `setting_up` (one `Counts`, `max_connections` permits) is taken in `accept` before the side is known and held through `admit` (PROXY header, up to 5 s) and `handshake` (up to 10 s); only then does a connection move to `tunnels` or `site_counts`. `data/ingress.rs:60` serves the management host on the public listener

## What happens

While every setting-up place is held, `accept` takes no connection: every tunnel, the management host and (where it is served there) the agents' gateway are unreachable. The existing test `the_site_and_the_tunnels_count_apart` covers established connections only.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd connections_that_never_finish_their_handshake -- --ignored
```

Reproduced by the auditor on `b8199ab`. As first written: No test yet. A unit test in `listen.rs` with `max_connections = 4`, the PROXY protocol on and `127.0.0.1` trusted: four connections each send a PROXY v1 header naming a different client and then nothing; a fifth connection to the site's name must be answered within 2 seconds. Today it times out.

## What it should do

A connection that hasn't shown which side it is for can't take the last places of both: the management host keeps places of its own through the handshake (for instance by reading the hello's server name before the rest of the handshake, with the short timeout that already exists, and counting from there), and a client address holds fewer places in the handshake than established.

## Fix

`9320450` (not sufficient): a connection that has sent nothing gives way when places run out.

`01e1a7e` (T08): the handshake stage's ticket is dropped as soon as the handshake is done, before the connection takes its place on a side, so an established connection is no longer the oldest entry of the handshake stage's waiting list.

## Verification

T07: reviewer: **not fixed** (`turns/T07/REVIEW.md`, T07-R-1): SEC-064's own test with one established connection kept open fails. The test as written passes (its control connection closes before the flood); T08's test author adds the kept-open connection.

T08: the test now keeps one established connection open across the flood and fails on `a8255a0` (`cargo test --locked -p magicpipes-server --bin magicpipesd connections_that_never_finish_their_handshake -- --ignored`).

T08: verified. The test passes in three full runs by the auditor on `31b9b38` and in the reviewer's run; the reviewer read `serve_with_site` and the sibling paths (`turns/T08/REVIEW.md`). One bounded gap, not a bypass: between the handshake and taking a place (at most 1 s) a connection can't be asked to give way. Measured with SEC-077 (`turns/T08/FIXES.md`): new connections unchanged on macOS and static Linux; `upload_1gib` slower on Linux in both runs, cause not found (lead LR-50).
