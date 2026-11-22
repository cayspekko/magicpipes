# SEC-064 Connections still in their TLS handshake share one count, so the management host isn't counted apart

- **Severity**: Medium (a broken invariant: ISO-Q1 says the management host's places are counted apart). Read by the letter of the scale, "one unauthenticated client stopping every tenant" is High; the auditor rates it Medium because it takes about 157 client addresses (one IPv6 /56) and about 1,000 connections a second, and the documented limits (10,000 connections, 64 per client) allow the same addresses to hold every established connection too. It is first on T07's fix list either way
- **Status**: open (T07 fix list)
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

## Verification
