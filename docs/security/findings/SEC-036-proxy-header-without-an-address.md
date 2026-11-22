# SEC-036 A trusted proxy's PROXY header with no address makes the client count as the proxy

- **Severity**: Low (needs a trusted proxy that sends such headers for relayed clients, and an
  allow-list that includes the proxy's own network)
- **Status**: verified (T05)
- **Found**: T04, by the reviewer (candidate T04-R-3); the auditor read the path
- **Breaks**: `CLAUDE.md` "Client addresses" (an allow-list decides on an address nobody stated) ·
  ISO-Q1 (clients share the proxy's per-client places) · ASVS 4.1.3 · CWE-348
- **Attacker**: T1 Eve, behind a load balancer in `trusted_proxies` that sends `PROXY UNKNOWN`
  (v1) or a v2 header with `AF_UNSPEC` or a Unix address for her connection
- **Where**: `crates/magicpipes-server/src/proxy_header.rs` `client_addr`
  (`client.unwrap_or(peer)`), `parse_v1` (`UNKNOWN`), `read_v2` (`LOCAL`, families 0 and 3); used
  by `data/ports.rs` (allow-lists, per-client limits) and `data/ssh.rs`

## What happens

A connection whose PROXY header names no client address is given the proxy's address. An
allow-list that admits the proxy's network (`10.0.0.0/8` for "internal clients") then admits a
client nobody named, and all such clients share the proxy's per-client limits. The v2 `LOCAL`
command is the proxy's own health check and may keep the proxy's address; the others are relayed
connections of unknown origin.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_proxy_header_without_a_client_address -- --ignored
```

Reproduced by the auditor on `ddc51d4`. As first written: No test yet. `trusted_proxies = ["127.0.0.1"]`, a public TCP port that allows `127.0.0.0/8`;
send `PROXY UNKNOWN\r\n` and then bytes: today they reach the application. Control:
`PROXY TCP4 203.0.113.9 …` is refused, and a port open to everyone still takes the unknown one.

## What it should do

A relayed connection with no client address matches no allow-list (it reaches only what is open
to every address) and doesn't count as the proxy for per-client limits.

## Fix

`1355795`: a PROXY header that names no client (v1 `UNKNOWN`, v2 with no address family or a Unix address) gives the unknown client `[::]:0`, which matches only an allow-list open to every address and isn't a trusted proxy; v2 `LOCAL` keeps the proxy's address.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
