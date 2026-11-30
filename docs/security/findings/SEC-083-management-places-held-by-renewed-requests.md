# SEC-083 Holding every place of the management host takes 512 small requests a second on kept connections, and cuts every request over 2 s while it lasts

- **Severity**: Medium (one unauthenticated client keeps newcomers off the management host for as long as it keeps a small flood going: nobody new signs in, an agent that lost its session can't come back, and a request that takes over 2 s is cut. Tunnels' traffic and sessions already open are not touched. The reviewer proposed Low; the auditor rates it Medium because the rate is small and needs no new connections)
- **Status**: verified (T09). A changed behaviour for the owner to confirm (ledger 9m): under contention the management host may close a connection whose requests have followed each other for over 2 s without a 2 s pause, even if its current request just began
- **Found**: T08, by the reviewer (candidate T08-R-1, on SEC-077's fix `4410997`)
- **Breaks**: ISO-Q1, ISO-Q5 · ASVS 15.2.2 · API Security API4 · CWE-400
- **Attacker**: T1 Eve, unauthenticated, with 16 IPv6 /64s (one /60) or 16 IPv4 addresses, and 1,024 kept TLS connections
- **Where**: `crates/magicpipes-server/src/listen.rs` `Answering::call` (`:185`) and `busy` (`:359`) record when a request began; `make_room` (`:339`) cuts the oldest past `BUSY_GIVES_WAY` (2 s, `mgmt/mod.rs:261`); `place` (`:581`) drops a newcomer when no connection is idle or past 2 s

## What happens

SEC-077's fix lets a request under way on the management host keep its place for 2 s when places run out. A request's age starts again with each request, and starting one needs no new connection: each of the attacker's connections trickles a body to a public endpoint that reads one (`POST /login`, `/api/v1/device`) and, about every 2 s, sends the body's last bytes and the next request's head in one write. So every place stays "under way and younger than 2 s" at 512 plain requests a second over 1,024 kept connections. FIXES.md and ARCHITECTURE.md say "512 new requests a second, each needing a new TLS handshake"; no handshake is needed.

While that runs: a newcomer that finds every place busy is closed right after its handshake; a legitimate request over 2 s is cut (a sign-in callback waiting for its provider, up to 12 s; a test mail or webhook, up to 10 s; adding a provider; the desktop script on a slow link). An agent already connected and a terminal already open are unaffected.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored requests_renewed_on_kept_connections
```

Reproduced by the auditor on `30e2e01` (each of the two kept connections had seven answers; the newcomer was not answered in 5 s). As first written: No test yet. Proposed by the reviewer: in `listen.rs`, a side with two places and `busy_gives_way_after` 1.5 s; two connections each send `POST … content-length: 4` and `ab`, then every second `cd` and the next half request in one write; a newcomer must still be answered within 5 s. Expected to fail.

## What it should do

Holding every place of the management host should cost an attacker something a per-client limit can see: a request rate per client on the management host, or a share of places per client that shrinks when places run short, or counting an IPv6 client by a wider prefix when places run short. Which, and whether to accept it as documented at its true cost, is the owner's. Either way ARCHITECTURE.md's wording ("new requests", "a new TLS handshake") is corrected.

## Fix

`b7aadb0` (T09): on the management host a connection's busy time counts from the first of the requests it made without a pause of at least 2 s between an answer's end and the next request, so renewing a request on a kept connection no longer keeps a place. Holding every place now takes a new connection, with its TLS handshake, per place every 2 s, within each network's share of 64. ARCHITECTURE.md's wording is corrected.

## Verification

T09: `requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side` passes (the auditor's three full runs and the ignored browser run on `171f677`; the reviewer's run). Reviewer: verified; lock order and bounds read.
