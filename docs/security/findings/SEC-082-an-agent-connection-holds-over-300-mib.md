# SEC-082 One agent connection makes the server hold over 300 MiB, not the 128 MiB the documentation states

- **Severity**: Medium (one member degrades every tenant: the server's memory is shared. At the defaults a member has 25 machines of 4 connections: about 34 GiB if every connection is filled, where the documentation's figure gives 12.8)
- **Status**: open (T08 fix list)
- **Found**: T08, by test (candidate T08-4; lead LR-40, EXC-22)
- **Breaks**: ISO-Q3 · `CLAUDE.md` "Bound everything" and the documented bound (README, `magicpipesd.example.toml`, ARCHITECTURE.md "Bounded resources") · ASVS 15.2.2 · API4 · CWE-770
- **Attacker**: a member with one machine allowed a public tunnel, an application of theirs that sends without end, and four client addresses that open 224 requests and read nothing
- **Where**: not pinned down: the yamux connection window (`crates/magicpipes-core/src/mux.rs:378-382`, `MAX_STREAMS × 256 KiB × 2` = 128 MiB) plus what sits above it for each of 224 streams: the read buffer on the upstream connection, the response on its way to a visitor, and the write buffers toward a visitor who doesn't read. About 1.4 MiB a stream

## What happens

The server's resident memory grew by 333, 342 and 295 MiB in three runs (from 54 MiB) and stayed there after the visitors closed (macOS; what the allocator keeps is not separated from live buffers). The window does fill, and more is held above it.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust one_agent_connection_makes_the_server_hold -- --ignored --nocapture
```

Reproduced by the auditor on `a8255a0`: 53 MiB before, 336 MiB after (282 MiB more), 338 MiB five seconds after the visitors closed.

## What it should do

What one agent connection can make the server hold is bounded, and the documentation states the bound that is true. Either the buffers above the window are brought within the documented 128 MiB (without a cost to throughput: measured), or the documentation and EXC-22 give the real figure per connection, per machine and per member, and the test asserts that figure.

## Fix

## Verification
