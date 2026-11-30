# SEC-082 One agent connection makes the server hold over 300 MiB, not the 128 MiB the documentation states

- **Severity**: Medium (one member degrades every tenant: the server's memory is shared. At the defaults a member has 25 machines of 4 connections: about 34 GiB if every connection is filled, where the documentation's figure gives 12.8)
- **Status**: fixed (T08); the documented bound (about 184 MiB a connection) held in every case measured on macOS (largest 130 MiB alone, 176 MiB inside a full suite run), and the test now asserts it. **Not verified on Linux**: the fixer saw the server grow 238 to 257 MiB there in a test with four agent connections and 224 visitors, which neither contradicts nor confirms the per-connection figure (lead LR-59). Under EXC-22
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

`3c1ed58` (T08): hyper's buffers are 64 KiB each way (the read-ahead on the connection to the agent's application and the queue toward a visitor), where they were about 400 KiB; README, both example configurations and ARCHITECTURE.md give the bound above the window: about 184 MiB an agent connection, 736 MiB a machine at the default 4 connections. A request's head, and an application's response head, must now fit in 64 KiB (SEC-084 follows from that).

## Verification

T08: reproduced by the auditor on `a8255a0` (282 MiB more). On `31b9b38` the test passes in the auditor's three full runs and the reviewer's; the fixer measured 123 to 155 MiB in six runs (macOS, debug build). Static Linux, the bench suite: the server's memory after load fell from 56-61 MB to 36-37 MB, with no throughput cost seen. Not verified: the documented 184 MiB is not an upper bound by the reviewer's reading (an agent that never reads uploads adds up to 64 KiB a stream; queued chunks pin their whole read buffer), and the test asserts 160 MiB with visitors that don't fill every buffer. T09: a test in both directions whose number is the documented one, or the documentation follows what it measures.

T09: the test's bound is 184 MiB (the auditor's decision; it failed once at 176 MiB with the old 160). Upload only: 77 to 90 MiB. Both directions with one stand-in agent connection can't be measured: the stand-in agent has no retry for a shortage of buffers and its session ends (`every_buffer_full_holds_no_more_than_the_documented_bound` stays ignored: a harness change nobody made).
