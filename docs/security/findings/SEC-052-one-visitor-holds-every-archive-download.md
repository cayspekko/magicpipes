# SEC-052 One visitor holds every archive download of an agent

- **Severity**: Low (availability of one feature, for every served folder of that agent)
- **Status**: open (T06 fix list)
- **Found**: T05, by the reviewer (candidate T05-R-5); the auditor read the lines
- **Breaks**: `CLAUDE.md` "One public client must not be able to use up a resource shared with other tunnels" · ISO-Q1 · ASVS 15.2.2 · CWE-400
- **Attacker**: T1 Eve, on any public `--serve` tunnel
- **Where**: `crates/magicpipes-cli/src/agent/serve/archive.rs`: `SLOTS`, one semaphore of 8 for the whole agent, with no share per client or per tunnel; a client that reads nothing keeps a slot for 30 seconds or more (`SEND_TIMEOUT`, `RATE_GRACE`) and can ask again

## What happens

Eight archive requests that are never read take every slot; archive downloads then answer 503 on every tunnel the agent serves, for as long as she repeats.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust one_visitor_cannot_hold_every_archive -- --ignored
```

Reproduced by the auditor on `dfd24f0`. As first written: No test yet. Eight stalled archive requests from one client address, then a ninth from another client (another address, or another tunnel of the agent) must get its archive. The agent sees the server's `peer` for a stream.

## What it should do

A client address and a tunnel each get a share of the slots, so one of either can't hold them all. The agent stays small: no table that grows with clients.

## Fix

## Verification
