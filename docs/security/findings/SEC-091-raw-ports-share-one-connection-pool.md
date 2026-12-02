# SEC-091 Raw TCP port tunnels share one pool of connections with no share per client or per machine: one member's machines can hold them all

- **Severity**: Medium (one member stops every other tenant's TCP port tunnels for as long as they hold the connections; HTTP tunnels, SSH and the management host are not affected)
- **Status**: open. **The owner decided on 2026-12-02 to add the limits** (a share per member and a limit per visitor address, as settings; ledger "Decided after the final report"); not built yet. A test records the finding since T10 (it fails and stays ignored)
- **Found**: T09, by the fixer (a sibling of SEC-077) and confirmed by the reviewer (candidate T09-R-2)
- **Breaks**: ISO-Q1 · ASVS 15.2.2, 2.4.1 · API Security API4 · CWE-770
- **Attacker**: T2, a member with a few enrolled machines; or T1 against a member's `--allow-any` port tunnel whose application holds connections
- **Where**: `crates/magicpipes-server/src/data/ports.rs:215`: every accepted connection on any port takes a permit from one semaphore for the whole server (`data/mod.rs:352`, `[ports] max_connections`, default 10,000, `config.rs:891`), holds it for the connection's life, and `tcp_idle_timeout` is off by default

## What happens

There is no share per client of the port connections. What limits a client is only its share of streams on the agent it reaches, and the attacker owns that agent and its application, which never closes. With 4 connections of 224 streams per machine, about 6 to 12 machines (or many client addresses against one machine) hold all 10,000 places. Every other agent's TCP port tunnel then refuses new connections ("too many open port connections").

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust -- --ignored one_members_port_tunnel_cannot_hold_every_port_connection
```

Reproduced by the auditor on `fb5f342` (T10): it fails, and stays ignored as the record. As first written: No test yet (by the fixer's and the reviewer's reading). Proposed by the reviewer: `trust`, with `[ports] max_connections = 8` and two members: Eve adds a TCP tunnel whose application accepts and never closes, and holds 8 connections to it; Ann's TCP tunnel must still accept a connection within a few seconds. Control: Ann connects before Eve's 8.

## What it should do

One client address, and one machine's tunnels, hold at most a share of the server's port connections, as on the other listeners.

## Fix

## Verification
