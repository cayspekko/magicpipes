# SEC-091 Raw TCP port tunnels share one pool of connections with no share per client or per machine: one member's machines can hold them all

- **Severity**: Medium (one member stops every other tenant's TCP port tunnels for as long as they hold the connections; HTTP tunnels, SSH and the management host are not affected)
- **Status**: fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`). The owner decided on 2026-12-02 to add the limits (ledger "Decided after the final report", 5); built on 2026-12-03, see "Fix"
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

Fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), commit `990e8ce`: two shares of `[ports] max_connections`, both settings (`data/ports.rs` `Shares`).

- `max_connections_per_member`: what one member's port tunnels may hold, counted across all their machines; a service agent, which nobody owns, has a share of its own. Unset: a quarter of `max_connections` (2,500 at the default).
- `max_connections_per_client`: what one client address may hold (an IPv6 /48 counts as one, as on the other listeners). Default 256.

A connection past either share is closed at once, counted as refused on the tunnel, and logged at most once every 10 s with a count. README (the limits table), ARCHITECTURE.md ("Security", raw ports) and both example configurations say so.

Measured with `scripts/bench` (release builds, alternating rounds), together with the other changes built after the audit: on macOS and on static Linux nothing got slower by more than two runs of the same build differ. Raw ports on static Linux over six rounds, before and after: one connection 12.4 → 12.5 Gbit/s, four at once 30.9 → 30.8, the other direction 15.5 → 15.1 (±16% on both). The agent's memory is unchanged (6.9 MB idle, 7.4 MB ten seconds after load). Every figure, the lines that differed in one run and not the next, and what was not measured are in the ledger ("Built after the final report").

What it leaves: four members who each fill their quarter, or 40 addresses at 256 each, still fill the pool at the defaults. `magicpipes connect` connections take places from the same pool under their own limit of 64 per person, not under a member's share.

**The test's control changed.** As written in T10, `one_members_port_tunnel_cannot_hold_every_port_connection` required Mallory to hold all 8 of 8 places before Alice tried, which is the finding itself and can't hold once a member has a share. The control now is that Mallory tries for all 8 and holds her share (2); what the test asserts about Alice is unchanged.

## Verification

Not reviewed by the audit's reviewer. By the fixer, 2026-12-03, macOS: `trust` `one_members_port_tunnel_cannot_hold_every_port_connection` (no longer ignored) and the new `one_address_holds_only_its_share_of_port_connections` pass; unit tests `data::ports` `a_member_and_an_address_hold_a_share_of_the_port_connections`, `a_members_share_spans_their_machines_and_comes_back` pass.
