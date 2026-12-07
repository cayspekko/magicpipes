# SEC-090 A TCP stream a hostile server keeps open still reaches a target after its user removed the tunnel

- **Severity**: Info (the target was the user's choice when the stream opened; what is lost is that `magicpipes remove` cuts a hostile server off at once)
- **Status**: fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), `7021010`. The owner decided on 2026-12-03 that the agent ends a removed tunnel's raw TCP connections itself (ledger "Decided after the final report")
- **Found**: T09, by test (candidate T09-4; lead LR-48)
- **Breaks**: ISO-A1 at its edge · CWE-672
- **Attacker**: T6, a hostile or compromised server, through streams it opened before the removal
- **Where**: `crates/magicpipes-cli/src/agent/forward.rs:236-240`, on purpose: "Raw TCP connections keep going, as they always have"; the agent leaves ending them to the server

## What happens

For an HTTP tunnel, the agent cancels its streams when the tunnel is removed. For a TCP tunnel it doesn't: a request written on a kept stream half a second after the removal was answered by the old target, and the stream was still open ten seconds later. An honest server closes these streams; a hostile one need not.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust -- --include-ignored a_kept_
```

Reproduced by the auditor on `30e2e01` (the HTTP case passes, the TCP case fails).

## What it should do

The owner decides: the agent ends a removed tunnel's raw streams itself (a `remove` then means what it says, at the cost of connections that today survive a tunnel being added again), or the documentation says that a removal ends new connections only.

## Fix

After the audit (`7021010`; reviewed after the audit, `turns/after-audit/REVIEW.md`):

- The agent's table gives each tunnel a second signal, `removed` (`agent/tunnels.rs`), beside
  `ended`. It fires when the tunnel is removed (`magicpipes remove`, the server's "tunnel
  removed", a declared tunnel taken away) or withdrawn (the agent refuses what the server made
  of it), and not when the tunnel is added again over itself.
- `agent/forward.rs` `pipe` ends a raw connection on `removed`, where it used to wait for the
  server alone; an HTTP connection still ends on `ended`, as before.
- A UDP flow (`agent/udp.rs`) ends on `removed` too. The finding names TCP; a flow a hostile
  server keeps is the same gap, so the same decision was applied (for the owner to confirm).
- A tunnel added again over itself (the same `add` with other settings) keeps its raw
  connections, as the owner asked.

Tests: `trust` `a_kept_tcp_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again`
(un-ignored), `a_tcp_stream_outlasts_its_tunnel_being_added_again_and_ends_with_its_removal`,
`a_kept_udp_flow_reaches_nothing_once_its_tunnel_is_removed` (fails without the change: the
target answered a datagram sent after the removal); the agent's
`a_removed_tunnels_raw_connections_end_and_one_added_again_over_itself_keeps_them`, which needs
no clock.

Measured with `scripts/bench` (release builds, alternating rounds), together with the other changes built after the audit: on macOS and on static Linux nothing got slower by more than two runs of the same build differ. Raw ports on static Linux over six rounds, before and after: one connection 12.4 → 12.5 Gbit/s, four at once 30.9 → 30.8, the other direction 15.5 → 15.1 (±16% on both). The agent's memory is unchanged (6.9 MB idle, 7.4 MB ten seconds after load). Every figure, the lines that differed in one run and not the next, and what was not measured are in the ledger ("Built after the final report").

## Verification

After the audit: not verified. Nobody but the author has reviewed this change.
