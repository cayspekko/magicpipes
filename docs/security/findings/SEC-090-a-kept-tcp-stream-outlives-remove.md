# SEC-090 A TCP stream a hostile server keeps open still reaches a target after its user removed the tunnel

- **Severity**: Info (the target was the user's choice when the stream opened; what is lost is that `magicpipes remove` cuts a hostile server off at once)
- **Status**: open. **The owner decided on 2026-12-03**: the agent ends a removed tunnel's raw TCP connections itself (ledger "Decided after the final report"); not built yet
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

## Verification
