# SEC-040 A hostile server writes forged lines and escape sequences into the agent's log

- **Severity**: Info (only at debug level; the server is already trusted with the traffic)
- **Status**: verified (T05)
- **Found**: T05, by test (candidate T05-1; lead LR-12 from T02's review)
- **Breaks**: ISO-A6 (the agent bounds what it accepts from the server) · ASVS 16.4.1 · CWE-117
- **Attacker**: T5, a hostile or compromised server; an agent logging at debug level
- **Where**: `crates/magicpipes-cli/src/agent/forward.rs:128`, `:138`, `:147` (`%peer`, the text as sent)

## What happens

The `peer` a server sends with a data stream is a client address for the log. A value with a newline, a forged `ERROR` entry and escape sequences gives `agent.log` a line of its own that reads as the agent's, and the sequences reach whoever `tail`s the file in a terminal.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_hostile_server_cannot_write_lines -- --ignored
```

## What it should do

The agent logs a `peer` that parses as a socket address, and otherwise a value with control characters escaped (`?peer`), on its own entry's line. Other server-sent text the agent logs with `%` gets the same.

## Fix

`5625daf`: the agent's log formats every field and message with control characters escaped.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
