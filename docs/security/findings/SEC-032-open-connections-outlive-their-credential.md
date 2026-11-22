# SEC-032 An open terminal, desktop or `connect` connection outlives the session or pass that opened it

- **Severity**: Low (needs an earlier theft of a session or pass; every revocation still ends it)
- **Status**: verified (T04); `needs-bench` on Linux. A consequence for API tokens is the owner's to confirm; the same gap for ordinary streaming responses is SEC-035
- **Found**: T04, by test (candidate T04-1; lead L19)
- **Breaks**: ISO-I6 · ASVS V7 (7.3.2, absolute lifetime) · CWE-613
- **Attacker**: someone who held a session or pass briefly and opened a terminal, desktop or connection
- **Where**: `crates/magicpipes-server/src/data/terminal.rs:287-291`, `data/desktop.rs:65-72`,
  `data/connect.rs:106-111`, `:186-194` (re-checked on a publish for access and `valid_after`,
  never for expiry); `mgmt/terminal.rs` doesn't pass the session's expiry on

## What happens

With `session_max_age_secs = 20`, after the session is refused by `/account`, the terminal still
runs commands, the desktop still echoes and the `connect` connection still carries bytes. The
same for an API token's 15-minute pass, by reading: the README says revoking the token stops it
within 15 minutes, but an open connection goes on.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust an_open_terminal_desktop_or_connection -- --ignored
```

## What it should do

An open terminal, desktop or `connect` connection ends when the session or pass that opened it
expires, without a timer per connection that isn't bounded and without waiting on the traffic
threads.

## Fix

`54ed7b6`: one timer per open terminal, desktop and `connect` connection, at the session's or pass's expiry; and a WebSocket to a private tunnel ends at its tunnel cookie's expiry. **Consequence**: a `magicpipes connect` connection opened with an API token ends with its short pass, 5 to 15 minutes after it opened; 0.2.0 let it run. The alternatives (a longer pass, or following the token instead of the pass) are the owner's.

## Verification

T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`). The WebSocket part has no test (T05's test author).
