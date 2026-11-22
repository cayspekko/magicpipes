# SEC-063 An RDP page's request split across WebSocket messages is refused

- **Severity**: Info (correctness; no panic, nothing read)
- **Status**: verified (T06)
- **Found**: T06, by test (candidate T06-50; from the mutation tests, L33)
- **Breaks**: the function's own contract (`data/desktop.rs:179`: one message, possibly over several WebSocket messages)
- **Attacker**: none
- **Where**: `crates/magicpipes-server/src/data/desktop.rs:197-199`: a detected length greater than what has arrived falls to `_ => return None` instead of reading more

## What happens

A valid 63-byte request split after any of bytes 8 to 62 is refused (the page gets 400); splits after bytes 1 to 7 work.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_request_split_anywhere -- --ignored
```

## What it should do

A request is read until its detected length has arrived, within `MAX_REQUEST` and the existing timeout.

## Fix

`16aca5b`: a request is read until its stated length has arrived, within the size limit and the timeout.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
