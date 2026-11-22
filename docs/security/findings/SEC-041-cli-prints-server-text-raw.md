# SEC-041 `magicpipes connect` writes a server's escape sequences to the terminal

- **Severity**: Low (a server the user chose can retitle the window, clear the screen and put its own text on a line of its own, such as an instruction to run a command)
- **Status**: verified (T05, T06)
- **Found**: T05, by test (candidate T05-2; lead LR-28 from T04's review)
- **Breaks**: ISO-A6 · ASVS 1.2.x (output encoding for the context: a terminal) · CWE-150
- **Attacker**: T5, a hostile server the user points `connect --server` at, or the one they are enrolled with
- **Where**: `crates/magicpipes-cli/src/connect.rs:118-124` (`error_from` keeps `error.message` as sent), `crates/magicpipes-cli/src/main.rs:413` (`eprintln!("Error: {}", e.message)`). Other commands print server text the same way (`add` prints `public_url` and RPC errors): not tested

## What happens

A 401 whose message holds OSC 0, `ESC[2J`, a cursor move and `\r\n` followed by a fake instruction is written to stderr as it is.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust magicpipes_connect_shows_no_terminal -- --ignored
```

## What it should do

Text from a server is shown with control characters removed or escaped, at the one place the CLI prints an error and wherever it prints a server's strings (`public_url`, hostnames, messages), so no command prints them raw. `--json` output is JSON-escaped already.

## Fix

`452231f`: one helper escapes control characters and bidirectional overrides in everything the CLI prints from a server (errors, `login`, `add`, `list`, `status`, `remove`, `probe`). `--json` is unchanged.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).

T06: the remaining string has a test, `trust` `magicpipes_status_shows_no_terminal_controls_from_a_stored_agent_id` (fails on `dfd24f0`); on T06's fix list.

T06, `eac4784`, `13a2f64`: `status` escapes the stored server, agent id and start time, and `login` keeps only an answer with the characters a server's answer has. T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
