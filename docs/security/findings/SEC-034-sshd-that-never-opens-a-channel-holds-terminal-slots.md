# SEC-034 A machine's sshd that never answers the channel request holds a browser terminal slot for good

- **Severity**: Low (one member can use up another person's terminals, and with enough visitors
  the server's; nothing is read)
- **Status**: verified (T05)
- **Found**: T04, by the reviewer (candidate T04-R-1); the auditor read the path
- **Breaks**: ISO-Q5 (a silent peer holds more than its own place) · `CLAUDE.md` "Bound everything" · ASVS 2.4.1 ·
  CWE-400
- **Attacker**: T2 Mallory, who owns an SSH tunnel that Carol may reach (scenario S4) and runs her
  own SSH server on that machine
- **Where**: `crates/magicpipes-server/src/data/terminal.rs` `log_in`: `connect_stream` and
  `authenticate_openssh_cert` are under `LOGIN_TIMEOUT`; `channel_open_session`, `request_pty` and
  `request_shell` (the last three awaits) have no timeout

## What happens

Mallory's server completes the SSH handshake, accepts the certificate, answers keepalives and
never answers `CHANNEL_OPEN session`. The terminal has already taken one of Carol's 8 slots
(`MAX_PER_PERSON`) and one of the server's 256 (`MAX_TERMINALS`). While it waits, the WebSocket
isn't read, so closing the tab doesn't end it, and the loop that re-checks access and expiry
hasn't started, so revoking Carol doesn't either. It lasts until Mallory's agent goes. After
eight tries Carol can open no browser terminal to any machine.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_machine_that_never_opens_a_channel -- --ignored
```

Reproduced by the auditor on `ddc51d4`. As first written: No test yet. An SSH server (russh, in the harness) as the tunnel's target that accepts any
certificate and ignores channel opens; Carol opens nine terminals, closing each WebSocket after
two seconds; today the ninth gets `busy`. Control: a real `sshd` still gives a shell.

## What it should do

Everything `log_in` waits for from the machine is under one deadline (`LOGIN_TIMEOUT`), and a
terminal that hasn't started frees its slot when its WebSocket closes or the deadline passes.

## Fix

`4e2e67d`: everything a terminal's start waits for from the machine is under one 20-second deadline, and the WebSocket is read meanwhile, so a closed tab frees the slot. Access is checked once more before the terminal is ready.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
