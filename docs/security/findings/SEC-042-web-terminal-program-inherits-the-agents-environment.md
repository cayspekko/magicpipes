# SEC-042 A web terminal's program inherits the agent's environment, tokens included

- **Severity**: Low (a writable terminal is a shell as the agent's user already, EXC-03; this adds what isn't on disk: an enrollment token and a person's API token in a container's environment)
- **Status**: verified (T05) for what the program is given; what a writable terminal can still read from the agent itself is SEC-053
- **Found**: T05, by test (candidate T05-3; lead L23)
- **Breaks**: ISO-A3 (the program gets no secret of the agent's) · ASVS 13.3.1 · CWE-526
- **Attacker**: whoever a terminal's program shows its environment to: a visitor of a public read-only terminal whose program prints it, the holder of a writable link
- **Where**: `crates/magicpipes-cli/src/agent/shell/session.rs:281-285`: `CommandBuilder` starts from the agent's whole environment; `TERM` and `COLORTERM` are set, nothing is removed

## What happens

With `MAGICPIPES_TOKEN` and `MAGICPIPES_API_TOKEN` in the agent's environment, as a container's `agent run` has them, a read-only terminal whose program prints `env` shows both to anyone.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_web_terminal_starts_nothing -- --ignored
```

## What it should do

The program is started without the agent's own secrets: every `MAGICPIPES_*` variable that carries a token, key or code is removed from its environment (and from any other program the agent starts: checks, `--command` targets if there are any). The rest of the environment stays, since people rely on `PATH`, `HOME` and their own variables.

## Fix

`344dec6`: `MAGICPIPES_TOKEN` and `MAGICPIPES_API_TOKEN` are removed from the environment of a web terminal's program and of the browser the CLI opens.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
