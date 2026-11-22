# SEC-053 A writable web terminal still reads the agent's tokens from the agent's own environment

- **Severity**: Info (EXC-03 already gives a key holder the agent's user; SEC-042's remainder)
- **Status**: fixed (T06) for agents the CLI starts; reviewer verified by reading. **Its test runs on Linux only and was not run.** `agent run` in the foreground keeps its environment: the README now says so
- **Found**: T05, by the reviewer (candidate T05-R-6, on SEC-042's fix)
- **Breaks**: ISO-A3 · the README's statement since SEC-042 that the program runs without the agent's tokens · CWE-526
- **Attacker**: whoever holds a `--write` link, on Linux
- **Where**: `crates/magicpipes-cli/src/agent/shell/session.rs` removes `SECRET_VARS` from the child only; the agent process keeps `MAGICPIPES_TOKEN` and `MAGICPIPES_API_TOKEN`, and a child of the same user reads `/proc/$PPID/environ`

## What happens

The program a writable terminal starts can read its parent's environment on Linux, so the enrollment token and a person's API token are still within reach of a key holder.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_writable_terminal_cannot_read_the_agents_tokens -- --ignored   # Linux only; returns at once elsewhere
```

**Not reproduced**: the test runs on Linux only and this audit ran on macOS. As first written: No test yet. On Linux, a writable terminal runs `tr '\0' '\n' </proc/$PPID/environ`; the test is skipped elsewhere.

## What it should do

The agent removes its secret variables from its own environment once it has read them, before it starts any thread or program; or, if that can't be done safely, EXC-03 and the README say a key holder has everything the agent's user has, its tokens included.

## Fix

`2334ed7`: an agent the CLI starts (detached, or by take-over) has the secret variables removed from its own environment.

## Verification

T06: by reading only (`turns/T06/REVIEW.md`). The test returns at once on macOS.
