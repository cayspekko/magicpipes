# SEC-043 The agent's lock files take the umask

- **Severity**: Info (the home is 0700, so it matters only where a user made `MAGICPIPES_HOME` themselves with wider access)
- **Status**: verified (T05)
- **Found**: T05, by test (candidate T05-4)
- **Breaks**: `CLAUDE.md` "Filesystem" (state 0600 in 0700 directories) · ISO-A4 · CWE-732
- **Attacker**: T4, another local user who can reach the home: holding the lock keeps the agent from starting
- **Where**: `crates/magicpipes-cli/src/agent/mod.rs:92`, `:133`, `crates/magicpipes-cli/src/client.rs:84`, `:92`: `File::options().create(true)` with no mode

## What happens

Under umask 000, `agent.lock` and `agent-start.lock` are created 0666. Everything else in the home is 0600 and the home 0700.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust the_agents_lock_files -- --ignored
```

## What it should do

The lock files are created 0600 through `platform.rs`, as the other state files are.

## Fix

`36d9621`: the lock files are created 0600 through `platform::open_lock`, and a looser one is tightened.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
