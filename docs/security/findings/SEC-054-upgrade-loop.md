# SEC-054 A server allowed to upgrade an agent can keep it downloading, installing and rolling back

- **Severity**: Low (only with the user's `--allow-remote`, EXC-16; never a downgrade or an unsigned binary)
- **Status**: verified (T06)
- **Found**: T05, by the reviewer (candidate T05-R-7); by reading, not run
- **Breaks**: ISO-A6 (the agent bounds what it accepts from the server) · ASVS 15.2.2 · CWE-400, CWE-799
- **Attacker**: T5, a hostile server, against an agent whose user allowed remote upgrades
- **Where**: `crates/magicpipes-cli/src/agent/upgrades.rs` (`ASK_COOLDOWN`, 60 s, counted from the ask's start); `agent/takeover.rs` (`READY_WITHIN`, 60 s, then the new agent is stopped and the old one stays)

## What happens

The server asks for an upgrade, then refuses the new agent's connection; after a minute the agent rolls back, and the next ask is taken at once. About one download of up to 256 MiB, a disk write and a process start a minute, without end.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust an_upgrade_rolled_back_is_not_asked_for_again -- --ignored
```

Reproduced by the auditor on `dfd24f0`. As first written: No test yet. `HostileServer` with remote upgrade allowed asks again after every rollback; count the downloads `FakeRelease` serves in a few minutes (with the test's shortened waits).

## What it should do

After an upgrade that was rolled back, the agent waits longer before the next one the server asks for (a back-off that grows, reset by a successful upgrade or by the user's own `--upgrade`).

## Fix

`35b9d8b`: an upgrade the server asked for that failed or was rolled back makes the agent wait before the next (10 minutes, doubling to 24 hours), until one succeeds or the user upgrades.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
