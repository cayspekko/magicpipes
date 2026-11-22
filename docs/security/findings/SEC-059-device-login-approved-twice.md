# SEC-059 A device login approved twice at once makes two enrollments

- **Severity**: Info (a person's own double submit; the second enrollment's secret is never shown, but its row counts toward their machines for an hour)
- **Status**: verified (T06)
- **Found**: T06, by test (candidate T06-32; lead LR-21 from T03's review)
- **Breaks**: CWE-362 · ASVS 2.3.3 (a step happens once)
- **Attacker**: none
- **Where**: `crates/magicpipes-server/src/control/device.rs:180-204`: `answer_device_login` checks under the lock, releases it, creates the enrollment, then marks the login approved

## What happens

Two approvals of one device login at the same moment each create an enrollment. The second is listed nowhere, counts toward `max_agents_per_user`, and is deleted after `enrollment_ttl_secs` at the next enrollment.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_login_approved_twice -- --ignored
```

## What it should do

One approval wins and makes one enrollment; the other is told the login was already answered.

## Fix

`276e984`: a device login is answered once; a second approval at the same moment is told so.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).
