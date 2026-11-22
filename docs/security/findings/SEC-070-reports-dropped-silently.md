# SEC-070 A burst of gateway, terminal, desktop or `connect` reports drops audit entries silently

- **Severity**: Low (connections go unrecorded while the database is slow, and nothing says so; a dropped host-key report leaves a machine's key unpinned until its next session)
- **Status**: fixed (T07): dropped reports are counted, and the count is written to the log and the audit log; the data plane still never waits. Its test ("loses no entry") can't hold as written and stays ignored; the fixer's new test is flaky in a full run (T08). The count is written as `anonymous` (T08)
- **Found**: T07, by test (candidate T07-2; lead LR-26 from T04's review)
- **Breaks**: ASVS 16.3.x, 16.4.x (events are recorded, or their loss is) · ISO-Q3 · CWE-778
- **Attacker**: anyone who can open many connections while the database is busy (a backup holds the store), or a member hiding one `connect` among many
- **Where**: `crates/magicpipes-server/src/data/ssh.rs:41` (`REPORT_QUEUE` 256) and each producer's `let _ = … try_send` (`data/ssh.rs:395`, `data/terminal.rs:242`, `:282`, `:315`, `data/desktop.rs:264`, `:300`, `:305`, `:424`, `data/connect.rs:174`); one consumer writing to SQLite (`control/ssh.rs:148-186`)

## What happens

With the consumer held up, 300 reports for 300 people: 256 written, 44 lost, with no log line and no counter.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_burst_of_reports -- --ignored
```

## What it should do

The data plane still never waits for the database. Reports that don't fit are counted, and the count is written: an audit entry and a warning saying how many were dropped and when, once the queue moves again. A host-key or key-refused report isn't lost for good (it is sent again at the next session, or kept in a slot of its own).

## Fix

`ca7f57e`: every producer goes through `DataPlane::report`; what doesn't fit the queue is counted and written down.

## Verification

T07: reviewer verified with a concern (`turns/T07/REVIEW.md`). `reports_that_dont_fit_are_counted_and_the_count_written_down` passes alone and failed in three of three full runs of the server's unit tests (the reviewer's and the auditor's): the interval's first tick fires at once.
