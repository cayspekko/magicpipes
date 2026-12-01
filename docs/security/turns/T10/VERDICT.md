# T10 verdict: closure

Auditor, 2026-11-30, on `claude/magicpipes-security-audit-d49c74`. Base `1efb5a7`, head before
this commit `d73d320` (the review; product code as of `bfe474e`). The last turn: the audit
stops here, and `docs/security/FINAL-REPORT.md` says what is open.

## What the turn established

- **The failed run of T09 is explained, and the suite is reliable again.** The flood test that
  T09's fix un-ignored uses up this Mac's network buffers for a moment, and whatever sends on
  loopback beside it then fails with ENOBUFS: a 64 MiB download run beside it was cut 12
  times, each time with that error, and no other test causes one. The flood test now runs
  alone in its own test binary (`tests/flood.rs`); it is still part of `cargo test
  --workspace`, still not ignored, and no assertion changed.
- **SEC-092 and SEC-093, found by T09's review, are tested and fixed.** A sign-in that is
  refused because its provider went now changes nothing on the account; a sign-in rule of a
  kind this release doesn't know is skipped, and saving the rules no longer deletes it.
- **SEC-091 (Medium) is confirmed by a test and stays open for the owner.** With `[ports]
  max_connections = 8`, one member's port tunnel holds all eight and another member's TCP
  tunnel refuses its visitor. The fix is a share per client and per machine: a new documented
  number.
- **SEC-082's figure, both directions, one connection, on macOS**: 103 to 112 MiB against the
  documented 184, now that the test's stand-in agent waits out a shortage as the real agent
  does. Linux is still not measured.
- **Nothing in T09's review is shown wrong** by this turn's tests (the reviewer's answer to
  the one question asked of it). One sentence is refined: on a Mac, one tunnel's flood can
  starve other senders of buffers (lead LR-63).

## Gates (run by the auditor on `bfe474e`; `d73d320` adds only the review)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `cargo deny check` | passes (advisories, bans, licenses, sources ok) |
| `cargo test --locked --workspace --no-fail-fast` | **passes in three of three full runs**: server unit 336 passed / 3 ignored, `trust` 110 / 17, `flood` 1, `e2e` 87 / 8, CLI unit 67, core 54 |
| `cargo test -p magicpipes-cli --test e2e browser_ -- --ignored` | 6 passed (Chrome) |
| `trust -- --ignored --test-threads 1` | 7 passed: five Chrome tests (SEC-012's three, the management host's, SEC-013's) and two measurements (SEC-082, both within the documented 184 MiB). 10 failed, as recorded, each the record of an open finding or of what an exception costs: SEC-007, SEC-009 (two), SEC-014, SEC-049's port, SEC-055, SEC-080, SEC-081's two providers, SEC-090, SEC-091 |
| `magicpipesd -- --ignored` | 3 failed, as recorded: SEC-062's registry lock, SEC-067, and SEC-092's original test (at its stage, not at the finding: above) |

## Findings

| Finding | Severity | After T10 |
|---|---|---|
| SEC-091 | Medium | open, for the owner; a test records it (fails, stays ignored) |
| SEC-092 | Low | verified by the fixer's test and the reviewer; its original test fails at its stage and stays ignored |
| SEC-093 | Info | verified |
| SEC-082 | Medium | fixed; the documented bound held in every case on macOS (T08 to T10); not measured on Linux; EXC-22 |

**SEC-092's test, and the auditor's decision.** The test author's test removes the provider
with a database trigger. With the fix, that trigger runs inside the sign-in's transaction and
is rolled back with it, so the test's own check that "the provider went" fails, while what the
finding asks (the account unchanged) holds. The fixer left the test alone, as it must, and
wrote one with the same trigger that asserts the finding; the reviewer confirmed that test
fails on the old code and without the final check, and checked against SQLite that a removal
from a second connection makes the sign-in fail and change nothing. The audit's rule says a
finding is verified when its test passes for the auditor. This one's can't, under any fix
that does what the finding asks, so the auditor records it as verified on the fixer's test
and the reviewer's reading, and says so here and in the ledger. No test author ran after the
fix; the test stays ignored with a reason that is now out of date, and should be rewritten to
delete the provider before the call.

Open at the end of the audit. High: none. Medium: SEC-091, SEC-007, SEC-009 (the owner's);
SEC-050 and SEC-051's Windows half (deferred: no Windows); SEC-014 (EXC-13, proposed). Low and
Info: SEC-049's port, SEC-055, SEC-062's registry lock, SEC-067, SEC-075, SEC-078, SEC-080,
SEC-081's two providers, SEC-084, SEC-090; SEC-053 never tested.

## Duties

- **Trust test author**, one run: tests only (every hunk in a product file is inside its test
  module); the flood test moved to its own file with its assertions verbatim.
- **Fixer**, one run: two commits; one `#[ignore]` removed (SEC-093's); one test call gained
  an argument; SEC-092's test untouched. No wire, schema or dependency change.
- **Reviewer**, one run: changed only `REVIEW.md`.
- **Auditor**: reproduced the three new tests failing before the fixer started; reran the
  gates; wrote only under `docs/security/`.

## Not done

- A rewrite of SEC-092's original test; a two-process check of its cross-connection case.
- Anything on Linux or Windows; browsers other than Chrome; benchmarks (nothing this turn is
  on the data path).
- The harness's "port never opened" wait ran out once in the fixer's two runs and has not
  been caught with its new output (lead LR-64).

## Completion criteria

1. W1 to W8 each have a verdict: yes (`turns/T01` to `T08`).
2. No ISOLATION invariant `unknown`: yes.
3. No OWASP-COVERAGE row `not assessed`: yes.
4. No Critical or High open; every Medium fixed, excepted or deferred with a reason for the
   owner: yes. Medium open: SEC-091, SEC-007, SEC-009 (the owner's decisions), SEC-050 and
   SEC-051 on Windows (deferred), SEC-014 (EXC-13); SEC-082 fixed, under EXC-22.
5. The gates pass, run by the auditor; the browser tests run: yes: clippy, `cargo deny check` and three of three full test runs pass on the last
   product commit, and the six browser sign-in tests and five Chrome trust tests pass.
6. Every exception has its edges pinned by a test or says why none is possible, and is listed
   for the owner's signature: yes (`EXCEPTIONS.md`; ledger 10). None is accepted.
7. `FINAL-REPORT.md` exists: yes.
