# Audit ledger

The audit's only memory. The auditor updates it at the end of every turn, and every role reads it
first. If this file and anything else disagree, this file is wrong: fix it before going on.

## Now

- **Turn**: 0 of 10. The plan is written; nothing has been tested, changed or reviewed.
- **Next**: T01, workstream W1 (authorization and tenancy).
- **Branch**: `claude/security-audit-sase-plan-4e61ec`, based on `cb242fe` (release 0.2.0).
- **Gates at the base**: not run by the audit yet. T01 begins by running them and recording the
  result here, so later failures can be told from earlier ones.

## Turns

| Turn | Workstream | Base commit | Tests added | Findings opened | Fixed and verified | Verdict |
|---|---|---|---|---|---|---|
| T01 | W1 | | | | | |
| T02 | W2 | | | | | |
| T03 | W3 | | | | | |
| T04 | W4 | | | | | |
| T05 | W5 | | | | | |
| T06 | W6 | | | | | |
| T07 | W7 | | | | | |
| T08 | W8 | | | | | |
| T09 | Regression | | | | | |
| T10 | Closure | | | | | |

## Findings

One row per finding; the detail is in `findings/SEC-NNN-*.md`. Status: `open` → `fixed` (the
fixer says so) → `verified` (the reviewer agrees and the auditor reran the test) | `excepted`
(EXC id, awaiting or with the owner's signature) | `deferred` (why) | `rejected` (not a finding;
why).

| Id | Severity | Title | Breaks | Found | Status | Test |
|---|---|---|---|---|---|---|

## Leads

From `AUDIT-PLAN.md`. Each ends as a finding, an exception, or dismissed with the evidence.

| Lead | Turn | Outcome |
|---|---|---|
| L01 to L04 | T01 | |
| L05 to L12 | T02 | |
| L13 to L17 | T03 | |
| L18 to L22 | T04 | |
| L23 to L27 | T05 | |
| L28 to L34 | T06 | |
| L35 to L39 | T07 | |

## For the owner

Decisions only the owner can make, added as they come up: exceptions to sign, proposals (new
dependencies, design changes, wire or schema changes), fixes marked `needs-bench`.

None yet.

## Not done or not checked

What a turn skipped and why (a browser test with no Chrome, a Windows path with no Windows).

None yet.
