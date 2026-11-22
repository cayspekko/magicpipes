# Audit ledger

The audit's only memory. The auditor updates it at the end of every turn, and every role reads it
first. If this file and anything else disagree, this file is wrong: fix it before going on.

## Now

- **Turn**: T01 in progress (W1, authorization and tenancy). Step 4: the fixer (tests triaged, fix list written).
- **Next**: T02, workstream W2.
- **Branch**: `claude/magicpipes-security-audit-d49c74`, in the worktree
  `.claude/worktrees/magicpipes-security-audit-d49c74`. The plan was committed on
  `claude/security-audit-sase-plan-4e61ec` (`2c5803b`, on top of release 0.2.0, `cb242fe`); the
  audit session was opened on this branch, which was at `cb242fe`, so the auditor fast-forwarded
  it to `2c5803b` on 2026-11-21 and the audit's commits are made here. The plan's branch is
  untouched.
- **Gates at the base** (`2c5803b`, run by the auditor 2026-11-21, macOS, Rust 1.99.1):
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`: passes.
  - `cargo test --locked --workspace`: passes (core 229, server 58, CLI unit 40, `e2e` 83 passed
    and 8 ignored).
  - `cargo deny check`: **fails**. `advisories FAILED` with six RUSTSEC advisories, all against
    `lettre 0.11.23` (bans, licenses and sources pass). Registered as SEC-001.
  - Chrome and Node 26 are on this machine, so the ignored browser tests can run.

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
| SEC-001 | Medium | `lettre 0.11.23` has six published advisories; `cargo deny check` fails | ASVS V15, A03 | T01, base gates | open | `cargo deny check` |
| SEC-002 | Medium | A refused request for a taken public port names the tunnel that holds it | ISO-C1, C6 | T01, test | open | `trust` `a_taken_port_is_refused_without_naming_whose_it_is` |
| SEC-003 | Medium | A re-registration turns an existing private tunnel public | ISO-C1, S5 | T01, test | open | `trust` `a_machines_token_cannot_turn_a_private_tunnel_public` |
| SEC-004 | Medium | The audit log doesn't record which tags an invitation gave | ISO-I8, S7 | T01, test | open | `trust` `an_invitations_tags_are_in_the_audit_log` |
| SEC-005 | Medium | Members can publish `login`, `auth`, `sso` and similar names under the base domain | S2, ISO-C1 | T01, test | open | `trust` `a_member_cannot_publish_names_that_pass_for_the_product` |
| SEC-006 | Low | A management session cookie sent to a tunnel host is passed on to the application | ISO-I7, I5 | T01, test | open (T02: data path) | `trust` `the_management_session_never_reaches_an_application` |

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
