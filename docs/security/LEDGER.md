# Audit ledger

The audit's only memory. The auditor updates it at the end of every turn, and every role reads it
first. If this file and anything else disagree, this file is wrong: fix it before going on.

## Now

- **Turn**: T02 in progress (W2). Step 2: the trust test author. T01 is closed (`turns/T01/VERDICT.md`).
- **Next**: T02, workstream W2 (tunnel-to-tunnel isolation on the data plane), with the tests and
  fixes for SEC-006 to SEC-011 that T01's tests and review left open.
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
| T01 | W1 | `2c5803b` | 17 trust tests (cast, hostile agent, route matrix of 151 routes × 15 principals), 1 router unit test; the fixer added 4 unit tests | SEC-001 to SEC-011 | SEC-001 to SEC-005 | W1's boundaries hold after five fixes; six findings open (SEC-006 to SEC-011: three Medium, three Low; see `turns/T01/VERDICT.md`) |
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
| SEC-001 | Medium | `lettre 0.11.23` has six published advisories; `cargo deny check` fails | ASVS V15, A03 | T01, base gates | verified (T01) | `cargo deny check` |
| SEC-002 | Medium | A refused request for a taken public port names the tunnel that holds it | ISO-C1, C6 | T01, test | verified (T01) | `trust` `a_taken_port_is_refused_without_naming_whose_it_is` |
| SEC-003 | Medium | A re-registration turns an existing private tunnel public | ISO-C1, S5 | T01, test | verified (T01); behaviour change for the owner to confirm | `trust` `a_machines_token_cannot_turn_a_private_tunnel_public` |
| SEC-004 | Medium | The audit log doesn't record which tags an invitation gave | ISO-I8, S7 | T01, test | verified (T01) | `trust` `an_invitations_tags_are_in_the_audit_log` |
| SEC-005 | Medium | Members can publish `login`, `auth`, `sso` and similar names under the base domain | S2, ISO-C1 | T01, test | verified (T01) | `trust` `a_member_cannot_publish_names_that_pass_for_the_product` |
| SEC-006 | Low | A management session cookie sent to a tunnel host is passed on to the application | ISO-I7, I5 | T01, test | open (T02: data path) | `trust` `the_management_session_never_reaches_an_application` |
| SEC-007 | Medium | A machine's token still makes a private hostname public: remove, then add | ISO-C1, S5 | T01, review | open (T02 tests; part is the owner's decision) | none yet |
| SEC-008 | Medium | A registration empties a public port's allow-list in place | ISO-C2, S5 | T01, review | open (T02) | none yet |
| SEC-009 | Medium | "Reset password" leaves the SSH keys and machines an intruder added | ISO-I7 | T01, review | open (T02 for machines; the SSH half needs T04's harness) | none yet |
| SEC-010 | Low | A failed directory reload keeps revoked access working | fail closed, ASVS 8.3.2 | T01, review | open (T02) | none yet |
| SEC-011 | Low | Members still publish the management host's label and lookalike names | S2 | T01, review | open (T02 for the management label; lookalikes are the owner's) | none yet |

## Leads

From `AUDIT-PLAN.md`. Each ends as a finding, an exception, or dismissed with the evidence.

| Lead | Turn | Outcome |
|---|---|---|
| L01 | T01 | Exception: EXC-06, proposed, widened to say that any machine learns that a name or port is taken (`trust` `a_signed_in_member_learns_only_that_a_private_name_exists`). The part that named a tunnel was SEC-002, fixed. Names under a wildcard not tested |
| L02 | T01 | Exception candidate EXC-23 and a proposal for T08: credentials can't be narrowed. `each_credential_does_only_its_own_job` shows an API token follows a demotion and ends with the account |
| L03 | T01 | Dismissed: a check reports a status line only (`control/checks.rs:180-218`), shows only to those who manage the tunnel, and its path is set by the owner's agent (`nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels`) |
| L04 | T01 | Dismissed for pages, API, `/metrics`, history and health (same test; `/metrics` is administrators' only). Alert email and webhooks by reading only (`control/notify.rs:415`, `control/alerts.rs:559`): a test with `FakeSmtp` is asked of T03 |
| L05 to L12 | T02 | |
| L13 to L17 | T03 | |
| L18 to L22 | T04 | |
| L23 to L27 | T05 | |
| L28 to L34 | T06 | |
| L35 to L39 | T07 | |
| LR-01 (T01 review) | T03 | `user.rule_tags` audit entries are written with the actor `anonymous`, which reads as an unauthenticated change |
| LR-02 (T01 review) | T08 | An API token can add an SSH key, a machine and another token, so a leaked token makes credentials that outlive it (with L02, EXC-23; SEC-009 covers recovery) |
| LR-03 (T01 review) | T03 | Email-domain tag rules give a tag to every account with a verified address at the domain: can a provider make an unverified address count as verified? Test with `FakeOidc` returning `email_verified: false` |
| LR-04 (T01 review) | T02 (with SEC-007) | An agent's registrations and removals of tunnels are not in the audit log |
| LR-05 (T01 review) | T09 | Inline `is_admin()` checks beside `authorize` (`mgmt/api.rs:446`, `control/tags.rs:217`, `:238`, `control/views.rs:284`, `mgmt/ui.rs:189`, `:419`, `:624`): each equals `authorize(Manage, Org)` today; Info |
| LR-06 (SEC-001) | T03 | Were RUSTSEC-2026-0563 (quoted local part) or -0561 (bare LF) reachable in 0.2.0 through an address or text someone chooses? Decides whether 0.2.0 users need telling |

## For the owner

Decisions only the owner can make, added as they come up: exceptions to sign, proposals (new
dependencies, design changes, wire or schema changes), fixes marked `needs-bench`.

1. **SEC-003 changed what users can do (T01).** `magicpipes add --public` over an existing private
   tunnel is now refused with `public_not_allowed`; the tunnel has to be removed and added again.
   0.2.0 allowed it. Confirm, or say what should happen instead (for example only the owner's
   session or an administrator may make a private tunnel public: a new feature).
2. **SEC-007 (T01).** Should a name that was private stay private for new registrations until its
   owner releases it? Without that, a stolen agent token can remove a private tunnel and publish
   a public one under the same name. T02 adds audit entries whatever the answer.
3. **SEC-005 / SEC-011 (T01).** Should administrators be able to add reserved names, or approve
   names? A fixed list can't cover lookalikes (`login1`, `sso-corp`).
4. **SEC-009 (T01).** What should "Reset password" do about SSH keys and machines: remove those
   added recently, remove all, or show them for review?
5. **EXC-01 and EXC-06 are proposed** (`EXCEPTIONS.md`). Two things in them need a word from you:
   every member sees every public tunnel with its owner's email address, and any machine learns
   that any name is taken. Neither is in the documentation.
6. **EXC-23 (candidate, T08)**: credentials as wide as their user (lead L02).

## Not done or not checked

What a turn skipped and why (a browser test with no Chrome, a Windows path with no Windows).

- T01: names under a wildcard hostname for L01 (needs a server CA in the test configuration);
  ISO-I8 through an administrator-made provider and through tag rules end to end (T03, with
  `FakeOidc`; the fixer's unit test covers the rule entry); ISO-I7 for SSH keys, terminals and
  desktops (T04); alert email and webhooks end to end (T03).
- T01: the reviewer did not fetch the ASVS 5.0.0 text (requirement numbers from memory of its
  structure), read `mgmt/accounts.rs` and `mgmt/ui.rs` only at the `is_admin()` sites, did not
  read `gateway.rs`, and did not sweep the scope for panics (T06 does).
- T01: Windows clippy (CI's job) was not run; no Windows here. `scripts/bench` not run: no
  data-path file changed. `scripts/smoke-test.sh` not run.
