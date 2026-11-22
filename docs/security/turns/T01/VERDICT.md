# T01 verdict: W1 authorization and tenancy

Auditor, 2026-11-21, on `claude/magicpipes-security-audit-d49c74`. Base `2c5803b`, head before
this commit `90a456e`.

## What the turn established

- Authorization on the management site, the API and the agent's RPCs holds between tenants: a
  matrix of 151 routes against 15 principals passes, a refusal about another member's object reads
  byte for byte as "not found", a hostile agent with a valid token reaches nothing of another
  agent's through any RPC, and no form or JSON field lets a member give themselves a role, tag,
  rule or hostname. A router unit test fails when a route is added without a row.
- An administrator's role opens no private tunnel, and the ways an administrator can give
  themself access are now all in the audit log (SEC-004).
- Five things were wrong and are fixed and verified: SEC-001 (six advisories in `lettre`),
  SEC-002 (a refusal named another member's tunnel), SEC-003 (a private tunnel made public in
  place), SEC-004 (invitation and rule tags missing from the audit log), SEC-005 (`login`, `auth`,
  `sso` and similar names open to members).
- What W1 leaves open is about what a machine's own token may do to its own tunnels (SEC-007,
  SEC-008) and about recovery after a compromise (SEC-009), not about one tenant reaching another.

## Gates (run by the auditor on `90a456e`)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| `cargo test --locked --workspace` | passes |
| `cargo deny check` | passes (it failed at the base: SEC-001) |
| `cargo test --locked -p magicpipes-cli --test e2e browser_ -- --ignored` | 6 passed (Chrome, Node 26) |

Counts: server 233, core 58, CLI unit 40, `e2e` 83 passed and 8 ignored, `trust` 16 passed and 1
ignored (SEC-006's test).

## Findings

| Id | Severity | Status after T01 | Evidence |
|---|---|---|---|
| SEC-001 | Medium | verified | `cargo deny check` passes |
| SEC-002 | Medium | verified | `a_taken_port_is_refused_without_naming_whose_it_is` passes; reviewer verified |
| SEC-003 | Medium | verified; behaviour change for the owner | `a_machines_token_cannot_turn_a_private_tunnel_public` passes; reviewer verified with a concern (SEC-007, SEC-008) |
| SEC-004 | Medium | verified | `an_invitations_tags_are_in_the_audit_log` passes; reviewer verified |
| SEC-005 | Medium | verified | `a_member_cannot_publish_names_that_pass_for_the_product` passes; reviewer verified with a concern (SEC-011) |
| SEC-006 | Low | open, T02 | test ignored; data-path fix needs a benchmark |
| SEC-007 | Medium | open, T02 | from review; no test yet |
| SEC-008 | Medium | open, T02 | from review; no test yet |
| SEC-009 | Medium | open, T02 and T04 | from review; no test yet |
| SEC-010 | Low | open, T02 | from review; no test yet |
| SEC-011 | Low | open, T02 | from review; no test yet |

## Duties

Checked with `git log --stat 2c5803b..90a456e`:

- Test author (`07d6eae`): only `crates/magicpipes-cli/tests/`, a `#[cfg(test)]` module in
  `crates/magicpipes-server/src/mgmt/mod.rs`, and `TESTS.md`.
- Fixer (`5f3013b` to `0f437f9`): in `tests/trust.rs`, four `#[ignore]` lines removed and nothing
  else. It changed one existing unit test (`a_private_port_tunnel_has_no_port`) and one e2e test
  (`public_websockets_close_when_access_changes`) because SEC-003 changed the behaviour they
  described; neither is a trust test, and both now assert the refusal.
- Reviewer (`90a456e`): `REVIEW.md` only.
- Auditor: `docs/security/` only (`544f253`, `fadff77`, this commit). Two commits beyond the one
  the role file asks for, so that each agent's commits could be told from the auditor's.

## Where the auditor decided

- SEC-006 was held for T02 instead of going on T01's fix list: the fix is in `data/gate.rs`, and
  a data-path change needs `scripts/bench`, which T02 will run once for its own fixes too.
- T01-R-1 (SEC-007) is registered as a finding although an agent removing and adding its own
  tunnel is the design: the outcome is the one SEC-003 was fixed for, and at the least it should
  leave a trace. How far to go is with the owner.
- The reviewer's four unconfirmed items are leads LR-02 to LR-05, not findings: none has both an
  attacker and a traced path.

## Carries over

- To T02: tests and fixes for SEC-006, SEC-007 (audit entries), SEC-008, SEC-009 (machines),
  SEC-010, SEC-011 (management label); lead LR-04.
- To T03: LR-01, LR-03, LR-06; alert email end to end; ISO-I8 through a provider.
- To T04: SEC-009's SSH half; ISO-I7 for SSH keys, terminals, desktops.
- To T08: EXC-23, LR-02.

## Not checked

See the ledger's "Not done or not checked", T01.
