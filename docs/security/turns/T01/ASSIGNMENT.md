# T01 assignment: W1 authorization and tenancy

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `2c5803baab02e15ed1c1e6c13b26307f5af036a8` (the reviewer diffs from here; it is
  release 0.2.0, `cb242fe`, plus the audit plan).
- **Scope** (all under `crates/magicpipes-server/src/`): `authz.rs`; `control/` (`registry.rs`,
  `directory.rs`, `tags.rs`, `rules.rs`, `hostnames.rs`, `views.rs`, `users.rs`, `sessions.rs`,
  and for the leads `checks.rs`, `metrics.rs`, `history.rs`, `alerts.rs`, `notify.rs`);
  `mgmt/mod.rs` (the router, 117 `route(` calls), `mgmt/api.rs`, `mgmt/extract.rs`,
  `mgmt/accounts.rs`, `mgmt/ui.rs`; `store/` (`users.rs`, `tags.rs`, `rules.rs`).
- **Attackers and entry points**:
  - T2 Mallory (a member with a machine) and T4 (a stolen agent token), through B1 (the
    management pages and JSON API) and B2 (the agent gateway and its RPCs).
  - T1 Eve (no account) through B1, for what the management host tells someone not signed in.
  - T8 Root (an administrator) and the admin token, through B1, for ISO-I8.
- **Invariants to test**: ISO-C1, C2, C3, C4, C5, C6, ISO-I7, ISO-I8. Scenarios S2, S5, S7. Pairs
  P3, P4 (and P2, P7 for C5).
  - This turn **builds the cast** (`crates/magicpipes-cli/tests/common/cast.rs`) and the
    **route × principal matrix** (ISOLATION.md, last section), with the unit test beside the
    router that fails when a route has no row. Later turns reuse both.
  - `hostile-agent` (`tests/common/hostile.rs`) is needed for C1, C2 and C5; build as much of it
    as those need.
- **Leads to settle**: L01, L02, L03, L04 (AUDIT-PLAN.md "W1"). Each ends as a candidate
  finding, an exception candidate, or dismissed with evidence.
- **Open findings without a test**: none (first turn).
- **ASVS chapters to assess** (reviewer): V8 Authorization at Level 3; V2 Validation and Business
  Logic and V4 API and Web Service at Level 2, for the scope above only. Also Top 10:2025 A01 and
  A06, API Top 10 API1, API3, API5, API9.
- **Exception candidates to check**: EXC-01 (public tunnels are anonymous), EXC-06 (that a private
  tunnel exists is visible). For each: is it bounded as the documentation says, where is the
  person told, and which test holds its edges?
- **Out of scope this turn**: the data plane's own handling of traffic (`data/`, `tunnel_auth.rs`:
  T02), sign-in, sessions' cryptography and the pages' HTML and CSPs (T03), SSH, terminals,
  desktops and `connect` beyond presenting their credentials at the wrong entry point for ISO-I7
  (T04), the agent's own side (T05), limits and floods (T06). Browser-only behaviour (ISO-B) is
  T02's.
- **Owner approvals in force**: none. New dependencies, wire or schema changes that aren't purely
  additive, and new product features are proposals in the report (README rule 8).
- **Gates at the base** (run by the auditor on `2c5803b` before this turn): see LEDGER.md "Now".

## Fix list

Added by the auditor after the tests are triaged.

| Finding | Severity | Test | Notes |
|---|---|---|---|
