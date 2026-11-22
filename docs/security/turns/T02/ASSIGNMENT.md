# T02 assignment: W2 tunnel-to-tunnel isolation on the data plane

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `4b72d19` (`Security audit T01: verdict`; the reviewer diffs from here).
- **Scope** (under `crates/magicpipes-server/src/` unless a crate is named): `data/` (`mod.rs`,
  `proxy.rs`, `pool.rs`, `gate.rs`, `io.rs`), `tunnel_auth.rs`, `listen.rs`, `forwarded.rs`,
  `proxy_header.rs`; `mgmt/accounts.rs` `auth_tunnel`; `crates/magicpipes-cli/src/agent/forward.rs`.
  For the open findings also `control/registry.rs`, `control/users.rs`, `control/directory.rs`.
- **Attackers and entry points**:
  - T3, a hostile application (`evil-app`) or script injected into a legitimate one, through B7
    (the visitor's browser) and through its own responses on B3/B4.
  - T1 Eve and T2 Mallory through B1 (the public listeners), with raw TLS and raw HTTP bytes.
  - T4 (a stolen agent token) for the open findings.
- **Invariants to test**: ISO-R1, R2, R3, R7; ISO-I1, I2, I3, I4, I5, I6 (HTTP and WebSocket rows
  of the matrix; ports, SSH, terminals and desktops are T04's); ISO-B1, B2, B3, B4, B5, B7.
  Scenarios S1 and S8. Pairs P1, P3, P5, P6, P10.
  - The ISO-B invariants need a real browser: a `scripts/browser-*.mjs` script and an
    `#[ignore]`d test that runs it, as `browser_signs_in_to_private_tunnels` in
    `crates/magicpipes-cli/tests/e2e.rs` does. Chrome and Node 26 are on this machine.
  - Build on T01's harness: `crates/magicpipes-cli/tests/common/cast.rs`, `hostile.rs`,
    `routes.rs`, and `crates/magicpipes-cli/tests/trust.rs`. `evil-app` belongs in `hostile.rs`.
- **Leads to settle**: L05 to L12 (AUDIT-PLAN.md "W2"), and LR-04 from T01's review (an agent's
  registrations and removals of tunnels are not in the audit log; goes with SEC-007).
- **Open findings without a test** (each has a file in `docs/security/findings/` that says what
  the test should show). Write these first; they are on the fix list whatever the result:
  - SEC-007 remove, then add as public, with a machine's token.
  - SEC-008 a registration empties a public port's allow-list in place.
  - SEC-009 "Reset password" leaves machines (and SSH keys: the key's presence in the API can be
    asserted here; the gateway half is T04's).
  - SEC-010 a failed directory reload keeps revoked access working (a unit test).
  - SEC-011 the management host's first label as a tunnel name.
  - SEC-006 has its test already: `trust` `the_management_session_never_reaches_an_application`,
    ignored.
- **ASVS chapters to assess** (reviewer): V3 Web Frontend Security, V7 Session Management and V4
  (4.2 HTTP message structure) at Level 2; V9 Self-contained Tokens and V12 Secure Communication
  at Level 3, for the scope above. Top 10:2025 A01, A05; Proactive Controls C8.
- **Exception candidates to check**: EXC-13 (tunnels and the management host are one site to a
  browser; `public.allow_cookie_domain`), EXC-17 (visitors of one tunnel share pooled connections
  to its application). For each: bounded as documented, told where, edges held by which test.
- **Out of scope this turn**: sign-in to the management site itself, passwords, providers, the
  pages' HTML (T03); ports, `connect`, SSH, terminals, desktops (T04); the agent's own side
  beyond `agent/forward.rs` (T05); floods and limits (T06).
- **Owner approvals in force**: none. In particular the owner has not yet decided: whether a name
  that was private must stay private (SEC-007), what a password reset does to SSH keys and
  machines (SEC-009), an edge rule for cross-origin requests between tunnels (ISO-B3, L05), or
  administrator-managed reserved names (SEC-011). Fix what needs no decision; propose the rest.
- **Data-path fixes** (`data/`, `listen.rs`, `mux.rs`, `agent/forward.rs`, `agent/serve/`) are
  measured before and after with `scripts/bench` as `CLAUDE.md` "Performance rules" says, or are
  reported `needs-bench`.
- **Gates when this turn began** (auditor, on `90a456e`): clippy, `cargo test --locked
  --workspace`, `cargo deny check` and the six ignored `browser_` e2e tests all pass.

## Fix list

Added by the auditor after the tests are triaged.

| Finding | Severity | Test | Notes |
|---|---|---|---|
