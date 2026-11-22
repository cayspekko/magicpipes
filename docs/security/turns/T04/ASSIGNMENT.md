# T04 assignment: W4 ports, SSH, terminals and desktops

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `eb9f7af` (`Security audit T03: verdict`; the reviewer diffs from here).
- **Scope** (under `crates/magicpipes-server/src/` unless a crate is named): `data/` (`ports.rs`,
  `connect.rs`, `ssh.rs`, `terminal.rs`, `desktop.rs`), `mgmt/terminal.rs`, `mgmt/desktop.rs`,
  `mgmt/novnc.rs`, `mgmt/ssh.rs`, `control/ssh.rs`, `store/ssh_keys.rs`, `proxy_header.rs`;
  `crates/magicpipes-cli/src/connect.rs`, `crates/magicpipes-cli/src/agent/udp.rs`; the vendored
  browser clients (`crates/magicpipes-core/assets/terminal/`, the RDP and VNC clients under
  `mgmt/assets/`). For the open findings also `data/gate.rs`, `tunnel_auth.rs`, `forwarded.rs`,
  `data/proxy.rs`, `control/settings.rs`, `control/sso.rs`, `control/rules.rs`, `github.rs`,
  `control/email.rs`, `totp.rs`.
- **Attackers and entry points**:
  - T1 Eve through B1: public ports (TCP and UDP), the SSH gateway, PROXY protocol headers.
  - T2 Mallory, and Carol the authorized visitor (scenarios S3, S4), through `magicpipes
    connect`, the SSH gateway, `/terminal` and `/desktop` on the management host.
  - T3 for the open findings from T03.
- **Invariants to test**: ISO-R5 (ports and connect passes: a released port or name and its next
  holder), ISO-R6 (each entry point reaches only its own kinds: ask every entry point for every
  kind of tunnel by name, as a user allowed on all of them), ISO-I6 (the rest of the revocation
  matrix: each revocation against an open `connect` TCP and UDP session, a public port
  connection, an SSH channel, a browser terminal, a desktop), ISO-I7 (SSH keys, terminal and
  desktop sessions, connect passes at every entry point), ISO-I9 (a terminal or desktop session
  belongs to one user and one tunnel; the SSH certificate's principal, validity, extensions and
  key lifetime), ISO-Q1 (one client address and a listener's, tunnel's or agent's connections:
  only as far as ports and the gateway go; the rest is T06). Scenarios S3, S4. Pair P8.
  - The harness has `Sshd` (`crates/magicpipes-cli/tests/common/mod.rs`), `tcp_echo_app`,
    `udp_echo_app`, the cast, `HostileAgent`, `EvilApp`, and Chrome scripts under `scripts/`.
    e2e `browser_opens_an_ssh_terminal` shows a terminal in a browser.
- **Leads to settle**: L18 to L22 (AUDIT-PLAN.md "W4"); LR-19 (browsers without Fetch Metadata:
  what the terminal and desktop WebSockets and the tunnel sign-in fall back to; say what can be
  shown without such a browser) and LR-20 (below, with SEC-012).
- **Open findings without a test** (files in `docs/security/findings/`). Write these first:
  - SEC-027: a tunnel cookie kept from before `remove` and `add` of the same name; and the same
    for a connect pass and a sign-in code if they are bound to the host only.
  - SEC-012: a third worker for `browser_a_names_previous_holder_gains_nothing_from_its_service_worker`:
    one that relays navigations with `respondWith(fetch(event.request))` and answers only the
    callback itself (T03's fixer saw the navigation hang; say what Chrome does and whether the
    worker gains anything or only denies the page). And a case where Carol holds a cookie from
    an earlier private tunnel of the name (SEC-027 end to end).
  - SEC-028: underscore spellings (`X_Forwarded_Prefix`, `X_Forwarded_For`, `X_Real_IP`,
    `X_Original_URL`, `X_MagicPipes_User`) on requests, upgrades and probes.
  - SEC-030: a provider removed by an administrator; then the session made through it, a tunnel
    cookie from it and a tag its rule gave.
  - SEC-031: a GitHub organization or team rule and another organization with the same name.
  - SEC-026: an address confirmed with the emailed link (`FakeSmtp`) gets its email-domain tag at once.
  - SEC-029: a new recovery code's length, or how it is stored.
  - SEC-024's remainder: `invitation.accept` through a provider names the person.
  - SEC-009's SSH half: with `[ssh]` and `Sshd`, a key an intruder added still opens the gateway
    after a password reset (`trust` `a_password_reset_ends_what_an_intruder_added` covers the
    API half and stays ignored: the owner's decision).
- **ASVS chapters to assess** (reviewer, from the 5.0.0 text): V4 (4.4 WebSocket), V8
  (authorization at these entry points) and V12 (the SSH gateway's transport) at Level 3; V11
  (the SSH user CA, certificates, host keys) at Level 3. Top 10:2025 A01, A04, A07.
- **Exception candidates to check**: EXC-08 (a UDP allow-list is not authentication), EXC-10
  (trust on first use: RDP certificates, SSH host keys for the browser terminal), EXC-12 (browser
  RDP and VNC sessions are readable by the server).
- **Out of scope this turn**: the agent's own side of terminals (`agent/shell/`: T05), floods
  and table limits beyond ISO-Q1 for these listeners (T06), configuration and logging (T07).
- **Owner approvals in force**: none. Not decided by the owner, so not to be built: a rule about
  who may take a released name (SEC-012, SEC-007), an edge rule for cross-origin requests between
  tunnels (SEC-013), what a password reset removes (SEC-009), a required second factor.
- **Data-path fixes** are measured with `scripts/bench` (alternating builds; re-run before
  calling a difference noise) or reported `needs-bench`.
- **Gates when this turn began** (auditor, on `50b2ffd`): clippy, `cargo test --locked
  --workspace`, `cargo deny check` and the six ignored `browser_` e2e tests pass. Ignored tests
  that fail as expected: `trust` `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013),
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014),
  `a_private_name_stays_private_through_remove_and_add` (SEC-007),
  `a_password_reset_ends_what_an_intruder_added` (SEC-009); `control/device.rs`
  `a_waiting_login_outlasts_clients_with_many_addresses` (SEC-023).

## Fix list

Added by the auditor after the tests are triaged.

| Finding | Severity | Test | Notes |
|---|---|---|---|
