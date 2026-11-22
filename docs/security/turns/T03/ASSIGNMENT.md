# T03 assignment: W3 identity, sessions and the management site

- **Checkout**: `/Users/eappdou/playground/magicpipes/.claude/worktrees/magicpipes-security-audit-d49c74`,
  branch `claude/magicpipes-security-audit-d49c74`. Commit here; never push.
- **Base commit**: `a0acd18` (`Security audit T02: verdict`; the reviewer diffs from here).
- **Scope** (under `crates/magicpipes-server/src/` unless a crate is named): `mgmt/` (every page,
  `extract.rs`, `html.rs`, `ui.js`, `codes.rs`, `email.rs`, `settings.rs`, `proxy_auth.rs`,
  `oidc.rs`), `oidc.rs`, `github.rs`, `proxy_auth.rs`, `totp.rs`, `mail.rs`; `control/`
  (`oidc.rs`, `sso.rs`, `totp.rs`, `email.rs`, `device.rs`, `users.rs`, `settings.rs`); `store/`
  (`users.rs`, `email.rs`, `settings.rs`, `totp.rs`); `crates/magicpipes-core/src/secret.rs`.
  For the open findings also `data/gate.rs`, `data/proxy.rs`, `forwarded.rs`, `tunnel_auth.rs`,
  `control/registry.rs`, `store/users.rs`.
- **Attackers and entry points**:
  - T1 Eve through B1: the sign-in pages, emailed links, invitations, the device flow (`/cli`),
    recovery, the provider callbacks.
  - T2 Mallory through B1 and through what she can make a provider, a proxy or a mail address say.
  - T3 (a hostile application) for the open findings from T02.
  - A hostile or mistaken identity provider and mail server (Z7) through B6.
- **Invariants to test**: ISO-I3 (payloads through every user-controlled field: provider id,
  state, `next`, invitation, user id, host), ISO-I6 and ISO-I7 for management sessions, ISO-I8
  through a provider an administrator makes and through tag rules (end to end, with `FakeOidc`),
  ISO-B2 (list every GET with a side effect: `/auth/tunnel`, `/auth/oidc/*`, `/signed-out` and any
  other, and decide each; try a form navigation from a sibling origin), ISO-Q4 (sign-in
  resources: the device table, emailed links, limiters).
  - The harness has `FakeOidc` and `FakeSmtp` (`crates/magicpipes-cli/tests/common/mod.rs`), the
    cast and `evil-app` (`tests/common/cast.rs`, `hostile.rs`), and `Env::with_management_host`.
- **Leads to settle**: L13 to L17 (AUDIT-PLAN.md "W3"), and from earlier turns (LEDGER.md
  "Leads"): LR-01 (`user.rule_tags` written as `anonymous`), LR-03 (can a provider make an
  unverified address count as verified, for email-domain tag rules and for linking by address),
  LR-06 (were RUSTSEC-2026-0563, a quoted local part, or -0561, bare LF, reachable in 0.2.0's
  mail through an address or text someone chooses: `mail.rs`, `control/email.rs`), LR-07
  (`data/gate.rs` puts `user.email` into the "no access" page unescaped: can any way of making
  an account store an address with markup), LR-10 (can a stored value make `Directory::load`
  fail, which since SEC-010 denies every private tunnel). L04's remainder: alert email reaches
  only people who may see its subject (`FakeSmtp`).
- **Open findings without a test, or whose test must change** (files in
  `docs/security/findings/`). Write these first:
  - SEC-012: add the worker from `docs/security/turns/T02/REVIEW.md` (T02-R-1: serves `/` from
    Cache Storage, sets its own state cookie, starts the sign-in itself) as a second case.
    **Split `browser_keeps_tunnels_apart`** into one test per finding (ISO-B1 and B2 lines, which
    hold; B3: SEC-013; B4: SEC-014; B5: SEC-012), so each `#[ignore]` names one finding.
  - SEC-008: a list that names everyone (`0.0.0.0/0`, `::/0`), and any list wider than the stored one.
  - SEC-018: two revocations in one second.
  - SEC-019: an application's `Set-Cookie` for `__Host-mp_*` names; a state cookie whose value
    the server didn't make.
  - SEC-020: `X-Forwarded-Port`, `-Prefix`, `-Server`, `X-Original-URL`, `X-Rewrite-URL`.
  - SEC-021: replace `a_sibling_can_sign_a_visitor_out_of_a_tunnel`, which pins today's
    behaviour, with a test of what the finding says should hold (the auditor asks for this
    change to a trust test; it is the only one whose assertion may be reversed).
- **ASVS chapters to assess** (reviewer, from the 5.0.0 text): V6 Authentication, V7 Session
  Management (management sessions), V10 OAuth and OIDC, V1 Encoding and Sanitization (the
  management pages and email), V3 (the management site), V14 Data Protection at Level 2; V9
  (ID tokens, proxy tokens) and V11 Cryptography (`secret.rs`, `session-key`, TOTP) at Level 3.
  Top 10:2025 A04, A05, A07; API2, API6; Proactive Controls C2, C7, C8.
- **Exception candidates to check**: EXC-05 (the admin token), EXC-14 (removal at the provider
  lags), EXC-20 (a second factor is each person's choice).
- **Out of scope this turn**: ports, `connect`, the SSH gateway, terminals and desktops (T04);
  the agent (T05); floods beyond the sign-in limiters (T06); configuration files, outbound
  request destinations and logging (T07).
- **Owner approvals in force**: none. Not decided by the owner, so not to be built: a rule about
  who may take a released name (SEC-012, SEC-007), an edge rule for cross-origin requests between
  tunnels (SEC-013), what a password reset removes (SEC-009), a required second factor (L17).
- **Data-path fixes** are measured with `scripts/bench` or reported `needs-bench`.
- **Gates when this turn began** (auditor, on `eb5e46c`): clippy, `cargo test --locked
  --workspace`, `cargo deny check` and the six ignored `browser_` e2e tests pass. Three ignored
  trust tests fail as expected (SEC-007's name half, SEC-009, `browser_keeps_tunnels_apart`).

## Fix list

Added by the auditor on 2026-11-21 after reproducing every ignored test on `500861b`. Each
finding is described in `docs/security/findings/SEC-NNN-*.md`; read its "What it should do".
`trust` is `crates/magicpipes-cli/tests/trust.rs`; unit tests are under
`crates/magicpipes-server/src/`.

| Finding | Severity | Test | Notes |
|---|---|---|---|
| SEC-012 | High | `trust` `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` (two workers) | Read the finding's "T03: what to try next". The names rule is the owner's; do what needs no decision, try it in Chrome, and say exactly what still gets through |
| SEC-019 | Low, a step of SEC-012 | `trust` `an_application_cannot_set_magicpipes_own_cookies`, `a_sign_in_state_the_server_did_not_make_is_refused` | **Leave given**: `trust` `a_sign_in_code_works_once_for_its_host_and_its_browser` uses a state cookie it made itself as its control; you may change that control to take the state cookie from the tunnel host's own redirect (as the helper `tunnel_cookie` does). What it asserts is refused must not change |
| SEC-008 | Medium | `trust` and `control/tests.rs` `a_registration_never_widens_a_ports_allow_list` | Changes what `magicpipes add --allow-cidr` over an existing port does: list it for the owner |
| SEC-022 | Medium | `control/users.rs` `a_full_table_of_throttled_accounts_still_slows_down_the_next`; `mgmt/mod.rs` `a_flood_of_other_addresses_does_not_unblock_a_client` | Say what honest people see while the table is full |
| SEC-018 | Low | `store/users.rs` `a_second_revocation_in_one_second_ends_what_was_issued_after_the_first` | |
| SEC-020 | Low | `trust` `a_client_cannot_say_which_port_prefix_or_address_it_asked_for` | Data path |
| SEC-021 | Low | `trust` `only_the_tunnels_own_page_signs_its_visitor_out` | Data path |
| SEC-025 | Low | none: add a unit test | Data path (error pages only) |
| SEC-024 | Info | `control/tests.rs` `tags_a_rule_gives_are_logged_with_their_source_as_the_actor` | |
| SEC-026 | Info | none: add a test | |

Documentation, no finding: the README says what `session-key` signs, what a leak costs and how to
make a new one (lead L13, TESTS.md); the README tells application owners that visitors of one
tunnel share connections to the application (EXC-17), and that `x-magicpipes-user` can be
trusted only if the application is reachable through the agent alone (lead L07).

Not on this turn's list (leave their tests ignored): SEC-007's name half
(`a_private_name_stays_private_through_remove_and_add`), SEC-009
(`a_password_reset_ends_what_an_intruder_added`), SEC-013
(`browser_a_sibling_cannot_act_on_another_tunnel`): the owner's decisions. SEC-014
(`browser_a_sibling_cannot_plant_or_push_out_cookies`): excepted under EXC-13, proposed. SEC-023
(`control/device.rs` `a_waiting_login_outlasts_clients_with_many_addresses`): T06.

Order: SEC-012 with SEC-019 first. One benchmark, before and after, covers the data-path changes
together (`data/gate.rs`, `data/proxy.rs`, `forwarded.rs`).
