# T02 verdict: W2 tunnel-to-tunnel isolation on the data plane

Auditor, 2026-11-21, on `claude/magicpipes-security-audit-d49c74`. Base `4b72d19`, head before
this commit `eb5e46c`.

## What the turn established

- **On the wire, tunnels stay apart.** A request reaches only the tunnel its TLS name and `Host`
  agree on, for every pair across two members' tunnels, a custom hostname and the management
  host; pooled connections carry only their own tunnel's requests; one visitor's message never
  lands in another's for 26 framing disagreements; a tunnel cookie works for one hostname and one
  user; a sign-in code works once, for its host; every signed token opens only as its own kind;
  identity and client-address headers come from the server alone; revocation reaches the next
  request and open WebSockets.
- **In a browser, they don't.** Every tunnel is the same site as every other. Shown in Chrome:
  - SEC-012 (High): a service worker a public tunnel left behind reads the next tunnel of that
    name, a private one included, as the visitor. T02's fix stopped the worker the test used; the
    reviewer wrote one that gets past it. Open.
  - SEC-013 (High): a page on one tunnel sends requests and opens WebSockets to another private
    tunnel as the visitor. Open; the owner chooses between an edge rule and an exception.
  - SEC-014 (Medium): a script sets cookies for sibling tunnels and pushes out the management
    session. Proposed as part of EXC-13.
- Reading another tunnel's responses (ISO-B1) and changing anything on the management host
  (ISO-B2) were tried from a sibling tunnel in Chrome and failed, as they should.
- Seven findings are fixed and verified: SEC-006, SEC-010, SEC-011, SEC-015, SEC-016, SEC-017,
  and SEC-007's audit entries.

## Gates (run by the auditor on `eb5e46c`)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| `cargo test --locked --workspace` | passes: server 239, core 58, CLI unit 40, `e2e` 84 passed and 8 ignored, `trust` 34 passed and 3 ignored |
| `cargo deny check` | passes |
| `cargo test --locked -p magicpipes-cli --test e2e browser_ -- --ignored` | 6 passed |
| `cargo test --locked -p magicpipes-cli --test trust -- --ignored --nocapture` | 3 fail, as expected: `browser_keeps_tunnels_apart` (its B3 and B4 lines; the B5 line holds with the test's own worker), `a_private_name_stays_private_through_remove_and_add` (SEC-007), `a_password_reset_ends_what_an_intruder_added` (SEC-009) |

## Findings

| Id | Severity | Status after T02 | Evidence |
|---|---|---|---|
| SEC-006 | Low | verified; `needs-bench` on Linux | `the_management_session_never_reaches_an_application` passes |
| SEC-007 | Medium | open: audit half verified; name half is the owner's | `an_agents_removals_and_new_tunnels_are_in_the_audit_log` passes; `a_private_name_stays_private_through_remove_and_add` fails |
| SEC-008 | Medium | open | the two tests pass, but the reviewer traced `allow: ["0.0.0.0/0", "::/0"]` replacing the list in place |
| SEC-009 | Medium | open: the owner's decision | test fails; `agent.enroll` now audited |
| SEC-010 | Low | verified | `a_failed_directory_reload_keeps_no_revoked_access` passes |
| SEC-011 | Low | verified for the management label | `the_management_hosts_label_is_not_a_tunnel_name` passes |
| SEC-012 | High | open | the reviewer's worker reproduces it in Chrome after the fix |
| SEC-013 | High | open: the owner's decision | B3 lines fail |
| SEC-014 | Medium | excepted (EXC-13 proposed), awaiting the owner | B4 lines fail; documentation added |
| SEC-015 | Medium | verified; `needs-bench` on Linux | `a_cookie_from_the_second_of_a_sign_out_ends_with_it` passes |
| SEC-016 | Low | verified; `needs-bench` on Linux | `pages_magicpipes_serves_on_tunnel_hosts_send_hsts` passes |
| SEC-017 | Low | verified for `Set-Cookie`; `needs-bench` on Linux | `an_applications_cookie_never_reaches_a_hostname_below_its_own` passes |
| SEC-018 to SEC-021 | Low | open, T03 | from the review; SEC-021 from lead L09 |

## Duties

Checked with `git log --stat 4b72d19..eb5e46c`:

- Test author (`235c86b`): tests, the harness, `scripts/browser-isolation.mjs`, `#[cfg(test)]`
  code in `control/tests.rs` and `tunnel_auth.rs`, and `TESTS.md`.
- Fixer (`d607876` to `181f27d`): in `tests/trust.rs`, six `#[ignore]` lines removed and nothing
  else. It changed e2e `port_tunnels` (SEC-008 changed what it described) and added one e2e test.
  It touched one line of `crates/magicpipes-cli/src/agent/ops.rs`, which is T05's area, for
  SEC-008.
- Reviewer (`eb5e46c`): `REVIEW.md` only. It changed the browser test's worker to reproduce
  SEC-012 and restored it; the tree was clean afterwards.
- Auditor: `docs/security/` only.

## Where the auditor decided

- **SEC-012 stays open and High**, on the reviewer's reproduction, although the fixer reported it
  fixed "as far as needs no decision" and the test's own line now holds. The `Clear-Site-Data`
  header it added costs private applications their browser storage at each sign-in and was
  bypassed: T03's fixer is asked to bound that cost or remove the header, and to bind the sign-in
  state cookie to the server (SEC-019).
- **SEC-008 stays open**: fixed for an empty list, not for a list that names everyone.
- **SEC-014 is `excepted`** under EXC-13, proposed, on the fixer's argument and the reviewer's
  agreement that only the deployment changes what a browser does. The owner signs or rejects.
- **The logout is split out as SEC-021**, so it isn't held behind SEC-013's decision. The trust
  test that pins today's behaviour is turned round by T03's test author; the fixer was right not
  to change it.
- The reviewer's "not met" ASVS items with no attacker traced (OCSP stapling, ECH, `report-to`,
  COOP, an inactivity timeout, `includeSubDomains`) are lead LR-14 for T07, not findings.
- `browser_keeps_tunnels_apart` covers three findings behind one `#[ignore]`. T03's test author
  is asked to split it, so each finding has a test of its own.

## Carries over

- To T03: SEC-008, SEC-012 (mitigations and the bypassing worker as a test), SEC-018, SEC-019,
  SEC-020, SEC-021; leads LR-01, LR-03, LR-06, LR-07, LR-10; README for EXC-17 and L07.
- To T04: SEC-009's SSH half; ISO-I6 and ISO-I7 for ports, `connect`, SSH, terminals, desktops;
  ISO-R5 for ports and passes.
- To the owner: see the ledger.

## Not checked

See the ledger's "Not done or not checked", T02.
