# T03 verdict: W3 identity, sessions and the management site

Auditor, 2026-11-22, on `claude/magicpipes-security-audit-d49c74`. Base `a0acd18`, head before
this commit `50b2ffd`.

## What the turn established

- **Who a principal is holds up.** A provider can't make an unverified address count, for linking
  or for email-domain rules; an administrator's own provider or tag rule as a way into private
  tunnels is in the audit log; proxy sign-in headers in any duplicate or respelt form count as
  nobody; every signed token opens only as its kind, whatever a user-controlled field holds; no
  GET from a sibling tunnel changes anything on the management host, and forms posted from one
  get 403 in Chrome; management sessions end at once on every revocation tested; alert email
  reaches only those who may see its subject. The two `lettre` advisories that could have
  misdirected mail were not reachable in 0.2.0.
- **The sign-in limiters stopped limiting when their tables were full** (SEC-022, Medium): fixed
  and verified, at a stated cost while an attack lasts (lead LR-17 for T06).
- **SEC-012 is mitigated, not closed.** A sign-in can now be started only by the server's own
  redirect to a real navigation, the state cookie is the server's, applications can't set
  MagicPipes' cookies, and a previous holder's worker is replaced on the first visit. Both
  workers in the Chrome test gain nothing. The reviewer found the measures are skipped when the
  visitor still holds a cookie from an earlier private tunnel of that name (SEC-027), and a
  worker that relays navigations is unsettled (LR-20).
- Eight findings fixed and verified this turn: SEC-008, SEC-018, SEC-019, SEC-020, SEC-021,
  SEC-022, SEC-025, and SEC-024 for sign-on entries.

## Gates (run by the auditor on `50b2ffd`)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| `cargo test --locked --workspace` | passes: server 252 and 1 ignored, core 58, CLI unit 41, `e2e` 86 and 8 ignored, `trust` 45 and 6 ignored |
| `cargo deny check` | passes |
| `e2e browser_ -- --ignored` | 6 passed |
| `trust -- --ignored` (Chrome) | `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` and `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host` pass. Four fail as expected: SEC-013, SEC-014 (EXC-13), SEC-007's name half, SEC-009 |
| server unit tests `-- --ignored` | 1 fails as expected: SEC-023 |
| `scripts/bench/compare.sh base new` (macOS, 3 rounds; base `520b380`) | nothing consistent: see the ledger, "For the owner" 11 |

## Findings

| Id | Severity | Status after T03 |
|---|---|---|
| SEC-008 | Medium | verified; behaviour change for the owner |
| SEC-012 | High | open: mitigated in Chrome for two workers; SEC-027 and a relaying worker in T04; the rest is the owner's |
| SEC-018, SEC-022 | Low, Medium | verified |
| SEC-019, SEC-020, SEC-021, SEC-025 | Low | verified; `needs-bench` on Linux |
| SEC-024 | Info | verified for sign-on entries; remainder in T04 and with the owner |
| SEC-026 | Info | open: the sibling path (emailed confirmation link) |
| SEC-027 | Medium | open, T04 (from the review) |
| SEC-028, SEC-030, SEC-031 | Low | open, T04 (from the review) |
| SEC-029 | Info | open, T04 (from the review) |
| SEC-023 | Low | open, T06 |
| SEC-007, SEC-009, SEC-013 | Medium, Medium, High | open: the owner's decisions |
| SEC-014 | Medium | excepted (EXC-13 proposed) |

## Duties

Checked with `git log --stat a0acd18..50b2ffd`:

- Test author (`500861b`): tests, `#[cfg(test)]` modules, `scripts/browser-isolation.mjs`, `TESTS.md`.
  It replaced `a_sibling_can_sign_a_visitor_out_of_a_tunnel` (which pinned SEC-021's flaw) with
  `only_the_tunnels_own_page_signs_its_visitor_out`, as the assignment asked.
- Fixer (`4f7d6b5` to `5b63039`): in `tests/trust.rs`, `#[ignore]` lines removed, and the control
  of `a_sign_in_code_works_once_for_its_host_and_its_browser` changed to take its state cookie
  from the tunnel host's own redirect, with the auditor's leave in the fix list; one refusal case
  ("the state cookie's name changed") is now built from the real cookie instead of a literal.
  What is asserted as refused is the same. e2e `port_tunnels` changed for SEC-008.
- Reviewers (`43a0038`, `50b2ffd`): `REVIEW.md` only.
- Auditor: `docs/security/` only; ran the benchmark again, changed nothing.

## Where the auditor decided

- **A second reviewer.** The first review said it had not read the scope's code beyond the fix
  paths. That is half the reviewer's job, so a fresh reviewer was run for it, as the role file
  allows once. It found SEC-030 and SEC-031.
- **SEC-012 stays High and open** until a relaying worker and SEC-027 are settled in T04. If both
  hold, the auditor will narrow SEC-012 to what remains (one page view by the previous holder's
  cached page; browsers other than Chrome) and put that to the owner with the names rule.
- **SEC-008's "kept, not refused" at the server** is accepted: the stored list never widens,
  the attempt is audited, and the CLI tells an honest user why.
- **SEC-026 stays open** rather than a new finding for its sibling path.
- **The benchmark**: the fixer's unexplained 14% on `upload_1gib` was not left as "noise" on its
  word; the auditor's re-run did not reproduce it. Linux remains unmeasured.
- ASVS requirements not met with no attacker traced (password lists, inactivity timeout,
  concurrent sessions, key-management policy) go to T08 as exception candidate EXC-24.

## Carries over

- To T04: SEC-027, SEC-028, SEC-029, SEC-030, SEC-031, SEC-026, SEC-024's `invitation.accept`,
  SEC-012 (a relaying worker; LR-20), SEC-009's SSH half, leads LR-19.
- To T06: SEC-023, LR-15, LR-17, LR-21, LR-23.
- To the owner: see the ledger.

## Not checked

See the ledger's "Not done or not checked", T03.
