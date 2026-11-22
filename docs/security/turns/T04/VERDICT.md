# T04 verdict: W4 ports, SSH, terminals and desktops

Auditor, 2026-11-22, on `claude/magicpipes-security-audit-d49c74`. Base `eb9f7af`, head before
this commit `8765a58`.

## What the turn established

- **The highest-privilege entry points keep to their own.** Asked for every kind of tunnel by
  name, by a user allowed on all of them, the SSH gateway, `/terminal`, `/desktop`, `magicpipes
  connect` and a public port each reach only their own kinds (26 refusals, 9 controls). Every
  revocation ends an open `connect` session (TCP and UDP), SSH channel, browser terminal, desktop
  and public-port connection. A released port or name hands its next holder no visitor, session,
  pass or key. A terminal's SSH certificate names its person only, lasts 360 seconds and permits
  a terminal only. A desktop goes to its own machine whatever the page asks. A client that is no
  trusted proxy can't say where it comes from, and one address can't hold every place of a port
  or the gateway.
- **Open sessions outlived their credential's expiry** (SEC-032, Low): fixed, with a consequence
  for API tokens that the owner has to confirm (below).
- **SEC-012 is verified in Chrome.** With SEC-027 fixed (cookies and codes are bound to the
  tunnel, not the name) and the relaying worker tried, none of four kinds of service worker left
  by a name's previous holder reads the next private tunnel or finishes a sign-in. Firefox and
  Safari were not tried. What remains is Low: a cached page shown once, one tab that may hang
  once, and SEC-038. Proposed as EXC-25, unless the owner makes a rule about names.
- Nine fixes verified: SEC-026, SEC-027, SEC-028, SEC-029, SEC-030, SEC-031, SEC-032, SEC-033 and
  SEC-024's invitation half. The reviewer raised a concern on five of them; each concern is now a
  finding or a lead of its own.

## Gates (run by the auditor on `3701dcd`; `8765a58` adds only the review)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| `cargo test --locked --workspace` | passes: `magicpipesd` 261 and 1 ignored, `magicpipes-core` 41, CLI unit 58, `e2e` 86 and 8 ignored, `trust` 60 and 9 ignored |
| `cargo deny check` | passes |
| `e2e browser_ -- --ignored` | 6 passed |
| `trust -- --ignored --test-threads 1` (Chrome) | 4 pass: the two SEC-012 worker tests, SEC-027's, and the management-host one. 5 fail as expected: SEC-013, SEC-014 (EXC-13), SEC-007's name half, SEC-009 (two tests) |
| server unit tests `-- --ignored` | 1 fails as expected: SEC-023 |
| `scripts/bench` | not run by the auditor this turn. The fixer's run (macOS, 3 alternating rounds, traffic, connect and memory suites) showed two figures worse without overlap; it ran both again and neither came back (`FIXES.md` "Measurements"). Static Linux not run |

(Earlier verdicts gave the core and CLI unit counts the wrong way round: 58 is the CLI's, 41 the
core's.)

## Findings

| Id | Severity | Status after T04 |
|---|---|---|
| SEC-012 | High | verified in Chrome; not tried in Firefox or Safari; remainder Low (EXC-25 proposed, or a rule about names) |
| SEC-027 | Medium | verified; 0.2.0's tunnel cookies stop working once; `needs-bench` on Linux |
| SEC-028, SEC-030, SEC-031, SEC-032 | Low | verified; SEC-032 changes what an API token's `connect` connection does (for the owner) |
| SEC-024, SEC-026, SEC-029, SEC-033 | Info | verified; SEC-029 stops at 120 bits (for the owner) |
| SEC-034 | Low | open, T05: a machine's sshd holds a browser terminal slot for good (review) |
| SEC-035 | Low | open, T05: a streaming response outlives revocation (review) |
| SEC-036 | Low | open, T05: a PROXY header with no address counts as the proxy (review) |
| SEC-037 | Low | open, T05: a GitHub rule binds to the first to sign in (review, on SEC-031's fix) |
| SEC-038, SEC-039 | Info | open, T05 (review, on SEC-027's and SEC-030's fixes) |
| SEC-023 | Low | open, T06 |
| SEC-007, SEC-009, SEC-013 | Medium, Medium, High | open: the owner's decisions |
| SEC-014 | Medium | excepted (EXC-13 proposed) |

## Duties

Checked with `git log --stat eb9f7af..8765a58` and `git diff 838c331..3701dcd`:

- Test author: tests, `#[cfg(test)]` modules, the harness, `scripts/browser-isolation.mjs`, `TESTS.md`.
- Fixer (`47ef147` to `3701dcd`): in `tests/trust.rs`, seven `#[ignore]` lines removed and one
  reworded (the Chrome test keeps "needs Chrome and Node 22+"); no assertion changed. The fake
  GitHub in `tests/common/mod.rs` now sends ids, as GitHub does. Unit assertions next to the code
  changed where a format did: GitHub claims (`github` → `github#1`), recovery code length (19 →
  29 characters). SEC-027 met a passing T01 test (`a_released_name_hands_its_next_holder_nothing`,
  which expects a 403 for someone the new tunnel doesn't admit); the fixer kept the test and made
  the earlier cookie say who asks for that refusal only (`45585ce`). SEC-038 is what that leaves.
- Reviewer (`8765a58`): `REVIEW.md` only; both parts done.
- Auditor: `docs/security/` only.

## Exceptions

EXC-08 (UDP allow-lists), EXC-10 (trust on first use, for RDP certificates and SSH host keys)
and EXC-12 (the server reads browser desktops) are proposed with their edges and tests. EXC-25
is new: SEC-012's remainder. Three things the README doesn't say: a forged UDP source also
directs the application's replies; VNC keeps no server identity; EXC-25's once-only effects.

## For the owner, new this turn

- SEC-032: a `magicpipes connect` connection opened with an API token is now cut 5 to 15 minutes
  after it opens (ledger, 6a). The auditor suggests following the token instead of the pass.
- SEC-012: the closure rests on Chrome alone; choose a rule about names or EXC-25 (ledger, 1).
- SEC-027, SEC-030, SEC-031, SEC-028, SEC-033: behaviour that changed (ledger, 6b to 6e).
- SEC-029: 120 bits against `CLAUDE.md`'s 192.

## Not done

Firefox and Safari; a forged UDP source end to end; the gateway's limit of 32 authenticated
connections per client; an RDP framing mutation corpus (T06); a test for the WebSocket part of
SEC-032's fix (T05); the vendored browser clients' code (T07 for versions and sources);
static-Linux benchmarks; Windows clippy; `scripts/smoke-test.sh`.

## Next

T05, W5 the agent and its machine: ISO-R4, ISO-A1 to A6; leads L23 to L27, LR-12, LR-25, LR-27 to
LR-29; tests and fixes for SEC-034 to SEC-039.
