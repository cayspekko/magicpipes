# T07 verdict: W7 platform, configuration and supply chain, with more of W6

Auditor, 2026-11-22, on `claude/magicpipes-security-audit-d49c74`. Base `3be90a4`, head before
this commit `9fe90b1`.

## What the turn established

- **Two High findings are open at the end of this turn.**
  - **SEC-064 is not fixed.** The fix (a connection that has sent nothing gives way when places
    run out) was built and its test passes, but the reviewer showed that on a live server it
    frees nothing: a connection's setting-up entry is never released while the connection stays
    open, and those stale entries are the ones popped. One kept-open connection is enough to
    defeat it. It is re-rated from Medium to High: one IPv6 /56 is enough to do it.
  - **SEC-077 is new**: a connection that sends one request every 25 seconds keeps its place.
    Sixteen client addresses (one IPv6 /60) at about 41 requests a second hold all 1,024 places
    of the management host: no management pages or API, no agent can reconnect, no device
    login can be approved, nobody new can sign in to a private tunnel.
- **W7 mostly holds.** Outbound requests go only where they should (plain HTTP only to this
  machine, no redirects followed, bounded answers, silent peers given up on); STARTTLS mail is
  never sent without TLS; every file with a secret is private under umask 000, backups
  included; no token, cookie, code or key is logged at any level; served folders can't script
  against a visitor without `--site` (ISO-B6, untested until now).
- **The release pipeline trusts mutable tags** (SEC-075): actions, the build cache and base
  images; no SBOM, provenance or image signature. Not changed here: listed for the owner.
- **Fixed and verified**: SEC-065 and SEC-066 (Medium), SEC-069 for silent connections,
  SEC-048's rest, SEC-049's base domain, SEC-068, SEC-071 to SEC-074, SEC-076. SEC-067 could
  not be fixed without giving the attacker as much; it is proposed under EXC-26.
- **Part of W6 is still untested** (what a hostile agent makes the server hold or delay, a
  stalled provider): T09's first tests.

## Gates (run by the auditor on `c3310ae`; `9fe90b1` adds only the review)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| `cargo test --locked --workspace --no-fail-fast` | **fails**: 2 tests. `magicpipesd` 310 passed, 1 failed, 4 ignored: `data::ssh::tests::reports_that_dont_fit_are_counted_and_the_count_written_down` (added with SEC-070's fix; fails in every full run of the server's unit tests, the auditor's two and the reviewer's one, and passes alone: a timer's first tick fires at once). `trust` 92 passed, 1 failed, 11 ignored: `pooled_connections_carry_only_their_own_tunnels_requests` with a TLS `AccessDenied` alert (lead LR-16: the test asks before its tunnel's certificate is issued; passes alone). `magicpipes-core` 50, CLI unit 66, `e2e` 86 and 8 ignored pass |
| `cargo deny check` | passes |
| `e2e browser_ -- --ignored` | 6 passed |
| `trust -- --ignored --test-threads 1` (Chrome) | 4 pass (SEC-012's three, the management-host one). 7 fail as expected: SEC-013, SEC-014 (EXC-13), SEC-007's name half, SEC-009 (two tests), SEC-055 (EXC-18), SEC-049's port (the owner's wire change) |
| server unit tests `-- --ignored` | 4 fail: SEC-062's registry lock (the owner's), SEC-067 (not fixed), and the tests of SEC-066 and SEC-070, which can't pass as written (below) |
| `scripts/bench` | not run by the auditor: the accept path changes again in T08. The fixer's run (macOS): new connections 4% slower (±3%), everything else within the noise. Static Linux not run |

**The second gate fails.** Both failures are timing in tests, not behaviour; they are first on
T08's list with the two High findings.

## Findings

| Id | Severity | Status after T07 |
|---|---|---|
| SEC-064 | High (re-rated) | open: not fixed |
| SEC-077 | High | open, T08 (review, on SEC-069's fix) |
| SEC-065 | Medium | verified, with stated edges (EXC-26) |
| SEC-066 | Medium | fixed; verified by reading and a unit test; its own test has a wrong line (T08) |
| SEC-069 | Medium | verified for silent connections; what remains is SEC-077 |
| SEC-067 | Low | open: no fix found; EXC-26 proposed |
| SEC-049 | Low | open for the port only (the owner's wire change) |
| SEC-068, 071, 072, 074, 076 | Low | verified; small remainders of 072, 074, 076 in T08 |
| SEC-070 | Low | fixed (losses counted and written); tests to correct (T08) |
| SEC-048, SEC-073 | Info | verified (SEC-048 by reading) |
| SEC-075 | Low | listed for the owner (the release pipeline) |
| SEC-078 | Low | excepted (EXC-19 proposed, with its text corrected) |
| SEC-050; SEC-051 (Windows) | Medium | deferred to the owner |
| SEC-007, SEC-009, SEC-013 | Medium, Medium, High | open: the owner's decisions |
| SEC-014, SEC-055 | Medium, Low | excepted (EXC-13, EXC-18 proposed) |

## Tests that are wrong, for T08's test author

- `control/tests.rs` `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log`:
  line 1641 asserts the flaw ("only the machine's rows are left"). Remove that line.
- `data/ssh.rs` `a_burst_of_reports_while_the_control_threads_are_busy_loses_no_audit_entry`:
  "loses no entry" can't hold without the data plane waiting. Assert instead that every report
  is written or its loss is recorded.
- `listen.rs` `connections_that_never_finish_their_handshake_leave_the_site_its_places`: add
  one established connection kept open across the flood (the reviewer's T07-R-1).
- `trust` `pooled_connections_carry_only_their_own_tunnels_requests`: wait for the tunnels'
  certificates, as `a_connection_joins_only_its_own_agents_runs` now does.

## Duties

Checked with `git log --stat 3be90a4..9fe90b1` and `git diff 7e14be2..c3310ae`:

- Test author (`b8199ab`): tests, `#[cfg(test)]` modules, `TESTS.md`; one fixture field made
  `pub(crate)`. A worker of its own wrote part C.
- Fixer (`9320450` to `c3310ae`): in `tests/trust.rs`, one `#[ignore]` line removed and nothing
  else; unit modules gained tests and lost `#[ignore]` lines only. It left three tests ignored
  and said why (two wrong tests, SEC-067 unfixed) instead of changing them.
- Reviewer (`9fe90b1`): `REVIEW.md` only. Its probe for SEC-064 ran in a copy of the tree
  outside the checkout and was not committed. It did not fetch the ASVS text (the assignment's
  "no fetching" was read as covering it): its ASVS table is at section level (lead LR-46).
- Auditor: `docs/security/` only.

## Exceptions

Proposed: EXC-07 (hostnames in certificate logs; the README now says so), EXC-19 (plain HTTP
to this machine, corrected: release builds too; covers SEC-078), EXC-26 (shared limits that
enough client addresses can fill: SEC-023's, SEC-052's, SEC-065's and SEC-068's edges, and
SEC-067). EXC-22 is still not measured.

## Not done

LR-40, LR-41, ACME orders, certificates and ports per agent, the gateway's authenticated
connections per client, many /64s end to end, a stalled provider and DNS client, LR-32, LR-34
(all T09); the Settings page in a browser (T09); the Kubernetes manifests on a cluster; any
check against upstream sources; static-Linux benchmarks; Windows.

## Next

T08: first a fix pass for SEC-064, SEC-077 and the failing tests; then W8, zero-trust parity
and policy (`turns/T08/PARITY.md`, proposals, the exceptions register in its final form, a
draft `SECURITY.md`).
