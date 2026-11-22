# T05 verdict: W5 the agent and its machine

Auditor, 2026-11-22, on `claude/magicpipes-security-audit-d49c74`. Base `90da131`, head before
this commit `b1e29ca`.

## What the turn established

- **A hostile server gets nothing it wasn't given.** Through a real agent connected to a hostile
  server built for the purpose: a stream naming an unknown, removed or respelt tunnel id, extra
  fields (`host`, `port`, `path`, `command`, `env`), unknown kinds, malformed and oversized
  frames reach only the targets the local user configured, start nothing, and leave the agent
  connected. The agent says nothing to a server it can't authenticate, withdraws a tunnel the
  server registered otherwise, and installs only a signed, newer release its user allowed.
- **A served folder keeps to itself on Unix**: 44 hostile paths, 13 archive selections and a
  symlink swapped during 200 requests reach nothing outside the root or hidden in it. A writable
  web terminal starts nothing without its key. The agent's files are its user's alone.
- **An Ingress could point the shared gateway at any DNS name** (SEC-044, Medium, by an
  `ExternalName` Service): fixed and verified. Another namespace's Service can't be named.
- **Windows was not tested, and by reading it is weaker than documented**: SEC-050 and the
  Windows half of SEC-051, both Medium, are deferred to the owner; EXC-11 can't be proposed as
  written.
- Fourteen fixes verified: SEC-034 to SEC-047. The reviewer raised a concern on four; each is a
  finding or a lead for T06.

## Gates (run by the auditor on `bbbe17e`; `b1e29ca` adds only the review)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| `cargo test --locked --workspace --no-fail-fast` | passes: `magicpipesd` 265 and 1 ignored, `magicpipes-core` 41, CLI unit 59, `e2e` 86 and 8 ignored, `trust` 81 and 9 ignored |
| `cargo deny check` | passes (it failed when the turn's tests were written: SEC-047, a new advisory for `url`) |
| `e2e browser_ -- --ignored` | 6 passed |
| `trust -- --ignored --test-threads 1` (Chrome) | 4 pass (SEC-012's three, the management-host one). 5 fail as expected: SEC-013, SEC-014 (EXC-13), SEC-007's name half, SEC-009 (two tests) |
| server unit tests `-- --ignored` | 1 fails as expected: SEC-023 |
| `scripts/bench` | not run by the auditor. The fixer's run (macOS, 3 alternating rounds): flat but for `small_file_c16` 2% worse, not run again. Its tunnels are public, so SEC-035's check per frame isn't in it. Static Linux not run |

One `trust` test (`a_connection_joins_only_its_own_agents_runs`) failed once each in the fixer's
and the reviewer's full runs with a TLS `AccessDenied` alert, passed alone, and passed in both of
the auditor's full runs: lead LR-36 for T06.

## Findings

| Id | Severity | Status after T05 |
|---|---|---|
| SEC-044 | Medium | verified |
| SEC-034, 035, 036, 037, 041, 042, 046, 047 | Low | verified; SEC-041 but for one string (T06); SEC-035, with SEC-038 and SEC-045, `needs-bench` on Linux |
| SEC-038, 039, 040, 043, 045 | Info | verified |
| SEC-048 | Low | open, T06: a revocation before the response head (review, on SEC-035's fix) |
| SEC-049 | Low | open, T06: the server's answer says where the `add` probe connects (review) |
| SEC-050 | Medium | deferred to the owner: Windows, by reading only |
| SEC-051 | Medium on Windows, Low on Unix | Unix half open, T06; Windows half deferred to the owner |
| SEC-052, SEC-054 | Low | open, T06 (review) |
| SEC-053 | Info | open, T06 (review, on SEC-042's fix) |
| SEC-023 | Low | open, T06 |
| SEC-007, SEC-009, SEC-013 | Medium, Medium, High | open: the owner's decisions |
| SEC-014 | Medium | excepted (EXC-13 proposed) |

## Duties

Checked with `git log --stat 90da131..b1e29ca` and `git diff e52bd4a..bbbe17e`:

- Test author (`ddc51d4`): tests, `#[cfg(test)]` code, the harness (`HostileServer`,
  `SilentSshd`), `TESTS.md`, and `russh` as a dev-dependency of `magicpipes-cli` (the server's
  own version; no new crate, license or source; listed for the owner).
- Fixer (`20a6876` to `bbbe17e`): in `tests/trust.rs`, eleven `#[ignore]` lines removed and
  nothing else. Two rows added to the route matrix for SEC-037's new routes (the matrix test
  requires a row per route). Unit assertions in `proxy_header.rs` changed where the answer for
  an address-less header changed (SEC-036). It did not rerun the tests before fixing; the
  failures before are the auditor's run on `ddc51d4`.
- Reviewer (`b1e29ca`): `REVIEW.md` only; both parts done, the second with three readers of its
  own for parts of the scope.
- Auditor: `docs/security/` only.

## Exceptions

Proposed with their edges and tests: EXC-03 (a writable web terminal), EXC-04 (anonymous
read-only terminals), EXC-09 (the agent acts as its user), EXC-10 for `--local-https`, EXC-16
(remote upgrade), EXC-21 (the plain leg to the application). EXC-11 (Windows) is not proposed:
see "For the owner" 9e in the ledger.

## Not done

Nothing on Windows; another local user against the agent's socket; a take-over's descriptors;
`MAGICPIPES_INGRESS_NAMESPACE`; the release test key in a release build; a changed
`--local-https` certificate; SEC-038 and OSC 8 links in Chrome; SEC-037's page with real key
presses; static-Linux benchmarks; Windows clippy; `scripts/smoke-test.sh`.

## Next

T06, W6 shared resources and failure: ISO-Q1 to Q6; leads L28 to L34, LR-15, LR-17, LR-21,
LR-23, LR-31 to LR-36; tests and fixes for SEC-023, SEC-048, SEC-049, SEC-051 (Unix), SEC-052,
SEC-053, SEC-054 and SEC-041's last string.
