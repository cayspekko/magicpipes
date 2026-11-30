# T08 verdict: W8 zero-trust parity and policy, with T07's two High findings and W6's rest

Auditor, 2026-11-30, on `claude/magicpipes-security-audit-d49c74`. Base `8ad36ce`, head before
this commit `8688e5e` (the review; product code as of `31b9b38`).

## What the turn established

- **SEC-064 (High) is fixed and verified.** A connection that has finished its handshake no
  longer stays on the handshake stage's waiting list, so the T07 rule (a silent connection
  gives way) now frees a place on a live server. The strengthened test, which keeps one
  connection open across the flood, failed before and passes now.
- **SEC-077 (High) is fixed for the management host and still open for the tunnels.**
  - Fixed: a connection that is idle after an answer gives way, on both listeners; on the
    management host a request under way longer than 2 s gives way too when every place is
    taken (new behaviour, the owner's to confirm). Agents' sessions and open terminals can't
    be cut.
  - **Open**: on the tunnels' listener a request under way never gives way, so the same number
    of addresses as before (157 /64s, one /56, 64 connections each) holds all 10,000 places
    with request bodies that never finish, at one byte a connection a minute, or with upgrades
    to a tunnel of the attacker's own. Fixer and reviewer both say so, by reading; there is no
    test yet. The effect is the finding's and the cost is nearly the finding's, so it stays
    High. T09 writes the test and tries a fix.
  - What is left on the management host is SEC-083 (Medium): 512 small requests a second on
    kept connections hold every place, with no new handshakes, and cut every request over 2 s
    while it lasts. The reviewer proposed Low; the auditor rates it Medium.
- **SEC-082 (Medium) is fixed, its number is not settled.** One agent connection made the
  server hold 295 to 342 MiB against a documented 128; with hyper's buffers at 64 KiB it holds
  123 to 155 MiB, and the documentation now says about 184 MiB. By the reviewer's reading the
  true bound is 200 to 215 MiB, and the test asserts 160, below what is documented: T09.
  The fix has a side effect: a request's head and an application's response head must fit in
  64 KiB, so 16 cookies set by one tunnel's page now lock a browser out of every tunnel and
  the management host (SEC-084, Low, under EXC-13).
- **W6's rest was finally tested, and mostly holds.** One machine holds at most its share of
  ports, tunnels and certificate orders; an agent's flood of 2,400 registrations a second left
  another agent's ping and a management page under 70 ms; a stalled provider holds up no
  password sign-in and no tunnel; a re-added shell tunnel never opens its old terminal. Not
  per member: three machines of one member take every public port (SEC-080, Low, the owner's).
- **W8, parity** (`PARITY.md`): of fifteen capabilities, five hold (dial-out, access per
  application, identity on every request with revocation at once, where MagicPipes is ahead of
  the three vendors, short-lived SSH certificates, signed releases), seven are gaps worth
  closing (separate browser sites first: it is SEC-013), three are exceptions (no device
  posture, the operator reads traffic, no SCIM).
- **ASVS V8, V13, V14, V15 and V16 were checked against the 5.0.0 text**, every Level 1 and 2
  requirement (lead LR-46 settled). Three of T07's section-level verdicts were wrong and are
  corrected: 13.3.1 and 14.1.x are not met. What is not met with no attack traced is EXC-24.
- **No ISOLATION invariant is `unknown` any more.** ISO-Q3 and ISO-Q5 were the last two.
- **Fixed and verified**: SEC-064; SEC-066 and SEC-070 (their tests corrected); the rests of
  SEC-072, SEC-074, SEC-076; SEC-079 (quoted values), SEC-081 (one stalled provider), SEC-086
  (a dependency advisory published during the turn).

## Gates (run by the auditor on `31b9b38`; `8688e5e` adds only the review)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `cargo deny check` | passes (advisories, bans, licenses, sources ok). On `4410997`'s lock file it fails with RUSTSEC-2026-0620: reproduced by the auditor (SEC-086) |
| `cargo test --locked --workspace --no-fail-fast` | **three of four full runs pass; the third failed on one trust test** (below). Each passing run: server unit 320 passed / 2 ignored, `trust` 102 / 12, `e2e` 86 / 8, CLI unit 66, core 51 |
| `cargo test -p magicpipes-cli --test e2e browser_ -- --ignored` | 6 passed (Chrome) |
| `trust -- --ignored --test-threads 1` | 4 passed (the four browser tests for SEC-012 and the management host), 8 failed, as recorded: SEC-007, SEC-009 (two), SEC-013, SEC-014, SEC-049's port, SEC-055, SEC-080 |
| `magicpipesd -- --ignored` | 2 failed, as recorded: SEC-062's registry lock, SEC-067 |

**The run that failed** (the third): `trust`
`a_hostile_server_reaches_only_the_targets_its_user_configured`, at `common/hostile.rs:625`:
`magicpipes add 63482 --tcp --allow-any --name db --json` did not return within 120 s, although
the agent's log shows the tunnel ready 50 ms after it connected. It passed in the other full
runs and six times alone. T08 changed nothing on that path (`main.rs` `shown`, `state.rs`
parse errors). Either the harness waits on a pipe the detached agent inherited, or `add` can
hang after the tunnel is ready: lead LR-56, T09. It is recorded as a gate failure, not waved
away.

Reproduced by the auditor before the fixes (on `a8255a0`, at triage): SEC-064, SEC-077, SEC-079,
SEC-081, SEC-082 and the rests of SEC-070, SEC-072, SEC-074. The fixers did not re-run them
against the unfixed code.

## Findings

| Finding | Severity | After T08 |
|---|---|---|
| SEC-064 | High | verified |
| SEC-077 | High | **open** for the tunnels' side; verified for the management host; the 2 s rule needs the owner |
| SEC-082 | Medium | fixed; verification incomplete (the number: LR-49, T09) |
| SEC-083 (new, review) | Medium | open: the owner's decision; T09 writes the test |
| SEC-084 (new, review) | Low | open; under EXC-13; T09 looks for a larger limit for request heads |
| SEC-085 (new, review) | Info | open; T09 fix list |
| SEC-086 (new, gate) | Low | verified |
| SEC-079 | Low | verified for quoted values; rest is SEC-085 |
| SEC-081 | Low | verified for one stalled provider; two still hold every exchange (owner) |
| SEC-080 | Low | open: the owner's limit per member |
| SEC-066, SEC-070 | Medium, Low | verified (tests corrected) |
| SEC-072, SEC-074, SEC-076 | Low | verified |

Open after T08. High: SEC-013 (the owner's), SEC-077 (tunnels' side). Medium: SEC-083, SEC-007,
SEC-009 (the owner's), SEC-050 and SEC-051's Windows half (deferred), SEC-014 (EXC-13). Low and
Info: SEC-049's port, SEC-055 (EXC-18), SEC-067 (EXC-26), SEC-075, SEC-078 (EXC-19), SEC-080,
SEC-084, SEC-085; SEC-053's Linux-only test has never run; SEC-062's registry lock is the
owner's.

Why SEC-077 stays High and SEC-083 is Medium: the scale's High is one unauthenticated client
stopping every tenant. On the tunnels' side one ordinary IPv6 allocation still does that at
almost no cost. On the management host it now takes a sustained request rate, tunnels' traffic
and open sessions go on, and it ends when the flood ends. No rule of this kind closes the class:
with enough separate networks any bounded listener can be filled, and that remainder belongs
with EXC-26 once one allocation can no longer do it.

## Duties

- **Trust test author** (one run): corrected six tests, added sixteen; no product code.
- **Fixer** (two runs): the first was cut off by a network error after six commits, with
  SEC-072's rest uncommitted and no report; the owner said to try again, and a second fresh
  fixer continued from that state, re-read the first one's commits, found and closed a hole in
  SEC-077's first fix (`4410997`) and a leak in SEC-079's filter (`cddffe0`), finished the list
  and wrote `FIXES.md` for the whole turn. Test files: only `#[ignore]` lines removed, and T07's
  fixer's unit test `a_connection_that_has_asked_keeps_its_place` replaced, as the fix list
  allowed. Three unit tests added.
- **The fixer started a Lima VM on this computer** for the static-Linux benchmarks CLAUDE.md
  asks for, and stopped it afterwards. Earlier turns had left the VM alone as the owner's.
  Nothing left this computer; told to the owner (ledger 9u).
- **The fixer updated a dependency in the lock file** (`curve25519-dalek` 5.0.0 to 5.1.0) for
  an advisory published during the turn: registered as SEC-086, as SEC-047 was.
- **Reviewer** (one run): both parts; changed nothing but `REVIEW.md`. It corrected FIXES.md
  on three points: the cost of holding the management host (SEC-083), the tunnels' residual
  (upgrades count too), and where the updated crate is used (the server only).
- **Auditor**: reproduced the failing tests at triage, reran every gate on the head, wrote
  only under `docs/security/`.

## Measurements (the fixer's; `FIXES.md`)

SEC-064, SEC-077 and SEC-082 are data path. Release builds, `scripts/bench` traffic suite, three
alternating rounds, twice, on macOS and on static Linux (aarch64 musl, the Lima VM).

- Linux: small requests at 16 to 400 in flight, new connections, downloads, small requests
  during downloads and management requests are within the runs' spread, both ways.
- Better: the server's memory after the suite, 36-37 MB against 56-61 MB (SEC-082's buffers).
- **Worse: `upload_1gib` on Linux, 851 against 762 ms and 954 against 797 ms.** Same direction
  twice, cause not found; not SEC-082's buffers. Lead LR-50, `needs-bench` for the owner.
- Not run: the `wan` and `memory` suites.

## Exceptions

The register is final for T08 (`EXCEPTIONS.md`): EXC-02, EXC-15, EXC-23 and EXC-24 are proposed
in full; EXC-11 (Windows) is proposed only with a text that says what is really exposed and that
nothing was tested; EXC-22's figures are corrected (184 MiB a connection, about 18 GiB a member);
EXC-13 states the new cookie count (SEC-084). Every exception is `proposed`: only the owner
accepts.

## Deliverables of W8

`PARITY.md` (the table and seven proposals), the exceptions register, `SECURITY-draft.md` (a
draft `SECURITY.md` with the owner's contact address and time frames left to fill in).

## Not done

- No test for the tunnels' side of SEC-077, for SEC-083 or SEC-084: found by reading.
- SEC-082 measured on macOS in a debug build, one direction; floods at the default sizes not run.
- Zscaler's documentation read through search snippets only; no vendor product tried.
- ASVS 15.3.6 (the page scripts) not assessed (LR-54).
- SEC-076's NetworkPolicy not applied to a cluster; Windows, Firefox and Safari not tried.
- OWASP-COVERAGE rows V1, V5, V11, V12, API10 and C2 still begin "not assessed in full",
  though later turns covered them: T09's reviewer closes each with its evidence.

## Next

T09, the regression turn (`turns/T09/ASSIGNMENT.md`): a test and a fix attempt for SEC-077 on
the tunnels' side; tests for SEC-083, SEC-084, SEC-085 and SEC-082's number; leads LR-47 to
LR-56 and the older ones marked T09; the whole trust suite and every fix read together.
