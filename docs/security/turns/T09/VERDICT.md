# T09 verdict: regression, the owner's decision on SEC-013, and both High findings closed

Auditor, 2026-11-30, on `claude/magicpipes-security-audit-d49c74`. Base `5f8b571`, head before
this commit `90a1939` (the review; product code as of `171f677`).

## What the turn established

- **No High finding is open.**
  - **SEC-013 is fixed and verified.** The owner chose the edge rule during the turn, after the
    two options were explained in plain terms ("nobody uses this yet, not really released yet
    so I'd say go with a"). Private tunnels now answer 403 to requests that change something,
    and to WebSocket handshakes, that a browser sends from another tunnel's page or another
    site. Before the fix all 21 such requests in the new test reached the application; now
    none does, 38 kinds of legitimate request still pass, and the Chrome test that showed the
    attack passes. The opt-out is `magicpipes add … --allow-cross-site`.
  - **SEC-077 is fixed and verified.** A client is now an IPv4 address or an IPv6 /48 for the
    connection limits, so one network can no longer hold every place of the public listener
    with requests that never finish or with upgrades of its own; no innocent request is cut
    to make room. What remains is a different thing, recorded by a test and proposed under
    EXC-26: as many separate networks as there are places still fill a listener.
- **Three behaviours changed to get there, each for the owner to confirm** (ledger 2, 9m): the
  edge rule's default; `max_connections_per_client` counting a /48; and on the management host
  back-to-back requests on one connection counting as one busy spell (SEC-083, verified).
- **SEC-088 was a macOS fault and is fixed.** Stalled uploads and downloads on one public
  tunnel ended a machine's whole session when the kernel briefly ran out of network buffers.
  The session's sockets now wait and try again. On Linux the unfixed build did not show it.
- **Regression.** The test author ran each suite five times and checked every finding the
  ledger marks verified against its test: each test exists, is not ignored and passes, except
  SEC-053's, which returns at once on macOS and has never checked anything (Linux only, not
  run). All 62 tests that exceptions name exist. The reviewer read the audit's whole change
  to the product as one: no fix undoes another; one wire field and two migrations, all
  additive, each with its compatibility test; no `unwrap` on remote input, no secret logged,
  no unbounded buffer added.
- **The gate failure of T08 was the test harness** (a pipe inherited across threads on macOS),
  shown outside the project and fixed in the harness.
- **Three findings from the last review are open and untested** (SEC-091 Medium, SEC-092 Low,
  SEC-093 Info), and one of the auditor's three full test runs failed. So T10 is a real turn.

## Gates (run by the auditor on `171f677`; `90a1939` adds only the review)

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `cargo deny check` | passes |
| `cargo test --locked --workspace --no-fail-fast` | **two of three full runs pass; the third failed on one trust test** (below). Each passing run: server unit 333 passed / 2 ignored, `trust` 110 / 16, `e2e` 87 / 8, CLI unit 67, core 54 |
| `cargo test -p magicpipes-cli --test e2e browser_ -- --ignored` | 6 passed (Chrome) |
| `trust -- --ignored --test-threads 1` | 6 passed: five Chrome tests (SEC-012's three, the management host's, **SEC-013's**) and the upload measurement. 10 failed, as recorded: SEC-007, SEC-009 (two), SEC-014, SEC-049's port, SEC-055, SEC-080, SEC-081's two providers, SEC-090, and `every_buffer_full_holds_no_more_than_the_documented_bound` (the test's stand-in agent, not the product) |
| `magicpipesd -- --ignored` | 2 failed, as recorded: SEC-062's registry lock, SEC-067 |

**The run that failed**: `trust`
`magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says`, in its control:
`magicpipes --upgrade` got "error reading a body from connection" while downloading from the
test's own release server. It finished four tests before
`both_directions_full_on_one_tunnel_do_not_end_its_machines_session`, the flood test this
turn's fix un-ignored, whose old ignore reason said "a flood, run alone": it takes this Mac's
network buffers for a moment, and the release server in the other test has no retry. That is
the auditor's suspicion, not a result: five runs of the two tests together all passed. Lead
LR-61, T10.

Reproduced failing by the auditor before the fixes (on `30e2e01` and `0246eff`): SEC-013's
21 requests, both SEC-077 tests, SEC-083, SEC-085 (the agent), SEC-087, SEC-088, SEC-089,
SEC-090 and SEC-081's two-provider record.

## Findings

| Finding | Severity | After T09 |
|---|---|---|
| SEC-013 | High | verified; the opt-in's shape for the owner to see |
| SEC-077 | High | verified; the /48 unit for the owner to confirm; remainder under EXC-26 |
| SEC-083 | Medium | verified; the changed behaviour for the owner to confirm |
| SEC-088 (new, test) | Medium | verified on macOS; not seen on Linux |
| SEC-082 | Medium | fixed; the documented 184 MiB held in every case measured on macOS and the test now asserts it; not verified on Linux (LR-59); EXC-22 |
| SEC-091 (new, fixer and review) | Medium | open, no test: raw TCP ports share one pool; the owner's number |
| SEC-087, SEC-089 (new, tests) | Low | verified |
| SEC-085 | Info | verified for the agent; dismissed for the server |
| SEC-084 | Low | open under EXC-13; corrected: about 28 cookies, not 16; documented |
| SEC-092 (new, review) | Low | open, no test |
| SEC-090 (new, test), SEC-093 (new, review) | Info | open: the owner's design choice; no test |

Open after T09. High: none. Medium: SEC-091 (the owner's), SEC-007 and SEC-009 (the owner's),
SEC-050 and SEC-051's Windows half (deferred), SEC-014 (EXC-13). Low and Info: SEC-049's port,
SEC-055 (EXC-18), SEC-067 (EXC-26), SEC-075, SEC-078 (EXC-19), SEC-080, SEC-081's two
providers, SEC-084, SEC-090, SEC-092, SEC-093; SEC-062's registry lock; SEC-053 never tested.

The auditor's decisions this turn, where a report was not simply followed:

- **SEC-077 is closed although a listener can still be filled.** The finding was that one
  ordinary allocation does it. That is fixed. Filling a bounded listener from as many separate
  networks as it has places is the class EXC-26 states for every shared limit, and the
  recording test keeps its cost visible.
- **SEC-082's test bound is 184 MiB**, the documented figure, not the 160 it asserted: it
  failed once at 176 MiB inside a full run and tested a number nobody documents.
- **SEC-084 was overstated** in T08 (16 cookies, a 64 KiB limit, by reading). Measured, the
  limit is 110 to 120 KiB, about 28 cookies.
- **SEC-085 is dismissed for the server**: it takes no secret inline, and its unknown-setting
  error names the setting, not the value.
- **The fixer's 238 to 257 MiB on Linux is not registered as a finding**: that test has four
  agent connections and 224 visitors, so it measures something else than the per-connection
  figure. It is recorded as unverified (LR-59), not as holding.

## Duties

- **Trust test author**, three runs. The first was cut off when the session it ran in ended,
  after seven commits; a second fresh one continued from its unfinished report, repeated its
  new candidate with the real agent and did the regression part; a third short one wrote the
  SEC-013 tests after the owner's decision arrived and changed SEC-082's bound as the auditor
  decided. Their commits touch tests, `#[cfg(test)]` modules, the harness and their report
  (checked: every hunk in a product file is inside its test module).
- **Fixer**, one run: eight commits, one per item. In test files it removed `#[ignore]` lines
  and added one field to the harness's request so that it compiles; no assertion changed. It
  added ten tests of its own. A dev-dependency feature (tokio's `test-util` in
  `magicpipes-core`): no new crate.
- **Reviewer**, one run: changed only `REVIEW.md`; ran the fix-list tests; did not fetch the
  ASVS text and checked the exceptions' "Told where" through a read-only helper.
- **The Lima VM** was used by the fixer for the Linux checks the assignment allowed and
  stopped afterwards.
- **Auditor**: reproduced every failing test before the fixer started, reran every gate on
  the head, recorded the owner's decision in the owner's words, wrote only under
  `docs/security/`.

## Measurements (the fixer's; `FIXES.md`)

The /48 key and the retry wrapper are on the data path; the edge rule is not on the bench's
path (its tunnels are public). macOS: within noise. Static Linux, two runs: within noise but
**`small_c400` 3% and 7% lower in both runs, unexplained**; `upload_1gib` the same for both
builds, which says nothing about T08's slowdown (LR-50, still open). The `wan` suite, which
matters most for a change in `mux.rs`, was not run. `needs-bench` for the owner.

## Registers

- ISOLATION: ISO-B3 fixed (SEC-013). ISO-Q1 fixed for the listeners, with SEC-091 deferred
  for the owner. No invariant is `unknown`.
- OWASP-COVERAGE: the six rows that began "not assessed in full" have their final status from
  the reviewer's reading (V1, V5, V11, V12, API10, C2). No row is `not assessed`.
- EXCEPTIONS: EXC-13 revised (SEC-013 is closed; `--allow-cross-site` gives the rule up for
  one tunnel), EXC-22 measured, EXC-26 extended to the listeners' remainder. A new section
  lists where the person taking a risk is still not told. All are `proposed`.

## Not done

- No test for SEC-091, SEC-092, SEC-093.
- SEC-082's figure on Linux; the one-connection test in both directions (the stand-in agent
  needs the retry).
- Firefox and Safari (every browser result is Chrome's); SEC-084 in Chrome; SEC-073's page at
  320 px; SEC-053's Linux-only test; the DNS test's Linux variant; Windows.
- The `wan` bench suite; a build with T08's wrapper alone.

## Next

T10 (`turns/T10/ASSIGNMENT.md`), the last turn, kept small: whether the flood test disturbs
the tests beside it, and the suite made reliable; tests and fixes for SEC-092 and SEC-093; a
test for SEC-091; the stand-in agent's retry and SEC-082's figure in both directions. Then
the final gates and `FINAL-REPORT.md`.
