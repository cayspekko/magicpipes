# Audit ledger

The audit's only memory. The auditor updates it at the end of every turn, and every role reads it
first. If this file and anything else disagree, this file is wrong: fix it before going on.

## Now

- **The audit is finished.** T01 to T10 are closed, each with a verdict (`turns/TNN/VERDICT.md`),
  and `FINAL-REPORT.md` is the summary: what was checked, found, changed, still open, and what
  the owner must decide. Nothing was pushed: every commit is local to this branch.
- **No Critical or High finding is open.** All four High findings (SEC-012, SEC-013, SEC-064,
  SEC-077) are verified. Three behaviours changed to close them, for the owner to confirm
  ("For the owner" 2 and 9m).
- **Medium findings open, each with its reason**: SEC-091 (raw ports share one pool: needs the
  owner's number; a test records it); SEC-007 and SEC-009 (the owner's decisions); SEC-050 and
  the Windows half of SEC-051 (deferred: no Windows machine); SEC-014 (EXC-13, accepted by the owner 2026-12-07).
  SEC-082 is fixed and its documented figure held on macOS; not measured on Linux.
- **Every exception is accepted by the owner** (EXC-01 to EXC-26): nine on 2026-12-03, seventeen on
  2026-12-07, in six groups after each was explained ("Decided after the final report" has the
  owner's words). When the final report was written all were `proposed`.
- **Merged and prepared for release 0.3.0** (2026-12-07, on the owner's word: "yes merge, I want to
  do a release now, outstanding work should be clear on the roadmap as outstanding so we can get
  back to it later"). On this branch now: the fixes built after the audit
  (`claude/vigorous-mahavira-2a8b99`), their review (`claude/modest-wilbur-4f6479`), the release
  pipeline's pins (`claude/xenodochial-archimedes-6d62bf`), `main` as of `5e0c80f` (the Apps page,
  the handover fix, eight dependency advisories), the tunnels.json test fix
  (`claude/fervent-clarke-a27dce`) and the dependency update made on main's side
  (`claude/dazzling-bun-5769fc`). **The audit's three migrations were renumbered**: main had
  added its own migration 18 and pushed it, so `tag_rules.bound_ids` is now 19,
  `tunnels.cross_site` 20 and `held_names` 21 (the turns' documents still say 18, 19 and 20).
  Main's four new routes have rows in the route x principal table, and the test passes with them.
  **Not audited**: the Apps page and the handover fix came from main after the audit.
  **Gates on `ab994d4`** (the 0.3.0 commit; the auditor, macOS): clippy clean; `cargo deny check`
  passes; `cargo test --locked --workspace` passes in three of three runs (server unit 354 / 3
  ignored, `trust` 126 / 11, `flood` 1, `e2e` 90 / 8, CLI 70, core 55); the six browser sign-in
  tests pass; ignored `trust`: 7 pass, 4 fail as recorded (SEC-055's record, SEC-009's two strict
  tests, which assert a removal the owner did not choose, and SEC-014); ignored server tests: 3
  fail as recorded (SEC-062, SEC-067, SEC-092's original test); a release build reports 0.3.0
  and `scripts/smoke-test.sh` passes on it. Not run: anything on Linux or Windows, benchmarks on
  the merged branch. `docs/ROADMAP.md` ("Security: after the 2026-11 audit") lists what is
  outstanding.
- **Pushed, and CI failed on Linux** (2026-12-07). On the owner's word ("Yes, push main") `main`
  was fast-forwarded to `e36ed29` and pushed to GitHub: the audit's record is public from that
  commit on. CI on it: cargo-deny, the macOS tests, the Windows clippy check and the Docker images
  passed (so the actions pinned by commit and the images pinned by digest resolve: SEC-075's pins
  ran for the first time); **"Test (ubuntu-24.04)" failed**. The job's log needs a sign-in, so
  the auditor rebuilt `e36ed29`'s tests for Linux (aarch64, static musl) and ran them in a local
  virtual machine: one test fails every time,
  `an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack`, which had only ever
  run on macOS. It is finding **SEC-094** (lead LR-35): fixed by a fixer in `91d1c00`, verified
  by the auditor on Linux and macOS, reviewed (`turns/after-audit/REVIEW-SEC-094.md`). With the
  fix, all six suites pass on Linux in that machine (once, at CI's limit of 65,536 open files),
  and clippy, `cargo deny check` and `cargo test --locked --workspace` pass on macOS. At the
  machine's own limit of 1,024 open files the `trust` suite fails (lead LR-68).
- **The fix pushed; CI passes on Linux and failed once on macOS, cause not known** (2026-12-07,
  on the owner's word: "Yes, push the fix"). `main` is at `da3f08a` on GitHub. CI on it:
  "Test (ubuntu-24.04)" passes (the first time the `e2e` and `trust` suites ran on GitHub's
  Linux), cargo-deny, the Windows clippy check and the Docker images pass; **"Test (macos-15)"
  failed** in `cargo test --locked --workspace` after 13 minutes (exit 101; the same job passed
  on `e36ed29` in 15 minutes, and the two commits differ in the archive walk and in documents).
  Which test failed is not known: the log needs a sign-in. Not reproduced: on the auditor's Mac
  the full suite passes on `91d1c00`, and `trust` and the server's tests pass two of two runs at
  background priority with three test threads (about ten times slower than usual).
  **Run again by the owner on 2026-12-08, the whole run passes** (attempt 2 of run 47948268683:
  both test jobs, clippy on Windows, cargo-deny, the images; read by the auditor from GitHub's
  public record). So `da3f08a` is green in CI, and the first attempt's macOS failure stays
  unexplained (lead LR-70).
- **Release `v0.3.0` published by the owner; its workflow failed in the tests; the cause is a test,
  found and fixed** (2026-12-09). The owner created the release on `da3f08a` (17:50 UTC). "Build
  and release" (run 48366551603) failed in `cargo test --locked --workspace` on both Linux and
  macOS, six to seven minutes in, so nothing was built or attached: the release has no files, and
  `--upgrade` on a 0.2.0 machine finds nothing until it has. The auditor then caught
  `e2e` `a_new_server_process_takes_no_connection_before_its_certificates_are_in` (from main's
  handover fix, not audited) hanging in the Linux virtual machine: it sends the old server
  SIGSTOP and connects at once, but `kill` returns before the process has stopped, and on a busy
  machine the old server takes the test's connection and freezes holding it (seen with `ss`: the
  connection an established socket of the stopped process, the listening queue empty), so the
  upgrade times out after 120 s. Run four at a time there: 7 of 18 runs hung before the fix, all
  the same way. **The server is not at fault**: only the test freezes a server. Fixed in the test
  by a fixer (`713c05d`: it waits until the process reports that it stopped): 0 of 40 runs hang
  on Linux; `e2e` passes whole on Linux and macOS, clippy clean. Not shown on macOS, where the
  fixer could not make it hang in 144 runs before the fix, and where it is not known whether
  the stop is reported only once every thread has stopped. That this is the test that failed on
  GitHub (three of five test jobs on `da3f08a`, lead LR-70) fits the timings and is not
  confirmed: the logs need a sign-in. `713c05d` is not pushed, and the tag is on `da3f08a`: the
  release's workflow can only pass by being run again there. The deployed servers are not
  touched.
- **The test fix pushed; CI on it is still red, for two reasons not yet known** (2026-12-09, on
  the owner's word: "Yes, push it"). `main` is at `8c7f549`. CI (run 48374266296): the macOS
  tests, the Windows clippy check and the images pass; **"Test (ubuntu-24.04)" failed** 11.7
  minutes into the tests (a full pass took 12.5: so late, in `trust` or the server's tests, and
  not in `e2e`, where the handover test is); **cargo-deny failed** in five seconds, while
  `cargo deny check` passes on the auditor's machine at the same hour ("advisories ok, bans ok,
  licenses ok, sources ok"). Neither log has been read (a sign-in). Test jobs on GitHub have now
  failed five times in eight on three commits whose tests all pass locally: there is more than
  one test that depends on the machine, and without a log the auditor cannot name them.
- **The logs read, the causes found and fixed here; verified on both systems; not pushed**
  (2026-12-10). The owner signed `gh` in ("can you use gh I signed in there"), so every failed
  job's log was read (kept in the scratchpad, `ghlogs/`). There were seven causes, none of them
  in the product's behaviour towards a user: (1) the archive walk on Linux, SEC-094, fixed
  `91d1c00`; (2) the handover test's SIGSTOP race, fixed `713c05d`: confirmed, it is what failed
  the release's Linux job; (3) to (6) four more tests that depend on the machine (lead LR-72),
  fixed in the tests by a fixer: `af4b75d` (which also corrects SEC-084's figure: a head is
  dependably served only up to 64 KiB, not 110), `02cffb9`, `b8eedd8`, `b29ebdc` (which lowers
  the flood test's bar: lead LR-73); (7) cargo-deny: `serde` 1.0.229 was yanked on 2026-12-08
  and `ecdsa` 0.17.0 on 2026-12-09, the second for a security fix (lead LR-74). The auditor
  moved both in `Cargo.lock` (`da40389`, `0f47e76`): the owner had said yes to each earlier
  update of this kind, and was not asked again for these two before they were committed; they
  are not pushed, and pushing is the owner's word. **Runs on `0f47e76`.** macOS: clippy clean,
  the whole suite passes (core 55, server 354, cli 70, e2e 90, flood 1, trust 126), `cargo deny
  check` "advisories ok, bans ok, licenses ok, sources ok". Linux (the auditor's virtual
  machine, 65,536 open files): one whole round passes with the same counts; the four changed
  tests and the handover test pass 12 of 12 in sequence, and the `connect` test 40 of 40 alone.
  An earlier round and five single runs failed there: each of those straddled a sleep of the
  auditor's Mac (`pmset -g log` against the logs' times), where a 20-second session and the
  15-second request deadline run out while the machine is suspended; one server test failed on
  `._` files the auditor's own copy had put in the tree. Not counted as test failures; not
  proof either that a slow machine cannot produce them. **The release**: `v0.3.0` is still on
  `da3f08a` with no files; five of these seven causes are in the tests at that commit, so
  running its jobs again can fail again.
- **Pushed; the tests pass on GitHub on both systems; cargo-deny failed on advisories of that
  day; updated here, not pushed** (2026-12-10, on the owner's word: "Yes, push"). `main` is at
  `52b569a`. CI run 48662015188: "Test (ubuntu-24.04)" and "Test (macos-15)" succeeded, the
  first time both have on one commit since the audit was merged; Windows clippy and the images
  succeeded; cargo-deny failed on six advisories published after the auditor's check that
  morning: five against `lettre` 0.11.24 and one against `p521` 0.14.0 (lead LR-75). The
  auditor moved both in `Cargo.lock` (`lettre` 0.11.26, `email-encoding` 0.4.4, `p521` 0.14.1),
  again before asking; on that commit, on macOS, clippy is clean, the whole suite passes (55,
  354, 70, 90, 1, 126) and `cargo deny check` says "advisories ok, bans ok, licenses ok,
  sources ok". Not run on Linux: no code of ours changed. Not pushed.
- **CI is green on `main`** (2026-12-10, pushed on the owner's word: "Yes, push"). `main` is at
  `b4070a6`. CI run 48669149062: all five jobs succeeded (the tests on ubuntu-24.04 and
  macos-15, Windows clippy, cargo-deny, the images), read with `gh`. The release `v0.3.0` is
  still on `da3f08a` with no files: its workflow has not run on this commit, and what it builds
  and signs has never been seen to finish since the pins.
- **Release 0.3.0 is out, with its files** (2026-12-10, on the owner's word: "Yes, republish").
  The auditor, with `gh`: pushed `de0f7f5` to `main`; deleted the release `v0.3.0` and its tag
  (it was on `da3f08a`, with no files); published `v0.3.0` again on `de0f7f5` with the same
  notes and two lines corrected (the header limit; the dependency list). The release's
  workflow, run 48673770864, succeeded in every job: the tests on both systems, four builds,
  the images, "Publish release assets" and "Push images". This is the first time the workflow
  has run to the end with SEC-075's pins. The release has 15 files (the CLI and the server for
  four targets, three archives and a zip, `release.json`, `release.json.sig`, `SHA256SUMS`).
  **Not checked by the auditor**: no file was downloaded, so neither the signature nor the
  checksums were verified here, and no machine has upgraded to it yet. **CI on the same commit
  failed** (run 48673732518, "Test (ubuntu-24.04)"): `trust`
  `a_requests_head_may_carry_60_kib_of_cookies_and_not_128` got no answer at all for 128 KiB of
  cookies where it expects 431; the same test passed in the release's own Linux job on that
  commit. With a fixer (lead LR-76).
- **The last failing test fixed here; not pushed** (2026-12-11). LR-76: the head-limit test
  wrote its whole 128 KiB before reading and lost the 431 to the reset that follows it; fixed in
  the test by a fixer (`bc73b5d`), verified by the auditor on Linux and macOS (the row has the
  runs). `main` is at `de0f7f5`, where CI is red for this one test; the release is not
  affected (its own jobs passed there).
- **CI is green on `main` at `dbd34af`** (2026-12-11, pushed on the owner's word). Run
  48854150518 succeeded in every job: "Test (ubuntu-24.04)", "Test (macos-15)", "Clippy
  (windows-2022)", "cargo-deny" and "Docker images". The head-limit test passed on both systems.
  One run is not proof the race is gone in CI; the reasons to think so are the forced variant
  in LR-76's row. Release 0.3.0 stays on `de0f7f5`; the three commits after it change a test and
  this record, no product code.
- **Both of the owner's servers run 0.3.0** (2026-12-11, at the owner's word: "can you do do 3 for
  me, and then do 1"). Built on each box from `main` at `dbd34af` (the product code of `v0.3.0`;
  the three commits after the tag change a test and this record). On each: the new build first
  migrated a copy of the database (17 to 21, every table's rows kept, one new empty table
  `held_names`) and started offline on that copy with the real configuration; then the switch.
  **doug-mini** (from `ef700a6`, a build of 2026-11-16): sites failed for 6 to 7.5 s; four
  machines back within 3 s; no warning or error in the log 15 minutes on; rollback is image
  `magicpipes:pre-0.3.0` with the backup `magicpipes-20261211-193708.db`, both needed.
  **dappleboxsp** (from 0.2.0): down about 8 to 11 s; both machines back within 2 s; from the box
  itself 300 of 300 requests answered; rollback is `magicpipes:0.2.0` with
  `data.bak-0.2.0-20261211-194807`. **The six agent containers followed** the same day, at the
  owner's word ("Yes, recreate"): three on doug-mini, one on its devbox VM (the image copied
  over), two on dappleboxsp. Each came back at protocol 14 with its tunnels restored, each
  site failed for half a second or less, and every `outdated_agent` alert closed; the older
  agent images are kept (`magicpipes:pre-one-port` on doug-mini, `magicpipes:pre-0.3.0` on
  devbox, `magicpipes-agent:0.2.0` on dappleboxsp). **Not done**: no release file was
  downloaded, the servers were built from source, so the signature and checksums are still
  unchecked by hand; the owner's own machines (laptops) were not touched.
  **Seen on the way**: ten private tunnels on doug-mini now fall under the rule that refuses
  changes from other origins (SEC-013); nobody has tried their applications in a browser since.
  `live-media.vibya.app` answers 502 because its application has been stopped for ten days, not
  because of the upgrade. The owner's Mac's agent has been disconnected since 2026-12-10 (lead
  LR-77).
- **LR-77 fixed and on `main`; in no release** (2026-12-11, `46299a5`, pushed with `1711a76` on
  the owner's word: "Yes, push"). An agent refused for room on all its connections now keeps
  trying and comes back by itself. The row has the test and the runs on macOS and Linux. CI run
  48884553069 on `1711a76` succeeded in every job, the Windows clippy check included (the first
  time the fix was compiled for Windows). Machines get it with the next release or a rebuild;
  the owner's Mac's agent still runs its build of 2026-11-30 and was not touched.
- **The tests and CI take less than half the time, with the same tests** (2026-12-11, at the
  owner's word: "lets run through this plan automtatically, the objective is to reduce the test
  churn and long running test without losing any coverage"). Measured first, changed by a fixer,
  checked by the auditor, pushed as `1711a76..389eb63`.
  - **Where the time went** (CI run 48854150518, the `cargo test` step): Linux 724 s, of which
    `trust` 416, `e2e` 148, the CLI's unit tests 81, compiling 45; macOS 897 s, of which `trust`
    517, `e2e` 234, compiling 93. About 80 `trust` tests begin by signing five people in, some
    twenty password hashes by an unoptimized server, 7 s each before the test proper.
  - **What changed.** `91c3b34`: `argon2` and `blake2` are optimized in dev and test builds
    (debug assertions stay on; release builds unchanged). `95a3a91`: the `magicpipesd` the tests
    build asks for the same tokio features as `cargo test`, so it no longer compiles tokio and
    fifteen crates above it a second time (the server under test now has tokio's `test-util`
    compiled in, as the agent under test already had). `01c843d`: four tests wait out a shorter
    interval of the same kind (below), `Env::eventually` looks sooner at first, and the deepest-
    folder archive test builds its folders without a lookup per level. `2308641`: CI runs the
    tests in three jobs per system side by side (`trust`, `e2e`, the rest with clippy), and not
    at all for a push or pull request that changes only `docs/` or Markdown files. `41c3480`: two
    tests whose application restarts on its port take one below the ephemeral range (one failed
    once with "address in use" during the fixer's runs). `389eb63`: one shortening taken back at
    the auditor's word (next point).
  - **Nothing a test proves was given up; one change was refused.** The auditor read every
    changed line. No test function, `#[ignore]` or assertion was removed; two assertions were
    added. The names of the 723 tests in the auditor's run before the work and in the run after
    it are identical (22 of them ignored in both). The four shortened waits: the message-mixing
    test's server closes an idle connection after 3 s instead of 30 (four attacks end by that
    close; what is asserted after each is unchanged); the two cookie-expiry tests use 15 s
    sessions instead of 30; the rolled-back-upgrade test's agent takes 2 s for the one-minute
    cooldown, through `MAGICPIPES_TEST_ASK_COOLDOWN_SECS`, which only debug builds read (the
    only product code changed), still asks past the cooldown, now also demands the agent's line
    that it waits out the 600 s back-off, and the minute and the 600 s are pinned by a unit
    test. **Refused**: `the_agent_tells_nothing_to_a_server_it_cannot_authenticate` had been cut
    from watching the agent's attempts for 20 s to 5 s; that is a shorter look at the thing
    under test, so it went back to 20 s (`389eb63`).
  - **Runs by the auditor on the final code.** macOS (16 cores): clippy clean, `cargo deny check`
    passes, the full suite passes with core 55, server 354 (3 ignored), CLI 71, `e2e` 91 (8),
    `flood` 1, `trust` 126 (11); `trust` took 57 s where it took 171 s. Static Linux (the VM, 4
    CPUs): every suite passes, `trust` three times and `e2e` twice without a failure; `trust`
    119 s where it took 346 s, `e2e` 104 s (115 s), the CLI's unit tests 30 s (54 s). The CI
    guard was run by hand: it passes as committed and fails, naming the target, when a test
    file is named by no job.
  - **CI on `389eb63`** (run 48906325900, every job succeeded, with the same counts in the logs):
    the whole run took 7 min 2 s where the last took about 16. Longest job "Test trust
    (macos-15)" 6 min 26 s; on Linux `trust` 3 min 57 s, `e2e` 3 min 36 s, the rest 5 min 45 s.
    The suites themselves: `trust` 157 s on Linux (416 s) and 236 s on macOS (517 s); `e2e` 138 s
    (148 s) and 199 s (234 s). Every test job started without a cache (the cache keys are new),
    so each compiled everything; a later run should be shorter, which is not measured.
  - **The skip seen working**: the commit that added this record (`9e97185`, `docs/` only) was
    pushed and started no CI run (none listed for it a minute later; the last run is still
    the one on `389eb63`).
  - **Not done, and costs.** The alert, health, single-sign-on and mail tests that wait on fixed
    product intervals (10 s samples, a 12 s send timeout) are as long as before: 20 to 50 s
    each. The archive test still takes 30 s on Linux; what is left is the product's own lookup
    per entry. Three test jobs per system use more runner minutes in total than one did (each
    compiles for itself) and keep three caches where there was one. Job names changed ("Test
    trust (ubuntu-24.04)" and so on); `main` has no branch protection or ruleset, so nothing
    waits on the old names. No build or test that CI runs reads a Markdown file or `docs/`
    (searched: every `include_str!`, the test sources, the `Dockerfile`); the release workflow
    copies `README.md` and license files into its archives, which CI never checked.
- **Since the audit ended, two dependencies were updated** (2026-12-07, on the owner's word, by a
  fixer; lead LR-65 has the runs): `serde_json` 1.0.157 for two advisories published after the
  final gates (RUSTSEC-2026-0649, RUSTSEC-2026-0650; `3af6de0`), and `pin-project-lite` 0.2.19
  for a yanked 0.2.17 (`520b395`). On `520b395` `cargo deny check`, clippy, one full test run and
  the browser sign-in tests pass. The gates below are as they were on the day.
- **Gates at the end** (`bfe474e`, the last product commit; run by the auditor 2026-11-30,
  macOS, Rust 1.99.1): clippy clean; `cargo deny check` passes;
  `cargo test --locked --workspace` passes in three of three full runs (server unit 336 / 3
  ignored, `trust` 110 / 17, `flood` 1, `e2e` 87 / 8, CLI 67, core 54); the six browser
  sign-in tests pass; of the ignored tests, five Chrome trust tests and two measurements
  pass, and thirteen fail as recorded (ten in `trust`, three server unit tests), each the
  record of an open finding or of what an exception costs (`turns/T10/VERDICT.md`).
- **Branch**: `claude/magicpipes-security-audit-d49c74`, in the worktree
  `.claude/worktrees/magicpipes-security-audit-d49c74`. The plan was committed on
  `claude/security-audit-sase-plan-4e61ec` (`2c5803b`, on top of release 0.2.0, `cb242fe`); the
  audit session was opened on this branch, which was at `cb242fe`, so the auditor fast-forwarded
  it to `2c5803b` on 2026-11-21 and the audit's commits are made here. The plan's branch is
  untouched.
- **Gates at the base** (`2c5803b`, run by the auditor 2026-11-21, macOS, Rust 1.99.1):
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`: passes.
  - `cargo test --locked --workspace`: passes (core 229, server 58, CLI unit 40, `e2e` 83 passed
    and 8 ignored).
  - `cargo deny check`: **fails**. `advisories FAILED` with six RUSTSEC advisories, all against
    `lettre 0.11.23` (bans, licenses and sources pass). Registered as SEC-001.
  - Chrome and Node 26 are on this machine, so the ignored browser tests can run.

## Turns

| Turn | Workstream | Base commit | Tests added | Findings opened | Fixed and verified | Verdict |
|---|---|---|---|---|---|---|
| T01 | W1 | `2c5803b` | 17 trust tests (cast, hostile agent, route matrix of 151 routes × 15 principals), 1 router unit test; the fixer added 4 unit tests | SEC-001 to SEC-011 | SEC-001 to SEC-005 | W1's boundaries hold after five fixes; six findings open (SEC-006 to SEC-011: three Medium, three Low; see `turns/T01/VERDICT.md`) |
| T02 | W2 | `4b72d19` | 21 trust tests (`evil-app`, raw TLS and HTTP, a Chrome script), 3 unit tests for open findings, 2 in `tunnel_auth.rs`; the fixer added 1 e2e and 1 unit test | SEC-012 to SEC-021 | SEC-006, 010, 011, 015, 016, 017; SEC-007's audit half | Routing, pooling, message framing, cookies, codes and identity headers hold between tunnels. In a browser they don't stay apart: two High findings open (SEC-012, SEC-013), both needing the owner; see `turns/T02/VERDICT.md` |
| T03 | W3 | `a0acd18` | 4 Chrome tests (the T02 one split), 7 trust tests for open findings, 7 end-to-end and 11 unit tests for W3; the fixer added 5 | SEC-022 to SEC-031 | SEC-008, 018, 019, 020, 021, 022, 024, 025 | Sign-in, providers, proxy sign-in, sessions and the management site hold; the sign-in limiters didn't when full (SEC-022, fixed). SEC-012 mitigated, not closed. The first review skipped the scope's code; a second reviewer read it. See `turns/T03/VERDICT.md` |
| T04 | W4 | `eb9f7af` | 11 trust tests for W4, 2 Chrome tests and 6 trust tests for open findings, 3 unit tests; the fixer added 8 unit tests | SEC-032 to SEC-039 | SEC-024 (invitations), 026, 027, 028, 029, 030, 031, 032, 033; SEC-012 in Chrome | Each entry point reaches only its own kinds, every revocation ends what is open, a released port or name hands over nothing, the terminal's certificate is narrow and brief. Open connections outlived their credential's expiry (SEC-032, fixed). The review left six Low and Info findings for T05 (`turns/T04/VERDICT.md`) |
| T05 | W5 | `90da131` | 9 tests for open findings, 13 trust and 2 unit tests for W5, a hostile-server harness; the fixer added 4 unit tests | SEC-040 to SEC-054 | SEC-034 to SEC-047 | A hostile server reaches only what the local user configured and can't make the agent run or install anything unsigned; served folders, terminal keys and the agent's files hold on Unix. One Medium found and fixed (SEC-044, an Ingress to an `ExternalName` Service). Windows could not be tested: two Medium findings by reading are deferred to the owner (`turns/T05/VERDICT.md`) |
| T06 | W6 (first part) | `2b0d08d` | 9 tests for open findings, 19 seeded mutation tests over every parser in scope, 16 limiter, flood and failure tests; the fixer added 9 | SEC-055 to SEC-068 | SEC-023, 041 (rest), 048, 051 (Unix), 052, 054, 056 to 063; SEC-053 by reading | No parser of network bytes panics; control traffic gets through a flood of data streams. Limits that gave way: sign-in limiter lock-out, mail, archive slots, device logins (fixed). The review found three Medium gaps in shared limits (the handshake stage, the DNS responder, the audit log) for T07. Part of W6 was not reached and moves to T07 (`turns/T06/VERDICT.md`) |
| T07 | W7 and more of W6 | `3be90a4` | 8 tests for open findings, 5 for W6's rest, 10 for W7 (outbound requests, mail, file modes, versions); the fixer added 12 | SEC-069 to SEC-078 | SEC-048 (rest), 049 (base domain), 065, 068, 069, 071 to 074, 076; SEC-066 and SEC-070 fixed with tests to correct | Outbound requests, secret files, mail transport and logging content hold. The release pipeline trusts mutable tags (SEC-075, for the owner). **SEC-064's fix doesn't work on a live server, and a cheaper variant (SEC-077) holds the management host with 16 addresses: both High, open.** The workspace test gate fails on two timing tests. Some of W6 is still untested and goes to T09 (`turns/T07/VERDICT.md`) |
| T08 | W8, with T07's remainders | `8ad36ce` | 6 tests corrected, 6 for open findings and leads, 10 for W6's rest (ISO-Q3, ISO-Q5, the gateway, terminals); the fixer added 3 | SEC-079 to SEC-086 | SEC-064, 066, 070, 072, 074, 076, 079, 081 (one provider), 086; SEC-077 for the management host; SEC-082 fixed, its number open | The listeners no longer give every place to connections that are silent, idle or still in their handshake, and the management host gives way under pressure; the tunnels' side still holds no place against requests that never finish (SEC-077, High, open). Parity with Zscaler Private Access, Cloudflare Access and ngrok: 5 rows hold, 7 gaps worth closing, 3 exceptions (`turns/T08/PARITY.md`). See `turns/T08/VERDICT.md` |
| T09 | Regression | `5f8b571` | 3 test-author runs: 20 tests added (SEC-013's rule, SEC-077, SEC-083, SEC-085, LR-47 to LR-52), 5 runs of each suite, every verified finding's test checked; the harness fixed twice; the fixer added 10 | SEC-087 to SEC-093 | SEC-013, 077, 083, 085, 087, 088, 089 | Both High findings are closed: private tunnels refuse changes from other tunnels' pages (the owner's choice), and one network can no longer hold the public listener. The whole change of the audit read as one: no fix undoes another, one wire field and two migrations, all additive. Three findings from the last review stay open (SEC-091 Medium). See `turns/T09/VERDICT.md` |
| T10 | Closure | `1efb5a7` | 4 tests added (SEC-091, SEC-092, SEC-093, LR-57), the flood test moved to its own binary, the stand-in agent given the real one's patience; the fixer added 2 | none | SEC-092, SEC-093 | The suite is reliable again (the T09 failure was a flood test starving its neighbours of buffers); the last review's two small findings are fixed; SEC-091 (Medium) is confirmed by a test and left for the owner. The audit ends: see `FINAL-REPORT.md` |

## Findings

One row per finding; the detail is in `findings/SEC-NNN-*.md`. Status: `open` → `fixed` (the
fixer says so) → `verified` (the reviewer agrees and the auditor reran the test) | `excepted`
(EXC id, awaiting or with the owner's signature) | `deferred` (why) | `rejected` (not a finding;
why).

| Id | Severity | Title | Breaks | Found | Status | Test |
|---|---|---|---|---|---|---|
| SEC-001 | Medium | `lettre 0.11.23` has six published advisories; `cargo deny check` fails | ASVS V15, A03 | T01, base gates | verified (T01) | `cargo deny check` |
| SEC-002 | Medium | A refused request for a taken public port names the tunnel that holds it | ISO-C1, C6 | T01, test | verified (T01) | `trust` `a_taken_port_is_refused_without_naming_whose_it_is` |
| SEC-003 | Medium | A re-registration turns an existing private tunnel public | ISO-C1, S5 | T01, test | verified (T01); behaviour change for the owner to confirm | `trust` `a_machines_token_cannot_turn_a_private_tunnel_public` |
| SEC-004 | Medium | The audit log doesn't record which tags an invitation gave | ISO-I8, S7 | T01, test | verified (T01) | `trust` `an_invitations_tags_are_in_the_audit_log` |
| SEC-005 | Medium | Members can publish `login`, `auth`, `sso` and similar names under the base domain | S2, ISO-C1 | T01, test | verified (T01) | `trust` `a_member_cannot_publish_names_that_pass_for_the_product` |
| SEC-006 | Low | A management session cookie sent to a tunnel host is passed on to the application | ISO-I7, I5 | T01, test | verified (T02); `needs-bench` on Linux | `trust` `the_management_session_never_reaches_an_application` |
| SEC-007 | Medium | A machine's token still makes a private hostname public: remove, then add | ISO-C1, S5 | T01, review | fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `72b50e4`: a removed tunnel's name is held for whoever had it for 30 days, a private one comes back only as private, and an administrator releases it sooner; the audit half verified (T02) | `trust` `an_agents_removals_and_new_tunnels_are_in_the_audit_log`, `a_private_name_stays_private_through_remove_and_add`; un-ignored after the audit, with `a_removed_name_is_kept_for_whoever_had_it_until_an_administrator_releases_it`, `a_held_private_name_comes_back_private_or_once_released_as_anything`, `control` `a_removed_tunnels_name_is_kept_for_whoever_had_it` |
| SEC-008 | Medium | A registration empties a public port's allow-list in place | ISO-C2, S5 | T01, review | verified (T03); behaviour change for the owner | `trust` and `control/tests.rs` `a_registration_never_widens_a_ports_allow_list` (and T02's two) |
| SEC-009 | Medium | "Reset password" leaves the SSH keys and machines an intruder added | ISO-I7 | T01, review | fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `8072ad6`: a reset lists SSH keys and machines for review and deletes unused enrollment tokens, as the owner chose; it does not remove them itself | `trust` `a_password_reset_lists_what_an_intruder_added_and_an_administrator_removes_it`, `an_ssh_key_listed_after_a_password_reset_ends_when_an_administrator_deletes_it`, `the_page_after_a_password_reset_lists_ssh_keys_and_machines_and_leads_to_removing_them`; `control` `a_password_reset_deletes_unused_enrollment_tokens_and_lists_what_stays`. Ignored (the strict reading, not chosen): `a_password_reset_ends_what_an_intruder_added`, `a_password_reset_ends_an_ssh_key_an_intruder_added` |
| SEC-010 | Low | A failed directory reload keeps revoked access working | fail closed, ASVS 8.3.2 | T01, review | verified (T02) | `control` `a_failed_directory_reload_keeps_no_revoked_access` |
| SEC-011 | Low | Members still publish the management host's label and lookalike names | S2 | T01, review | verified (T02) for the management label; lookalikes are the owner's | `control` `the_management_hosts_label_is_not_a_tunnel_name` |
| SEC-012 | High | A service worker left by a name's previous holder reads the next holder's private tunnel as its visitor | ISO-B5, R5, S8 | T02, test | verified (T04) in Chrome; Firefox and Safari not tried; the remainder is Low: EXC-25 accepted by the owner 2026-12-07, and the owner's rule about names; `needs-bench` on Linux; after the audit the name rule is built (`72b50e4`, reviewed after the audit, `turns/after-audit/REVIEW.md`): a removed name is held 30 days, so EXC-25 covers only a name that changes hands after the hold | `trust` `browser_a_names_previous_holder_gains_nothing_from_its_service_worker`, `browser_a_relaying_worker_does_not_keep_the_visitor_out` |
| SEC-013 | High | A page on one tunnel acts on another private tunnel as its visitor (requests, WebSockets, logout) | ISO-B3, S1 | T02, test | verified (T09): the edge rule the owner chose; the opt-in's shape is for the owner to see (2) | `trust` `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel`, `the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone`, `browser_a_sibling_cannot_act_on_another_tunnel` (Chrome); `e2e` `a_private_tunnel_takes_changes_from_other_origins_only_when_added_with_allow_cross_site` |
| SEC-014 | Medium | A page on one tunnel sets cookies for its siblings and pushes out the management session | ISO-B4 | T02, test | excepted (EXC-13, accepted by the owner 2026-12-07) | `trust` `browser_a_sibling_cannot_plant_or_push_out_cookies` |
| SEC-015 | Medium | A tunnel cookie issued in the same second as "sign out everywhere" keeps working | ISO-I6 | T02, test | verified (T02); `needs-bench` on Linux | `trust` `a_cookie_from_the_second_of_a_sign_out_ends_with_it` |
| SEC-016 | Low | The pages MagicPipes serves on tunnel hosts send no HSTS | ISO-B7 | T02, test | verified (T02); `needs-bench` on Linux | `trust` `pages_magicpipes_serves_on_tunnel_hosts_send_hsts` |
| SEC-017 | Low | An application's cookie for its own hostname reaches another member's hostname below it | ISO-I5, B4 | T02, test | verified (T02) for `Set-Cookie`; `needs-bench` on Linux | `trust` `an_applications_cookie_never_reaches_a_hostname_below_its_own` |
| SEC-018 | Low | A second revocation in the same second spares what was issued after the first | ISO-I6 | T02, review | verified (T03) | `store/users.rs` `a_second_revocation_in_one_second_ends_what_was_issued_after_the_first` |
| SEC-019 | Low | An application can set MagicPipes' own cookies on its tunnel host; the sign-in state cookie's value isn't checked | ISO-I5, B4, I2 | T02, review | verified (T03); `needs-bench` on Linux | `trust` `an_application_cannot_set_magicpipes_own_cookies`, `a_sign_in_state_the_server_did_not_make_is_refused` |
| SEC-020 | Low | Forwarding headers a client sends, other than three, reach applications as sent | ISO-I4 | T02, review | verified (T03); underscore spellings are SEC-028; `needs-bench` on Linux | `trust` `a_client_cannot_say_which_port_prefix_or_address_it_asked_for` |
| SEC-021 | Low | Any page signs a visitor out of a tunnel (`/.magicpipes/logout`, any method, any origin) | ISO-B3 | T02, test (L09) | verified (T03); `needs-bench` on Linux | `trust` `only_the_tunnels_own_page_signs_its_visitor_out` |
| SEC-022 | Medium | A full sign-in limiter table stops limiting: new accounts aren't counted, blocked clients are let back in | ISO-Q4 | T03, test | verified (T03) | `control/users.rs` `a_full_table_of_throttled_accounts_still_slows_down_the_next`; `mgmt/mod.rs` `a_flood_of_other_addresses_does_not_unblock_a_client` |
| SEC-023 | Low | Many addresses push someone's waiting device login out of the table | ISO-Q4 | T03, test | verified (T06); its edge is pinned by a test and listed under EXC-26 | `control/device.rs` `a_waiting_login_outlasts_clients_with_many_addresses` |
| SEC-024 | Info | Audit entries for what a provider sign-in changes name `anonymous` as the actor | ASVS V16 | T03, test (LR-01) | verified (T03, T04); the server's own actions are the owner's | `control/tests.rs` `tags_a_rule_gives_are_logged_with_their_source_as_the_actor`, `an_invitation_accepted_through_a_provider_is_logged_as_its_person` |
| SEC-025 | Low | The tunnel error page doesn't escape its message | ASVS V1 | T03, reading (LR-07) | verified (T03); `needs-bench` on Linux | `data/proxy.rs` unit test of `error_page` |
| SEC-026 | Info | A sign-on that confirms an address doesn't reload the directory (fails closed) | CLAUDE.md refresh rule | T03, test (LR-03) | verified (T04) | e2e `a_confirmed_address_gets_its_domains_tag_at_once`; `trust` `an_address_confirmed_by_its_emailed_link_gets_its_domain_tag_at_once` |
| SEC-027 | Medium | A tunnel cookie is bound to the hostname, not the tunnel: one from a name's earlier private tunnel skips SEC-012's measures | ISO-B5, R5 | T03, review | verified (T04); `needs-bench` on Linux; 0.2.0's tunnel cookies stop working once | `trust` `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next`, `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing` |
| SEC-028 | Low | Underscore spellings of forwarding and identity headers reach applications | ISO-I4 | T03, review | verified (T04); `needs-bench` on Linux | `trust` `underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application` |
| SEC-029 | Info | Recovery codes are 80-bit secrets stored as unsalted SHA-256 | ASVS 6.5.2 | T03, review | verified (T04): 120 bits; the owner decides whether that will do | `totp.rs` `a_new_recovery_code_carries_at_least_112_bits` |
| SEC-030 | Low | Removing a sign-in provider leaves the sessions it gave and its rules' tags | ISO-I6 | T03, review (second pass) | verified (T04); left: SEC-039, LR-25 | `trust` `removing_a_provider_ends_what_it_alone_vouched_for` |
| SEC-031 | Low | GitHub organization and team rules match by name; a freed name gets the tag | ASVS 10.5.2 | T03, review (second pass) | verified (T04) once bound; left: SEC-037 | `github.rs` `two_organizations_with_one_name_are_told_apart` |
| SEC-032 | Low | An open terminal, desktop or `connect` connection outlives the session or pass that opened it | ISO-I6 | T04, test (L19) | verified (T04); `needs-bench` on Linux. 6a (an 8-hour pass for API tokens, never past the token's expiry): fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `1695463` | `trust` `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it` |
| SEC-033 | Info | Without Fetch Metadata, a sibling's form still signs a visitor out of a tunnel | ISO-B3 | T04, test (LR-19) | verified (T04); `needs-bench` on Linux | `trust` `without_fetch_metadata_a_siblings_post_does_not_sign_a_visitor_out` |
| SEC-034 | Low | A machine's sshd that never answers the channel request holds a browser terminal slot for good | ISO-Q5 | T04, review (T04-R-1) | verified (T05) | `trust` `a_machine_that_never_opens_a_channel_cannot_use_up_a_persons_terminals` |
| SEC-035 | Low | A streaming response from a private tunnel outlives revocation and the cookie's expiry | ISO-I6 | T04, review (T04-R-2) | verified (T05); left: SEC-048; `needs-bench` on Linux | `trust` `a_streaming_response_from_a_private_tunnel_ends_with_the_visitors_access`, `…_ends_when_its_cookie_expires` |
| SEC-036 | Low | A trusted proxy's PROXY header with no address makes the client count as the proxy, for allow-lists and limits | CLAUDE.md client addresses | T04, review (T04-R-3) | verified (T05) | `trust` `a_proxy_header_without_a_client_address_matches_no_allow_list` |
| SEC-037 | Low | A GitHub rule binds to whichever organization of that name signs in first, and the Tags page doesn't show which | ISO-C3 | T04, review (T04-R-4, on SEC-031's fix) | verified (T05); binding at creation is the owner's | `control/tests.rs` `the_rules_list_says_which_organization_a_github_rule_is_bound_to` |
| SEC-038 | Info | On a name's next private tunnel, the previous holder's worker reads who visited from the 403 | ISO-B5 | T04, review (T04-R-5, on SEC-027's fix) | verified (T05); `needs-bench` on Linux | `trust` `a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next` |
| SEC-039 | Info | If ending a removed provider's sessions fails, removing it again does nothing | CLAUDE.md fail closed | T04, review (on SEC-030's fix) | verified (T05) | `control/tests.rs` `removing_a_provider_again_ends_what_a_failed_removal_left` |
| SEC-040 | Info | A hostile server writes forged lines and escape sequences into the agent's log (debug level) | ISO-A6 | T05, test (LR-12) | verified (T05) | `trust` `a_hostile_server_cannot_write_lines_into_the_agents_log` |
| SEC-041 | Low | `magicpipes connect` writes a server's escape sequences to the terminal | ISO-A6 | T05, test (LR-28) | verified (T05, T06) | `trust` `magicpipes_connect_shows_no_terminal_controls_from_a_server` |
| SEC-042 | Low | A web terminal's program inherits the agent's environment, tokens included | ISO-A3 | T05, test (L23) | verified (T05); left: SEC-053 | `trust` `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret` |
| SEC-043 | Info | The agent's lock files take the umask | ISO-A4 | T05, test | verified (T05) | `trust` `the_agents_lock_files_are_its_users_alone_whatever_the_umask` |
| SEC-044 | Medium | An Ingress to an `ExternalName` Service makes the shared gateway serve any DNS name its author chose | ISO-A5, S9 | T05, test (L24) | verified (T05) | `trust` `an_ingress_to_an_external_name_service_is_refused` |
| SEC-045 | Info | An identity header configured with `_` lets its `-` spelling through | ISO-I4 | T05, test (LR-27) | verified (T05); `needs-bench` on Linux | `data/proxy.rs` `an_identity_header_with_underscores_is_dropped_in_every_spelling` |
| SEC-046 | Low | A sign-in in flight when its provider is removed still makes a session and gets the rule's tag | ISO-I6 | T05, test (LR-25) | verified (T05); left: LR-31 | `trust` `a_sign_in_in_flight_when_its_provider_goes_gives_nothing` |
| SEC-047 | Low | `url` 2.5.8 has a published advisory (RUSTSEC-2026-0592); `cargo deny check` fails | CLAUDE.md dependencies | T05, gate | verified (T05) | `cargo deny check` |
| SEC-048 | Low | A private tunnel's response outlives a revocation published before its head arrived | ISO-I6 | T05, review (T05-R-1, on SEC-035's fix) | verified (T06, T07); `needs-bench` on Linux | `trust` `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` |
| SEC-049 | Low | A hostile server chooses where the agent's `add` probe connects | ISO-A1 | T05, review (T05-R-2) | the port: fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `5ec90c6`: the server says the port of its public addresses (protocol 14), the agent keeps the first it is told and the `add` check goes to no other. The host and the base domain are fixed and verified (T06, T07) | `trust` `a_hostile_server_cannot_choose_where_the_add_probe_connects`, `the_add_probe_connects_only_at_the_servers_own_port`; `e2e` `the_agent_keeps_the_servers_public_port_and_its_add_check_goes_to_no_other` |
| SEC-050 | Medium | Windows: a served file swapped for a link after the check is served from outside the folder | ISO-A2 | T05, review (T05-R-3), by reading | fixed on a Windows 11 machine on 2026-12-23, outside the audit: reproduced there first, then fixed and tested by the fix's author; not yet reviewed by the auditor, and not pushed (the finding has what was reproduced, the fix and what wasn't tried). Before that: deferred, no Windows machine | unit tests in `agent/serve/`: `a_junction_on_the_way_to_a_file_is_not_followed`, `the_file_that_was_checked_is_the_one_served`, `answers_from_the_open_file_are_those_for_its_name`, `swapping_in_a_junction_never_leaves_the_root` (all `#[cfg(windows)]`) |
| SEC-051 | Medium (Windows), Low (Unix) | The CLI trusts whoever answers on the agent's pipe or socket | ISO-A4 | T05, review (T05-R-4), by reading | Unix half verified (T06; the peer check by reading); Windows half deferred: no Windows machine; for the owner. **Wider since the private client (phase 15c, unreleased, 2026-12-16):** until then no request to the agent carried a secret; `magicpipes up` with an API token sends that token to the agent, so on Windows whoever holds the pipe name is handed it (docs/PRIVATE-CLIENT.md, finding 20). EXC-11 was accepted on 2026-12-07, before this; whether it covers it is the owner's to say | `trust` `the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket`, `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` (Unix) |
| SEC-052 | Low | One visitor holds every archive download of an agent | ISO-Q1 | T05, review (T05-R-5) | verified (T06); `needs-bench` on Linux | `trust` `one_visitor_cannot_hold_every_archive_download_of_an_agent` |
| SEC-053 | Info | A writable web terminal still reads the agent's tokens from the agent's own environment (Linux) | ISO-A3 | T05, review (T05-R-6, on SEC-042's fix) | fixed (T06) for agents the CLI starts; verified by reading only: its test needs Linux and was not run | `trust` `a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent` (Linux only; not run) |
| SEC-054 | Low | A server allowed to upgrade an agent can keep it downloading, installing and rolling back | ISO-A6 | T05, review (T05-R-7), by reading | verified (T06) | `trust` `an_upgrade_rolled_back_is_not_asked_for_again_at_once` |
| SEC-055 | Low | Four client addresses take an agent connection's data streams, and its other tunnels with them | ISO-Q2, S10 | T06, test (EXC-18) | excepted (EXC-18, accepted by the owner 2026-12-07); a share per tunnel is the owner's | `trust` `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` (stays ignored); `an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held` pins the numbers |
| SEC-056 | Info | A writable terminal's key has 190.5 bits | CLAUDE.md secrets | T06, test (LR-33) | verified (T06) | `trust` `a_writable_terminals_key_has_at_least_192_bits` |
| SEC-057 | Low | With the client limiter's table kept full, a client that never failed is locked out of sign-in | ISO-Q4 | T06, test (LR-17, on SEC-022's fix) | verified (T06); left: SEC-067 | `mgmt/mod.rs` `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket` |
| SEC-058 | Low | About fifty addresses use up the server's 500 messages an hour | ISO-Q4 | T06, test (LR-15) | verified (T06); left: SEC-068 | `control/email.rs` `a_few_addresses_cannot_use_up_the_servers_mail` |
| SEC-059 | Info | A device login approved twice at once makes two enrollments | CWE-362 | T06, test (LR-21) | verified (T06) | `control/device.rs` `a_login_approved_twice_at_once_makes_one_enrollment` |
| SEC-060 | Low | A provider removed while the settings reload fails stays on offer | CLAUDE.md fail closed | T06, test (LR-23) | verified (T06) | `control/tests.rs` `a_removed_provider_is_not_left_on_offer_when_the_settings_reload_fails` |
| SEC-061 | Info | A sign-in finishing after its provider was removed still spends an invitation, makes an account or links an identity | ISO-I6 | T06, test (LR-31) | verified (T06) | `control/oidc.rs` `a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind` |
| SEC-062 | Info | A panic under a shared lock stops everyone after it until a restart | ISO-Q6 | T06, test (L34) | verified (T06) for 15 locks; the registry lock fails closed (its test stays ignored as the record): **the owner decided on 2026-12-03 to leave it so** | three `a_panic_under_the_…_lock_…` unit tests |
| SEC-063 | Info | An RDP page's request split across WebSocket messages is refused | correctness | T06, test (L33) | verified (T06) | `data/desktop.rs` `a_request_split_anywhere_reads_as_the_whole_request` |
| SEC-064 | High (re-rated T07) | Connections still in their TLS handshake share one count, so the management host isn't counted apart | ISO-Q1 | T06, review (T06-R-2) | verified (T08); `needs-bench`: `upload_1gib` slower on static Linux in both runs, cause not found (LR-50) | `listen.rs` `connections_that_never_finish_their_handshake_leave_the_site_its_places` |
| SEC-065 | Medium | The DNS responder has one global rate: one address starves certificate validation | ISO-Q1, Q5 | T06, review (T06-R-3; L31) | verified (T07) | `certs/dns.rs` `one_sources_flood_of_udp_queries_leaves_a_resolver_its_answer`, `one_address_with_every_idle_tcp_connection_leaves_another_client_its_answer` |
| SEC-066 | Medium | A member's machine can push every earlier entry out of the audit log | ASVS 16.4.2, ISO-Q3 | T06, review (T06-R-4; L29) | verified (T08). The rest, a rate on a machine's registrations: fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `d6cafc8`: `[agents] max_registrations_per_minute` (60) | `control/tests.rs` `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log`, `a_machines_registrations_have_a_rate` |
| SEC-067 | Low | Spending a blocked bucket's one attempt as it opens keeps clients that never failed locked out | ISO-Q4 | T06, review (T06-R-1, on SEC-057's fix) | open: not fixed, no fix found; under EXC-26 (accepted by the owner 2026-12-07); a share per account is the owner's | `mgmt/mod.rs` `an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` |
| SEC-068 | Low | The sign-in links' own share of the mail is used up by thirty addresses | ISO-Q4 | T06, review (on SEC-058's fix) | verified (T07) | `control/email.rs` `an_account_with_no_link_this_hour_gets_one_after_thirty_addresses_used_the_share` |
| SEC-069 | Medium | About 157 client addresses hold every connection place of the public listener | ISO-Q1 | T07, test (LR-42) | verified (T07) for silent connections; left: SEC-077; `needs-bench` (new connections 4% slower on macOS, not run again) | `listen.rs` `a_few_addresses_cannot_hold_every_established_connection` |
| SEC-070 | Low | A burst of gateway, terminal, desktop or `connect` reports drops audit entries silently | ASVS V16 | T07, test (LR-26) | verified (T08); its sibling `session.ended` is SEC-087 (verified, T09) | `data/ssh.rs` `a_burst_of_reports_while_the_control_threads_are_busy_loses_no_audit_entry`, `control/tests.rs` `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins` |
| SEC-071 | Low | Pre-release versions compare as text: `-rc.10` sorts before `-rc.9` | ISO-A1 | T07, test (LR-38) | verified (T07) | core `release.rs` `a_tenth_release_candidate_is_newer_than_the_ninth` |
| SEC-072 | Low | A webhook's error text tells an administrator which ports behind the server are open | API7 | T07, test (L36) | verified (T08); timing still differs (accepted) | `control/notify.rs` `a_failed_webhook_does_not_tell_an_open_port_from_a_closed_one`, `a_failed_webhook_does_not_tell_a_silent_port_from_a_closed_or_open_one` |
| SEC-073 | Info | Mail can be configured to cross the network in clear, without a word | ASVS V12 | T07, reading (L36) | verified (T07); the page looked at in Chrome in T09 (1180 and 1024 px, light and dark; not at 320 px) | none yet |
| SEC-074 | Low | Each refused connection to a port or the gateway writes a warning: a flood sets the log's volume | ASVS V16 | T07, reading (L38) | verified (T08) | `control/device.rs` `a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around`, `control/sso.rs` `a_mail_servers_reply_cannot_write_a_line_of_the_log` |
| SEC-075 | Low | The release pipeline trusts mutable tags: actions, the build cache and base images; no SBOM, provenance or image signature | CI/CD Top 10 | T07, reading (L35) | pinned after the audit (`7ff98fa`); not proven by a run (it needs a push, the owner's to make). Later work: an SBOM, provenance, signed images, licenses in the images | none (by reading) |
| SEC-076 | Low | The Kubernetes examples leave out the usual restrictions | Kubernetes Top 10 | T07, reading | verified (T08) by reading; not applied to a cluster | none (documentation) |
| SEC-077 | High | A connection that sends one request every 25 seconds keeps its place: 16 addresses hold the management host, 157 the tunnels | ISO-Q1 | T07, review (T07-R-2, on SEC-069's fix) | verified (T09); two changed behaviours for the owner to confirm (9m). The remainder (as many separate networks as places) is recorded by a test and is under EXC-26 (accepted by the owner 2026-12-07) | `listen.rs` `a_few_clients_that_asked_once_cannot_hold_every_place`, `only_a_connection_without_a_request_under_way_gives_way`, `on_a_side_with_a_limit_requests_that_never_finish_give_way_too`, `one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish`, `one_network_cannot_hold_every_tunnel_place_with_upgrades_of_its_own`; the remainder: `four_networks_within_their_shares_still_hold_every_tunnel_place` |
| SEC-078 | Low | An administrator can make the server post to any port and path on its own loopback, in release builds too | API7 | T07, test and review (T07-R-3; L36) | excepted (EXC-19, corrected, accepted by the owner 2026-12-07); a setting is the owner's | `control/notify.rs` `a_webhook_reaches_any_port_and_path_on_this_machine` (pins it) |
| SEC-079 | Low | A configuration error quotes the line it is on, a secret written inline included | CLAUDE.md secrets | T08, test (LR-44) | verified (T08) for quoted values; rest: SEC-085 | `config.rs` `a_config_error_does_not_quote_a_secret_written_inline` |
| SEC-080 | Low | One member's machines can take every public port, tunnel name and new certificate of the day | ISO-Q3 | T08, test | fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `d6cafc8`: a member's machines are counted together for tunnels (100), public ports (a quarter of the range) and new certificates a day (20), each a setting | `trust` `one_member_cannot_take_every_public_port_with_several_machines`, `one_members_machines_order_at_most_their_share_of_new_certificates`; `control/tests.rs` `a_members_tunnels_are_counted_across_their_machines` |
| SEC-081 | Low | One stalled identity provider holds the server's sign-in exchanges; other providers' sign-ins are refused | ISO-Q5 | T08, test | verified (T08) for one stalled provider. The rest, two stalled providers: fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `d6cafc8`: a provider's share of the exchanges follows the number of providers (`[users] max_sign_in_exchanges`, 16) | `trust` `a_provider_that_never_answers_holds_up_no_other_providers_sign_in`; `two_providers_that_never_answer_hold_up_no_third_providers_sign_in` (its control changed: see the finding) |
| SEC-082 | Medium | One agent connection makes the server hold over 300 MiB, not the 128 MiB the documentation states | ISO-Q3 | T08, test (LR-40, EXC-22) | fixed (T08); the documented 184 MiB held in every case measured on macOS and the test asserts it (T09); not verified on Linux (LR-59); under EXC-22 | `trust` `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` |
| SEC-083 | Medium | Holding every place of the management host takes 512 small requests a second on kept connections, and cuts every request over 2 s while it lasts | ISO-Q1, Q5 | T08, review (T08-R-1, on SEC-077's fix) | verified (T09); a changed behaviour for the owner to confirm (9m) | `listen.rs` `requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side` |
| SEC-084 | Low | Since SEC-082's fix a request's head is dependably served only up to 64 KiB: about 16 cookies set by one tunnel's page can lock a browser out of the management host and the other tunnels (it took about 100). Corrected 2026-12-09: T09 measured about 110 KiB and 28 cookies on one machine | ISO-B4 | T08, review (T08-R-2, on SEC-082's fix) | open; under EXC-13; documented in the README (T09) | `trust` `a_requests_head_may_carry_60_kib_of_cookies_and_not_128` (renamed 2026-12-09 from `…_100_kib_…`; pins the edge) |
| SEC-085 | Info | A secret written as a number without quotes is still printed in a configuration error | CLAUDE.md secrets | T08, review (T08-R-3, on SEC-079's fix) | verified (T09) for the agent's files; dismissed for the server | `trust` `a_config_json_error_does_not_quote_a_token_written_as_a_number`; `config.rs` `a_config_error_does_not_quote_a_secret_written_as_a_number` |
| SEC-086 | Low | `curve25519-dalek` 5.0.0 has a published advisory (RUSTSEC-2026-0620); `cargo deny check` fails | CLAUDE.md dependencies | T08, gate | verified (T08) | `cargo deny check` |
| SEC-087 | Low | The record that the server ended someone's session is written as `anonymous`, and a flood of failed sign-ins pushes it out of the audit log | ASVS 16.4.2, ISO-Q3 | T09, test (T09-1; LR-52) | verified (T09) | `control/sso.rs` `the_record_of_an_ended_session_outlasts_a_flood_of_failed_sign_ins` |
| SEC-088 | Medium | With uploads and downloads both stalled on one public tunnel, the machine's whole session ends on a passing shortage of kernel buffers (seen on macOS only) | ISO-Q5, Q2 | T09, test (T09-2) | verified (T09) on macOS; not seen on Linux with the unfixed build (the fixer's runs) | `trust` `both_directions_full_on_one_tunnel_do_not_end_its_machines_session` |
| SEC-089 | Low | One machine's churn of tunnel names makes the server keep every name's certificate for a week (server-issued certificates only) | ISO-Q3 | T09, test (T09-3; LR-47) | verified (T09) | `certs/mod.rs` `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates` |
| SEC-090 | Info | A TCP stream a hostile server keeps open still reaches a target after its user removed the tunnel | ISO-A1 | T09, test (T09-4; LR-48) | fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `7021010`: the agent ends a removed tunnel's raw TCP connections and UDP flows itself; one added again over itself keeps them | `trust` `a_kept_tcp_stream_reaches_nothing_once_its_tunnel_is_removed_and_added_again`, `a_tcp_stream_outlasts_its_tunnel_being_added_again_and_ends_with_its_removal`, `a_kept_udp_flow_reaches_nothing_once_its_tunnel_is_removed` |
| SEC-091 | Medium | Raw TCP port tunnels share one pool of connections with no share per client or machine: one member's machines can hold them all | ISO-Q1 | T09, fixer and review (T09-R-2) | fixed after the audit and verified 2026-12-07 (reviewed after the audit, `turns/after-audit/REVIEW.md`; its tests pass in the auditor's runs on the merged branch), `990e8ce`: a share per member (a quarter of the pool unless set) and a limit per client address (256), both settings | `trust` `one_members_port_tunnel_cannot_hold_every_port_connection` (its control changed: see the finding), `one_address_holds_only_its_share_of_port_connections` |
| SEC-092 | Low | A sign-in that finishes while its provider is being removed still marks the email verified and re-enables the account | ASVS 6.8 | T09, review (T09-R-1; LR-43) | verified (T10) by the fixer's test and the reviewer; the test author's own test fails at its stage (a trigger now inside the transaction) and stays ignored: to rewrite | `control/oidc.rs` `a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing`; `a_sign_in_refused_as_its_provider_goes_changes_nothing` (ignored: its stage no longer holds) |
| SEC-093 | Info | A sign-in rule of a kind this release doesn't know is read as an allowed email domain | CLAUDE.md fail closed | T09, review (T09-R-3; LR-22) | verified (T10) | `store/settings.rs` `a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain`, `saving_the_sign_in_rules_keeps_a_rule_of_an_unknown_kind` |
| SEC-094 | Low | On Linux, an archive of a served folder more than about 1,000 levels deep leaves files out and uses up the agent's file handles while it walks; a test build aborts | ISO-Q5, ISO-Q6 | after the audit, 2026-12-07: CI on Linux (lead LR-35) | fixed after the audit and verified 2026-12-07, `91d1c00`: the walk keeps its folders on the heap and closes each before its children (reviewed, `turns/after-audit/REVIEW-SEC-094.md`; the auditor ran the test on Linux, debug and release, and on macOS) | `agent/serve/mod.rs` `an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack` |

## Leads

From `AUDIT-PLAN.md`. Each ends as a finding, an exception, or dismissed with the evidence.

| Lead | Turn | Outcome |
|---|---|---|
| L01 | T01 | Exception: EXC-06, proposed, widened to say that any machine learns that a name or port is taken (`trust` `a_signed_in_member_learns_only_that_a_private_name_exists`). The part that named a tunnel was SEC-002, fixed. Names under a wildcard not tested |
| L02 | T01 | Exception candidate EXC-23 and a proposal for T08: credentials can't be narrowed. `each_credential_does_only_its_own_job` shows an API token follows a demotion and ends with the account |
| L03 | T01 | Dismissed: a check reports a status line only (`control/checks.rs:180-218`), shows only to those who manage the tunnel, and its path is set by the owner's agent (`nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels`) |
| L04 | T01, T03 | Dismissed for pages, API, `/metrics`, history and health (T01), and for alert email (T03: `alert_email_reaches_only_those_who_may_see_its_subject`). Webhooks get every alert by design and are set by administrators |
| L05 | T02 | Finding SEC-013 |
| L06 | T02 | Dismissed as a way into another tunnel: codes only for published private web tunnels, sent only to that host's callback, redeemed only with the host's `__Host-` state cookie (`a_sign_in_code_works_once_for_its_host_and_its_browser`). Code running on the tunnel's own origin gets round it: SEC-012 |
| L07 | T02 | Holds through the tunnel (`identity_headers_reach_an_application_only_from_the_server`, `a_client_cannot_say_where_it_comes_from`). README says "clients can't forge them" without saying the application must be reachable only through the agent: a documentation fix for T02's fixer with SEC-013. A signed assertion is T08's proposal |
| L08 | T02 | Finding SEC-016 |
| L09 | T02 | Confirmed, Low; part of SEC-013 |
| L10 | T02 | Finding SEC-014 |
| L11 | T02 | Holds for the cookie (`a_released_name_hands_its_next_holder_nothing`); the origin's browser state does pass on: SEC-012 |
| L12 | T02 | Holds for 26 framing disagreements (`one_visitors_message_never_lands_in_anothers`) |
| L13 | T03 | No finding. Domain separation holds (`every_signed_kind_opens_only_as_itself`, `no_chosen_field_can_split_a_signed_attempt`). A leak of `session-key` costs every tunnel cookie, code and pass, and with a copy of the database the sealed provider tokens and TOTP secrets. Rotation is deleting the file and restarting, which nothing documents: README, T03's fixer |
| L14 | T03 | Holds: only a verified address links or creates (`an_address_no_provider_verified_reaches_no_account_and_no_tag`); an administrator's own provider as a way in is in the audit log (`an_administrators_own_provider_and_rules_are_ways_in_the_audit_log_shows`) |
| L15 | T03 | Holds: duplicate, respelt and comma-joined headers count as nobody; identity needs the proxy's address as the connection's peer (`a_clients_copy_in_any_spelling_counts_as_a_second_header`, `plain_headers_need_the_proxys_address_and_the_secret`) |
| L16 | T03 | The approval page says where the request came from, the code is 40 bits for 10 minutes, approval is audited (`the_approval_page_says_where_a_sign_in_came_from`). Phishing a person into approving remains, by design: part of EXC-05/EXC-20's neighbourhood, for T08's parity table. The table's edge is SEC-023 |
| L17 | T03 | Confirmed by reading: nothing requires a second factor, and the admin token takes none. EXC-05 and EXC-20; a required second factor is a proposal for the owner |
| L18 | T04 | Holds: the certificate's principal is the account's address from the directory, unique per account and never changed after the account is made (`a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only`). For the owner: the certificate names an address, so an address freed by deleting an account and given to a new one inherits `authorized_principals` lines that name it |
| L19 | T04 | The certificate lasts 360 s, permits a pty only, and its key never leaves the server. What ends a session: every revocation, but not its expiry: SEC-032. A `source-address` option is a proposal for T08 |
| L20 | T04 | Holds as documented: the pass is in `~/.magicpipes/connect.json` (0600), every revocation ends it and its open connections (`every_revocation_…`), it opens nothing but `connect`. Expiry: SEC-032 |
| L21 | T04 | Holds on ports, the gateway and the management host (`a_client_that_is_no_trusted_proxy_cannot_say_where_it_comes_from`, `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway`) |
| L22 | T04 | Holds: `destination` is ignored, malformed DER closes that desktop only (`a_desktop_goes_to_its_own_machine_whatever_the_page_asks`). No TPKT mutation corpus was run: T06 (L33) |
| L23 | T05 | Finding SEC-042 |
| L24 | T05 | Another namespace's Service can't be named (`an_ingress_publishes_only_services_of_its_own_namespace`); `ExternalName`: finding SEC-044; annotations become the gateway's own `add` flags, which the server checks (T01); `MAGICPIPES_INGRESS_NAMESPACE` not tested (`FakeKube` serves cluster-wide lists only) |
| L25 | T05 | Not settled: no Windows machine. By reading, `open_beneath` refuses a link only in the last component on Windows and the pipe's ACL is the default: EXC-11 |
| L26 | T05 | Holds: only a tunnel's owner forgets a kept SSH host key or RDP certificate, audited; a changed key is refused with a message (`a_terminal_refuses_a_machine_whose_host_key_changed_until_its_owner_forgets_it`). The `--local-https` pin is the agent's own, reset by its user (by reading) |
| L27 | T05 | Holds: an upgrade only with the user's opt-in, only a signed, newer release from the agent's own source (`a_server_can_ask_for_an_upgrade_only_to_a_signed_newer_release_its_user_allowed`). `MAGICPIPES_TEST_RELEASE_KEY` is read only in debug builds, by reading; no release build was made to show it |
| L28 | T06 | By reading: 128 MiB of receive window per agent connection, up to 8 connections (4 by default) per machine, times the machines a member may enroll. EXC-22's numbers are right. Not measured: T07 |
| L29 | T06: nothing limits how often one agent makes the server publish; each change publishes once (`one_agents_registration_churn_publishes_once_per_change`). With the audit rows it writes, finding SEC-066; a flood's effect on other agents is LR-41 | Nothing limits how often one agent makes the server publish; each change publishes once (`one_agents_registration_churn_publishes_once_per_change`; 0.63 ms a publish at 201 tunnels in a debug build). A flood queues on the registry lock on the control threads. Larger tables not measured: T07 decides finding or exception |
| L30 | T06 | The account limiter holds when full; the client limiter locks innocent clients out: finding SEC-057 |
| L31 | T06 review: finding SEC-065 | Not reached in T06 (the DNS responder's parser was mutated: no panic) |
| L32 | T07, by reading: one source address holds an eighth of a UDP tunnel's flows, so eight sources, or one sender forging them, take them all, for that port only. Not run (one loopback address on macOS). Under EXC-08 | Not reached in T06 |
| L33 | T06 | Done: 19 seeded mutation tests over every parser in scope, no panic; finding SEC-063 |
| L34 | T06 | Finding SEC-062 |
| L35 | T07 | Finding SEC-075 (by reading; proposals for the owner) |
| L36 | T07 | Outbound requests hold: plain HTTP only to this machine named plainly, no redirects followed, answers bounded, silent peers given up on (`oidc.rs` tests `plain_http_goes_only_to_this_machine_named_plainly`, `outbound_requests_do_not_follow_redirects`, `an_answer_is_read_up_to_its_limit_and_no_further`, `a_peer_that_never_answers_is_given_up_on`). HTTPS goes to any address: finding SEC-072 for what its errors tell. Mail in clear: SEC-073. Plain HTTP to this machine is allowed in release builds too (EXC-19) |
| L37 | T07 | Holds: under umask 000 every file with a secret is 0600 in a 0700 directory, a `VACUUM INTO` backup included (`main.rs` `secrets_are_private_under_umask_zero`). A backup holds the whole database, and restoring one brings back sessions and tokens revoked since: T08 says so in the documentation |
| L38 | T07 | No token, cookie, code or key is logged at any level (by search). Finding SEC-074 for refusals that write a line each; private-tunnel refusals aren't logged at the default level (for the owner). Agent names are cleaned of control characters; bidirectional overrides pass (Info, T09) |
| L39 | T08 | No `SECURITY.md`: T08 drafts it |
| LR-01 (T01 review) | T03 | Finding SEC-024 |
| LR-02 (T01 review) | T08 | An API token can add an SSH key, a machine and another token, so a leaked token makes credentials that outlive it (with L02, EXC-23; SEC-009 covers recovery) |
| LR-03 (T01 review) | T03 | Holds: an unverified address counts for nothing (`an_address_no_provider_verified_reaches_no_account_and_no_tag`). Found on the way: SEC-026 |
| LR-04 (T01 review) | T02 | Confirmed; part of SEC-007 (`an_agents_removals_and_new_tunnels_are_in_the_audit_log`) |
| LR-07 (T02 tests) | T03 | No address with markup can be stored (`no_way_in_keeps_an_address_with_markup`); the missing escape is SEC-025 |
| LR-08 (T02 tests) | T02 | Finding SEC-020 |
| LR-09 (T02 tests) | T09: dismissed (review): the probe's answer comes after the gate, so a private tunnel's id goes only to admitted users; public ids aren't secrets | A client that sends `x-magicpipes-probe` gets `x-magicpipes-probe-ack: <tunnel id> <nonce>` back, so anyone learns a public tunnel's id. Ids aren't secrets (T01); the reviewer did not take it up. Info |
| LR-10 (T02 review, U-1) | T03 | Dismissed: nothing a member, machine or provider chooses made the load fail (`no_value_a_member_or_provider_chooses_stops_the_directory_loading`) |
| LR-11 (T02 review, U-3) | T08 | Firefox and Safari were not tried for anything in `browser_keeps_tunnels_apart` |
| LR-12 (T02 review, U-4) | T05: finding SEC-040 | `agent/forward.rs` logs the server-sent `peer` with `%` at debug level: a hostile server could put newlines in the agent's log |
| LR-13 (T02 review) | T09: dismissed, Info (review): the doc comment is still misplaced (`control/mod.rs:149-154`); refused `name_taken` registrations leave no audit row, which EXC-06 now says | `control/mod.rs:146-152`: `run_address` was inserted under `serving`'s doc comment, which now describes the wrong function. Refused registrations (the SEC-008 refusal) leave no audit entry |
| LR-17 (T03 review) | T06: finding SEC-057 | SEC-022's fix: with the client table kept full, a blocked overflow bucket (an IPv4 /24 or IPv6 /48 hashed with others) is a password lock-out for 5 minutes, not a slow-down; about 34,000 random /24s block every bucket |
| LR-18 (T03 review) | T09: dismissed (review): only the account itself or an administrator can do it, and the cost is their own sessions refused for a few seconds | SEC-018's fix: many revocations in one second move an account's `sessions_valid_after` ahead of the clock; only the account itself or an administrator can do it. Info |
| LR-19 (T03 review; U-5) | T04: terminal and desktop WebSockets go by `Origin` and hold; the tunnel sign-out is SEC-033; the rest, to T08 as documentation | Browsers without Fetch Metadata (Safari before 16.4): a sibling's form still signs a visitor out of a tunnel, a script's `fetch` can start a tunnel sign-in, and `Origin: null` passes the management host's login-CSRF guard (`mgmt/ui.rs:975-983`). Not tried in such a browser; the README doesn't say |
| LR-20 (T03 fixer, review U-1) | T04: settled for Chrome, no bypass. The relaying worker reads nothing; the first navigation it relays never completes (one tab that never loads, once per browser), and by the next visit the worker is gone (`browser_a_relaying_worker_does_not_keep_the_visitor_out`). Firefox and Safari not tried. Was: | A worker that relays navigations (`respondWith(fetch(event.request))`) made the navigation hang in Chrome when the fixer tried it. Does `Clear-Site-Data` reach a response a worker fetched? A bypass of SEC-012's fix, or a way to deny the tunnel to that browser |
| LR-21 (T03 review, U-4) | T06: finding SEC-059 | A device login approved twice at once creates two enrollments; the second's secret is never shown. Is its row listed, counted or expired? |
| LR-22 (T03 review, U-6) | T09: finding SEC-093 | `store/settings.rs:157-160` reads any unknown sign-in rule kind as an allowed domain; a `match` that fails closed would be safer for the next kind. Info |
| LR-23 (T03 review, U-7) | T06: finding SEC-060 | If the settings reload fails after a provider is removed, the provider stays usable in memory until the next change |
| LR-24 (T03 review, U-3) | owner | The self-removing worker also unregisters a private application's own service worker once, for a browser with no marker (one that signed in before this change, or a new one) |
| LR-25 (T04 review, U-1) | T05: finding SEC-046 | A sign-in through a provider that is in flight when the provider is removed (waiting on the token endpoint) creates a session and rule matches after the removal ended the others. Settle with a `FakeOidc` whose token endpoint is held open |
| LR-26 (T04 review, U-2) | T07: finding SEC-070 | `ssh_reports` (256 places, `try_send`) carries audit entries, host keys and refusals for the gateway, terminals and desktops; a burst drops audit lines silently |
| LR-27 (T04 review, U-3) | T05: trailers hold (`a_request_trailer_never_names_who_is_asking`: no request trailer reaches an application); the `_` name is finding SEC-045 | Request trailers aren't filtered by `prepare_request`: does a chunked request's trailer `X-MagicPipes-User` reach the application? Also an identity header configured with `_` in its name |
| LR-28 (T04 review, U-4) | T05: finding SEC-041 | `magicpipes connect` prints the server's error text raw (`connect.rs` `error_from`): a hostile server can put terminal escape sequences in it |
| LR-29 (T04 review, U-5) | T05: holds by reading the vendored xterm.js 6.0.0 (only `http:` and `https:` targets can be activated, after a dialog that shows the real target); not tried in a browser | xterm.js OSC 8 links: a hostile machine prints a link whose text differs from its target; does the page's CSP stop a `javascript:` target? Not tried in a browser |
| LR-30 (T04, auditor) | T09: not done. Firefox 149 is installed but no longer serves Chrome's DevTools protocol, which the browser scripts speak; they would have to be ported to WebDriver BiDi (no new dependency, but a rewrite of each script). For the owner: every browser result of this audit is Chrome's only | Firefox is installed on this machine; Safari would need a system setting changed. The browser tests drive Chrome's DevTools protocol only. Can the four SEC-012 workers and SEC-013 and SEC-014 be run in Firefox (WebDriver BiDi) without a new dependency? |
| LR-31 (T05 review, on SEC-046) | T06: finding SEC-061 | A sign-in that finishes after its provider was removed still consumes an invitation or makes an account (`control/oidc.rs:162`, `:165`, before the check), with no session; `mark_email_verified` can run between the two checks. Info |
| LR-32 (T05 review, U-1) | T08: holds through the honest CLI (`a_shell_tunnel_added_again_never_opens_its_old_terminal`); through a hostile server not tried (T09) | A shell tunnel's kept HTTP connection after the tunnel is added again (`agent/forward.rs:163-169` has no `select!` on `ended`, unlike `Static`): would a WebSocket upgrade on it use the old terminal, with the old key, command and directory? By reading, the server gives every upgrade its own connection |
| LR-33 (T05 review, U-2) | T06: finding SEC-056 | The web terminal's write key is 32 base62 characters, 190.5 bits, under `CLAUDE.md`'s 192; 33 would meet it. It is kept in plain text in `tunnels.json` (needed to show the link again). Info |
| LR-34 (T05 review, U-3) | T08: holds its bound: 320 MiB of unread input to a writable terminal added 263 MiB to the agent (the queue's 256 MiB), not given back 5 s after the session closed. The sender needs the write key (EXC-03). For the owner: "the agent stays small" doesn't hold for a key holder | A writable terminal session can queue 256 messages of 1 MiB of input (`shell/session.rs:311`), times `max_clients`: the agent's memory with a program that doesn't read its input |
| LR-35 (T05 review, U-4) | T06: holds on macOS (477 levels, the path length bounds it: `an_archive_of_the_deepest_folder_possible_fits_a_blocking_threads_stack`); Linux allows about 2,000 levels and was not run. **2026-12-07: run on Linux by CI and by the auditor, it fails: finding SEC-094** | Archive recursion has no depth limit (`serve/archive.rs:74`): a very deep tree in a served folder and the blocking thread's stack |
| LR-36 (T05 review, U-6; with LR-16) | T06: the test's fault. rustls sends `AccessDenied` only when no certificate is ready; the test fetched before its tunnel's certificate was issued. The test now waits for it. LR-16 probably has the same cause | `trust` `a_connection_joins_only_its_own_agents_runs` failed with a TLS `AccessDenied` alert in the fixer's and the reviewer's full runs (not in the auditor's two), and passes alone. Is a server limit per client address answering handshakes with an alert under load? |
| LR-37 (T05 review, U-7) | T09: dismissed (review): the Ingress author controls neither the freed address nor the timing | The gateway keeps a deleted Service's cluster IP for up to 60 seconds (`RESYNC`); another namespace's new Service would have to be given that address, which the Ingress author doesn't control. Info |
| LR-38 (T05 review, U-5) | T07: finding SEC-071 | Pre-release versions compare as strings (`core/release.rs:182`): `-rc.10` sorts before `-rc.9`. Matters only if pre-releases are signed into the release source |
| LR-39 (T05 review) | T09: dismissed (review): only trusted proxies reach the parser; the lock file is inside the user's own 0700 directory | A PROXY v2 command other than `LOCAL` or `PROXY` is read as `PROXY` (the specification says drop the connection); only a trusted proxy can send one. `platform::open_lock` follows a symlink at the lock's path. Info |
| LR-40 (T06 review, T06-R-5; L28) | T08: finding SEC-082 | EXC-22 times machines: about 12.8 GiB of receive windows for one member at the defaults, if they fill. Can they? A `HostileAgent` with one connection, streams to a client that never reads, and the server's memory |
| LR-41 (T06 review) | T08: holds (`one_agents_flood_of_registrations_leaves_others_their_pings_and_pages`): another agent's ping and a management page stayed under 70 ms while one agent made about 2,400 registrations a second; only the flooding agent's own connections were closed | Agent RPCs run SQLite and the registry lock on the control runtime's workers (`gateway.rs:149`, `:146`): does one agent's flood of 4 × 256 register and unregister calls make another agent's ping or a management page wait? |
| LR-42 (T06 review) | T07: finding SEC-069 | The public HTTPS listener's 10,000 established connections have no share per tunnel: 157 addresses hold every tunnel's place for `header_read_timeout` (30 s) a request. With SEC-064; a documented limit or a finding |
| LR-43 (T06 review) | T07: SEC-023's edge pinned (EXC-26). T09 (review): `Holder::of` is built once per listing request, a small cost, not measured: dismissed as a security matter; `mark_email_verified`: finding SEC-092 | SEC-023's documented edge: about 1,000 networks holding one device login each, and an arbitrary one is evicted (a test with 1,001 /48s). SEC-052: `Holder::of` builds and hashes a list for every static request, not only archives (measure). SEC-061: `mark_email_verified` between the two checks in `sso_session`, not traced |
| LR-44 (T07 review, U3) | T08: finding SEC-079 | Does a configuration file's parse error quote a line that holds a secret written inline (`client_secret`, `password`) in the start-up message? A configuration with a syntax error on such a line |
| LR-45 (T07 review, U1) | owner (ledger 9g) | A public tunnel's streaming response isn't watched, so it goes on if the tunnel turns private. Known since T05; not built |
| LR-46 (T07 review) | T08: settled: the reviewer fetched the 5.0.0 text and went through every Level 1 and 2 requirement of V8, V13, V14, V15 and V16 (`turns/T08/REVIEW.md` "ASVS"); T07's section-level verdicts are corrected in `OWASP-COVERAGE.md` | T07's reviewer did not fetch the ASVS 5.0.0 text (the assignment's "no fetching" was meant for upstream packages, not for the standards): its V13, V14 and V16 verdicts are at section level. T08's reviewer checks them against the text |
| LR-47 (T08 tests) | T09: finding SEC-089 | By reading: every new hostname adds an entry to `CertManager::hosts`, forgotten a week after it is no longer wanted (`certs/mod.rs:273`); with the dev CA or the server's own authority there is no budget for new names, so one agent's churn of names grows that map for a week |
| LR-48 (T08 tests) | T09: the DNS responder holds on macOS (`certs/dns.rs` `clients_stalled_in_the_middle_of_a_query_leave_another_client_its_answer`; the Linux variant with 32 addresses was not run); a kept HTTP stream holds, a kept TCP stream is finding SEC-090; Linux numbers still not run | Not reached in any turn: a DNS client that stalls the DNS-01 responder mid-query while another's query is timed; a hostile server opening an upgrade on a kept stream after a tunnel is registered again (LR-32); Linux numbers for SEC-082 and LR-34 (no Linux) |
| LR-49 (T08 review) | T09: measured alone: download only 123 to 130 MiB (176 MiB once inside a full suite run), upload only 77 to 90 MiB; both directions can't be measured because the session ends (SEC-088). The documented 184 MiB held in every case measured; the test's bound is changed from 160 to 184 MiB (the auditor's decision) | SEC-082's true bound: about 200 to 215 MiB a connection by reading, above the documented 184: an agent that answers at once and never reads the request body leaves up to 64 KiB a stream in hyper's client write buffer, and a queued chunk keeps its whole read buffer alive. A test in both directions, with a number that is the documented one |
| LR-50 (T08 fixes and review) | owner (`needs-bench`): not settled. T09's two Linux runs show no `upload_1gib` difference between T08's head and T09's (both carry the wrapper), so the cause of T08's 12% and 20% is still unknown; a build with the wrapper alone was not made. New in T09: `small_c400` 3% and 7% lower on Linux in both runs, unexplained | `upload_1gib` took 12% and 20% longer on static Linux with T08's listener changes (SEC-064, SEC-077), in both runs, cause not found; and `Answering` takes one lock per side twice a request for every tunnel connection: brief and never across an await, flat on 4 vCPUs, unmeasured on many cores. A build with SEC-077's wrapper alone, on another Linux machine |
| LR-51 (T08 review) | T09: a response head over about 72 to 100 KiB is answered 502 `upstream_error` with a page that says the application closed the connection (wrong for this case), counted as "Couldn't reach app" by reading; not documented. `trust` `an_applications_response_head_too_large_is_an_upstream_error` pins it; the documentation is on T09's fix list | An application's response head over 64 KiB (many `Set-Cookie`, a long CSP) now fails as an upstream error since SEC-082's fix: what the visitor sees, how it is counted, and whether the documentation says so. An application answering 70 KiB of headers |
| LR-52 (T08 fixes) | T09: finding SEC-087 | `session.ended` (`control/sso.rs`) is written to the audit log as `anonymous`, the actor a flood of failed sign-ins inflates and the prune trims first: the same shape as SEC-070's rest (and ledger 9a) |
| LR-53 (T08 review, tests) | T09: both tests made independent of timing, no assertion changed. New: `trust` failed once in each of two of five regression runs, two different tests, both "port … never opened" while the test's server started (machine under load; cause not known); the harness now reports the server's exit status and log when it happens | Tests that depend on timing: `listen.rs` `on_a_side_with_a_limit_requests_that_never_finish_give_way_too` has 100 ms of slack; `e2e` `rdp_desktops` binds again a port it just closed and failed once in the fixer's three runs (`e2e.rs:1224`, `:1369`). Neither failed in the auditor's three runs |
| LR-54 (T08 review) | T09: met for the project's own page scripts (`ui.js`, the terminal, desktop and VNC pages: fixed field reads, `textContent`); the vendored bundles (IronRDP's web client, noVNC, xterm) were not read for it | ASVS 15.3.6 (prototype pollution) was not assessed: the page scripts (`ui.js`, the terminal and desktop pages) were not read for it |
| LR-55 (T08 review) | T09 | Documentation that is behind the code: README's `[management]` row doesn't mention that an answer nobody reads is closed after 30 s; ARCHITECTURE.md says holding the management host takes "new requests" with a TLS handshake each (SEC-083: none is needed); `docs/security/README.md` still says nothing here has been executed; no document says there is no device posture check (EXC-15) or that a response head has a limit |
| LR-56 (T08 gates) | T09: the harness's fault, fixed in the harness. On macOS `Command::output()` can leak its pipe to a child another thread starts at that moment, and then waits for that child; reproduced outside the project (`turns/T09/piperace.rs`). The harness now captures output through files. The product's `add` did not hang | `trust` `a_hostile_server_reaches_only_the_targets_its_user_configured` failed once in the auditor's full runs on `31b9b38`: `magicpipes add 63482 --tcp --allow-any --name db --json` did not return within 120 s, though the agent's log shows the tunnel ready 50 ms after connecting (`common/hostile.rs:625`). Passed six times alone. Either the harness waits on a pipe the detached agent inherited, or `add` can hang after its tunnel is ready (a product fault) |
| LR-57 (T09 review, U-1) | T10: not hit: 100 sessions ended by a reset, 100 warnings (`trust` test). The race can't be forced without a hook in the product; stays a lead for the owner (Info) | When a session ends on an I/O error, the server's `agent connection failed` warning can be missed: `run_session` may read the failure before the mux task has set it (`gateway.rs:121-125`). `agent disconnected` is still logged. By reading; a test that ends a session with an error 100 times and counts the lines would settle it |
| LR-58 (T09 review, U-3) | owner (Info) | SEC-089's bound of 256 unused certificates: on a server that has both an authority of its own and ACME for other names, one member's churn of free names can evict another tenant's recently removed ACME name, whose return then costs one of the day's 20 orders. Narrow; by reading |
| LR-59 (T09 fixes, review U-2) | T10: the stand-in agent now waits out a shortage as the real one does, and `every_buffer_full_holds_no_more_than_the_documented_bound` passes alone: 112, 103, 111 MiB against 184 (macOS; it stays ignored as a measurement that floods the machine). Linux: still not measured, the owner's | SEC-082's figure is not verified on Linux. The fixer saw the server grow 238 to 257 MiB there in a test with the real agent (four connections) and 224 visitors; that is not one connection's figure, and musl keeps more memory resident. The one-connection test can't run both directions until the test's stand-in agent retries on a shortage of buffers (`every_buffer_full_holds_no_more_than_the_documented_bound` stays ignored) |
| LR-60 (T09 review) | owner (Info) | From the review of the whole change: SEC-089's cleanup deletes cache files while holding the certificate map's lock on every publish (control thread, bounded); the edge rule's 403 isn't counted in a tunnel's statistics, so an owner can't see how often it fires; the SSH gateway's 8 unauthenticated connections per client are per /48 too since SEC-077, which the README doesn't say |
| LR-61 (T09 gates) | T10: confirmed and fixed in the tests. The flood makes other senders on loopback fail with ENOBUFS: a 64 MiB download beside it was cut 12 times, each time with ENOBUFS; no other test causes one. The flood test now runs alone in its own test binary (`tests/flood.rs`), still not ignored, no assertion changed. Five full runs then passed for the test author | `trust` `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` failed once in the auditor's three full runs on `171f677`: in its control, `magicpipes --upgrade` got "error reading a body from connection" from the test's own release server. It ended four tests before `both_directions_full_on_one_tunnel_do_not_end_its_machines_session`, the flood test the T09 fix un-ignored (its old reason said "a flood, run alone"), which uses up this Mac's network buffers for a moment. Suspected: the flood disturbs whatever else runs beside it. Not reproduced in five runs of the two together |
| LR-62 (T10 fixes) | owner (Info) | The shape of SEC-093 elsewhere, not changed: a stored tunnel of a kind this release doesn't know is read as HTTP (`store/mod.rs` `tunnel_row`; its visibility is still read as private), and an unknown role is read as Member (`store/users.rs` `user_row`, `store/email.rs` `invitation_row`), so a later, narrower role would be widened by an older release on the same database. Failing closed there (skip the tunnel, deny the account) is a product decision |
| LR-63 (T10 tests and review) | owner (Info) | On a Mac, traffic driven through one tunnel on loopback can use up the machine's network buffers, and then other senders fail with ENOBUFS (shown in T10: a 64 MiB download beside the flood was cut 12 times). Sessions and visitors' connections wait it out since SEC-088's fix; an agent's connection to its local application still ends. A macOS server or agent only; Linux did not show it |
| LR-64 (T09 and T10 gates) | owner (Info) | The test harness's wait for a test's server to listen (15 s) ran out a few times while the machine was busy: twice in the T09 test author's five regression runs, once in the T10 fixer's two runs ("port … never opened"), never in the auditor's runs. The harness now reports the server's exit and log when it happens; nobody has caught one with that output yet. **2026-12-09, caught with that output** (the auditor's full run on macOS, `a_refusal_about_another_members_object_reads_as_not_found`; and one of the fixer's 96 runs): the server exited with "binding public HTTPS listener on 127.0.0.1:20025 … Address already in use". The harness picks a port and something else takes it before the server binds: the tests' port picking, not the product. **Corrected the same day**: at that moment a fixer's tests were running on the same machine, eight to twelve copies at a time, and the harness keeps ports apart only within one test process (`free_port_range`), so another process taking the port is the likely cause there, and the auditor's doing. It does not explain a failure in CI, where one test binary runs at a time |
| LR-65 (after the audit, 2026-12-07; the auditor's run of `cargo deny check`) | 2026-12-07: updated on the owner's word ("Yes, update it"): a fixer's test `9b00304` and `serde_json` 1.0.157 in `3af6de0`; both advisories are gone. Reach on the server never traced. The yanked `pin-project-lite` 0.2.17 that was left went to 0.2.19 in `520b395`, also on the owner's word ("Yes, update it"). **`cargo deny check` passes again** | **`cargo deny check` no longer passes**, on this branch and by the same lockfile on every other: two advisories for `serde_json` 1.0.154 were published after the final gates, RUSTSEC-2026-0649 (a `RawValue` read from a map skips JSON validation) and RUSTSEC-2026-0650 (parsing a `Value` from untrusted input can overflow the stack past the depth limit of 128, through the key `$serde_json::private::RawValue`). Both are fixed in 1.0.157. The `raw_value` feature is compiled in (axum 0.8.9 turns it on). Where this product parses a `serde_json::Value` from input it doesn't trust, by reading only: the CLI and agent read the server's HTTP answers as a `Value` (`magicpipes-cli/src/https.rs` `read_json`), the agent a Kubernetes API's answers (`agent/kube.rs`), and the server an identity provider's claims (`oidc.rs`, `rest: Map<String, Value>`). **Not shown**: no test, and whether a request from a public client or an agent's frame reaches a `Value` on the server was not traced (the wire types are typed; tagged enums go through serde's own buffer, not `Value`). A stack overflow ends the process, so if a public path exists it is High (the server stops for everyone). **After the update** (the auditor's runs on `3af6de0`): the fixer's test `magicpipes-core` `nested_raw_value_keys_do_not_overflow_the_stack` aborts the test binary with a stack overflow on 1.0.154 when the feature is on (a 266 KB payload, 16 layers) and passes on 1.0.157; only `serde_json` moved in `Cargo.lock`; clippy clean; one full `cargo test --locked --workspace` run passes (server unit 336 / 3 ignored, `trust` 110 / 17, `flood` 1, `e2e` 87 / 8, CLI 67, core 55); the six browser sign-in tests pass. Not run: the ignored trust and server tests, a second and third full run, Linux. The unit tests ran with `MAGICPIPES_HOME` set to a scratch directory, because one of them writes `tunnels.json` in the real one. **On `520b395`** (the auditor's runs): `cargo deny check` passes (advisories, bans, licenses, sources ok); only `pin-project-lite` moved in `Cargo.lock`; clippy clean; one full workspace run passes with the same counts; the six browser sign-in tests pass. Not run: the ignored tests, more than one full run, Linux, benchmarks (two patch releases of dependencies on every path) |
| LR-66 (after the audit, 2026-12-07; the auditor's gate runs) | owner (Info): the tests' harness, not the product | **Full test runs leave agents running.** 112 `magicpipes agent run` processes started from this worktree's `target/debug` were still alive, each with a `MAGICPIPES_HOME` in a temporary directory and adopted by launchd: about five for each full `cargo test --workspace` run (three start times a few seconds apart per run, 2026-11-30 and 2026-12-07). They are agents that tests started detached and never stopped; each keeps retrying a loopback server that is gone. The auditor ended them (every one checked to have a temporary home; the owner's real agent runs from another path and was not among them). Not traced to the tests that start them. And an existing unit test still writes the real `~/.magicpipes/tunnels.json` unless `MAGICPIPES_HOME` is set (fixed on `claude/fervent-clarke-a27dce`, `a216f40`, not merged here): the owner's file was replaced again on 2026-12-07 at 13:16 by a test run in another worktree, not by the auditor's runs, which set `MAGICPIPES_HOME` |
| LR-67 (the after-audit review, 2026-12-07: its R-1 to R-6 and two unconfirmed) | owner: none fixed; all Low or Info; listed in `docs/ROADMAP.md` "Outstanding" | R-1: behind a proxy that names no client, the limit per visitor address on port tunnels applies to every visitor together (reproduced by the reviewer). R-2: an add by custom hostname alone is refused for a held name it never asked for (reproduced). R-3: a copied machine token uses up its owner's 1,000 held names, released one at a time. R-4: two dialogs say a deleted API token stops everything, while a connect pass goes on for up to 8 hours. R-5: the API's password reset can lose the password it just set. R-6: `config.json` is written without a lock when the port is first learned. Unconfirmed: a token made while a reset runs; `DELETE /api/v1/hostnames/<a tunnel's own hostname>` deleting the tunnel's row. `turns/after-audit/REVIEW.md` has each with its path and a test to write |
| LR-68 (after the audit, 2026-12-07; the auditor's Linux runs) | owner (Info): the tests' harness, not the product | **On Linux the `trust` suite needs more than 1,024 open files.** In the auditor's virtual machine (4 CPUs, the usual soft limit of 1,024) two of two full runs failed, with different tests each time (`a_requests_head_may_carry_100_kib_of_cookies_and_not_128` once; then `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway` with "Too many open files" and `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it`); the first of these passed 3 of 3 alone. With 65,536 two of two runs passed, and the test process held up to 709 files at once (sampled five times a second). GitHub's Linux machines set 65,536 (their image's `configure-limits.sh`), so CI is not expected to see this; someone running `cargo test` on a Linux desktop is. Proposed: the harness raises its own limit, or the README says `ulimit -n`. **Corrected 2026-12-09**: two of those three tests fail for reasons of their own, at any limit: both failed on GitHub's Linux machine at 65,536 (lead LR-72, fixed in the tests). Only `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway` said "Too many open files" |
| LR-69 (the review of SEC-094's fix, 2026-12-07: its R-8 and R-9, by reading, not reproduced) | owner (Low or Info): neither is new, neither is fixed | R-8: someone who can write in a served folder and keeps swapping a folder for a link to its parent at the right moment can make an archive's walk go on, its names growing a level at a time, until the download's time and rate limits end it; a cap on an archive name's depth would close it. R-9: an archive has no cap on how many names one folder may hold (a listing stops at 5,000). And the walk's tests are thin: nothing checks the order after a subtree, a skipped folder link, an unreadable subfolder or the handles held per level |
| LR-70 (after the audit, 2026-12-07; CI on `da3f08a`) | owner (Info): not explained, not reproduced | **One test failed once on GitHub's macOS machine and passed when the job was run again.** Attempt 1 of run 47948268683 failed in `cargo test --locked --workspace` 13 minutes in (exit 101); attempt 2, the same commit, passed. Which test is not known: the log needs a sign-in and was not read (attempt 1's log is still on GitHub for the owner). On the auditor's Mac the full suite passes, and `trust` and the server's tests pass two of two runs at background priority. A test that depends on timing is the likely cause, by guess; `release.yml` runs the same tests first, so a release can stop on it and need a second run. **2026-12-09: most likely the handover test's SIGSTOP race** ("Now"): it hangs for 120 s in about four runs in ten on a busy Linux machine, the release's workflow failed on both systems the same way, and the timings of all three failed jobs fit; fixed in the test, `713c05d`. Still not confirmed from a log. **2026-12-10, read from the logs** (`gh run view --log-failed`): attempt 1 of run 47948268683 (macOS) was `trust` `a_cookie_from_the_second_of_a_sign_out_ends_with_it` (LR-71), not the handover test; the release's run 48366551603 failed on Linux in the handover test (confirmed) and on macOS in `flood` (190 of 224, under the test's 200); run 48374266296 on `8c7f549` failed on Linux in two `trust` tests. All named and fixed in the tests: LR-72. Closed as a lead |
| LR-71 (after the audit, 2026-12-09; the auditor's full run on macOS) | owner (Info): seen once, not explained | `trust` `a_cookie_from_the_second_of_a_sign_out_ends_with_it` failed once: the tunnel's callback answered 401 "This sign-in link is invalid or has expired" where the helper expects 200 (`tests/common/cast.rs:271`). The same run had LR-64's port collision, and ran while a fixer's tests loaded the machine (see LR-64), so this too may be the load; the other full runs on this commit passed. Also for the record: the auditor's own clean-up of leftover test agents (`kill` by command line) ended the agents of a fixer's tests running at that moment, which made eight of its runs fail with `agent_offline`; that was the clean-up, not the product (lead LR-66 is why the clean-up exists). **2026-12-10, explained** (a fixer, shown by forcing the path): the test signed out everywhere and in again several times within one second; each round moves the revocation and what is issued one second further ahead of the clock (`tunnel_auth::issued_after`, `REVOKED`), and a sign-in code more than 5 s ahead is refused (`data/gate.rs:450`). Not the load, and not a product fault: a person signs out everywhere once. The test now waits for the second to pass (`b8eedd8`). It is also what failed on GitHub's macOS machine (LR-70) |
| LR-72 (after the audit, 2026-12-10; GitHub's logs) | fixed in the tests; nothing for the owner unless one fails again | **Four `trust` and `flood` tests depended on the machine.** (a) `a_requests_head_may_carry_100_kib_of_cookies_and_not_128`: 100 KiB got 431 on GitHub's Linux machine; hyper serves a head dependably only up to its 64 KiB buffer (SEC-084, corrected); now `…_60_kib_…` (`af4b75d`). (b) `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it`: the test dropped its reader of `connect`'s stderr after the approval link, the next `eprintln!` hit a closed pipe and panicked, and `connect` ended with an empty line; the test now reads stderr to the end (`02cffb9`; 3 of 3 failed before with a forced warning, 3 of 3 pass after). A script that closes `connect`'s stderr early would end it the same way: how Rust's `eprintln!` behaves, not looked at further. (c) LR-71 (`b8eedd8`). (d) the flood test's count (`b29ebdc`, LR-73). Runs: "Now" |
| LR-73 (after the audit, 2026-12-10; a fixer's measurements) | owner (Info): the test proves less than its name says on macOS | **The flood test's flood does not stay in place on macOS, and its bar is lower now.** Within about half a second more than half of Eve's 224 connections have ended: the test's own client and its application give up on a passing kernel buffer shortage (ENOBUFS) that the product's session rides out. So `next` is checked while about 80 to 100 requests are still held, not 224, and the count that must reach the application went from 200 to 169 (more than three quarters; GitHub's macOS machine reached 190). What the test still shows: the machine's session survives and the other tunnel answers. To restore it: make the test's client and `deaf_app` retry on the shortage as `mux.rs` does, and run it on Linux and macOS. Also seen by the fixer: `deaf_app` stops accepting for good on its first accept error |
| LR-74 (after the audit, 2026-12-10; cargo-deny in CI) | owner (Info): updated; the reach is by reading only | **`ecdsa` 0.17.0 was yanked for a security fix** (0.17.1, 2026-12-09: the conversion of a prehash for P-521 in signing, verification and key recovery; upstream's warning is about P-521 keys that signed a prehash of 66 bytes or more deterministically). It is in the server through `russh` (SSH). By reading: the server's own SSH host key is Ed25519 (`data/ssh.rs:88`), so it signs nothing with P-521; it verifies people's ECDSA keys (`control/ssh.rs:94`), where SSH's P-521 signatures are over SHA-512 digests of 64 bytes, under the 66 the fault needs. No test was written for it. `Cargo.lock` now has 0.17.1 (`0f47e76`); `serde` 1.0.230 for a yanked 1.0.229, no reason given upstream (`da40389`). No advisory number was seen for either |
| LR-75 (after the audit, 2026-12-10; cargo-deny in CI on `52b569a`) | owner (Info): updated; the reach is by reading only | **Six advisories were published against two dependencies on the day of the push.** `lettre` 0.11.24 (the server's mail): RUSTSEC-2026-0669 (a line break in an SMTP command's argument sends commands of its own), 0668 (a CR or LF in a header's name), 0666 (quadratic time converting the line endings of a body of many short lines), 0665 (the file transport reads outside its folder), 0667 (predictable MIME boundaries on wasm32). By reading `mail.rs`: the server builds only the SMTP transport (no file transport, not wasm), sets no header by name, writes its own short bodies, and gives SMTP commands the configured host name, the configured sender and a recipient it has parsed as an address; whether 0.11.24's address parser lets a control character through to `RCPT TO` (0.11.26 also fixes "the encoding of control characters in the values of MAIL FROM and RCPT TO parameters") was **not tested**. 0.11.26 also stops `STARTTLS` being skipped with a mail server that announces it in lower case; here STARTTLS is required, so by reading that would have failed, not gone out in clear. It is stricter about addresses (an address literal must be an IP address): an address the server took before may now be refused. `p521` 0.14.0: RUSTSEC-2026-0662, the fault LR-74 describes, already closed here by `ecdsa` 0.17.1; 0.14.0 was yanked too. upstream deprecates lettre's `ring` feature, which this project's rule on TLS stacks names: a decision for the owner one day, nothing changes now |
| LR-76 (after the audit, 2026-12-10; CI on `de0f7f5`) | the test: fixed. owner (Info): a client can get a closed connection in place of the 431 | **The head-limit test could get no answer where it expects 431.** `a_requests_head_may_carry_60_kib_of_cookies_and_not_128` failed once on GitHub's Linux machine: "the management host: 128 KiB of cookies got None, not 431"; it passed in the release's Linux job on the same commit. **Cause, confirmed by a fixer in the source and by forcing it**: hyper writes the 431, flushes and shuts the connection down as soon as its 64 KiB buffer is full (`listen.rs` `serve_conn`), and the socket is then dropped with the rest of the head unread, which the kernel turns into a reset; the test wrote its whole request before reading, its write failed on the reset, and it never read the answer. With the over-limit request made 4 MiB the old helper failed every time with CI's message. **Fix, in the test** (`bc73b5d`): the helper reads while it writes; it still asks for exactly 431. Runs: Linux (the auditor's virtual machine, 65,536 open files, the Mac kept awake): the 4 MiB variant 10 of 10, the test alone 20 of 20, all six suites pass (55, 354, 70, 90, 1, 126); macOS: clippy clean, the whole suite passes, `cargo deny check` ok. **What stays, for the owner**: a real client that sends a too-large head and reads only after its write is done can see a reset in place of the 431, on the management host and on tunnels. Browsers were not tried. Reading what is left for a short, bounded time before closing would end it; that is a change to the product, not made |
| LR-77 (after the audit, 2026-12-11; seen on the owner's Mac while upgrading the servers) | fixed in the agent (`46299a5`, 2026-12-11, at the owner's word "Yes, fix it"), verified by the auditor; in no release yet. owner (Info): what was not tried, and a possible server change | **An agent that is told "no room" on every connection at once stays disconnected until it is restarted.** `agent/session.rs` (`lane`, `ConnectError::Full`): a lane that gets `409` from the server logs "the server has no room for another connection of this agent's; going on with fewer" and returns for good. That is meant for the second to fourth connection; nothing keeps the first. On the owner's Mac (build of 2026-11-30, `5e0c80f`; the code is the same in 0.3.0) the log shows a network change at 2026-12-10 00:30:42 UTC (`Network is unreachable`), all four lanes reconnecting at 00:30:48 while the server, by guess, still counted the four old connections, four "no room" lines, and nothing after: on 2026-12-11 the process was alive with no socket open (`lsof`), two days later. Its private tunnel was unreachable all that time. Not caused by the upgrade (it began the day before). Not tried: a test that takes an agent's connections away and answers 409 to all four. A fix would be the agent's: a lane that is refused for room tries again later while the agent has no connection at all, or always. The auditor did not touch the process. **Fixed 2026-12-11** by a fixer: a lane refused for room no longer returns. With no connection open it tries again with the usual backoff (1 to 30 s) and `magicpipes status` says the server still counts earlier connections; with others open it goes on with fewer and asks again after 1 minute, doubling to 10, or sooner if the others go. No change to the server or the wire. New e2e test `an_agent_refused_for_room_on_every_connection_comes_back` (a relay closes the agent's side of all four connections and keeps the server's side open, then lets it go) and a unit test for the waits. **Verified by the auditor**: on the old `session.rs` the test ends as the owner's Mac did (four "going on with fewer" lines, then "timed out waiting for: the tunnel back" after 33 s); on the fix it passes 10 of 10 on macOS and 10 of 10 on Linux; clippy clean, `cargo deny check` passes, and every suite passes on both (core 55, server 354, cli 71, e2e 91, flood 1, trust 126). The server counts a silent connection until the agent's pings have stopped for `session_timeout_secs` (45 s), checked every 5 s (the fixer's reading, not measured). **Not tried**: the slow wait itself and its early wake (a minute-long test; read only); Windows; an older server. Changed on the way, to confirm: a run refused because the machine already has 16 runs (`MAX_RUNS`, also a 409) now keeps asking every 30 s at most instead of staying offline. Left out, the fixer's suggestion: the server could check at once whether a run's counted connections are alive when it refuses for room, instead of waiting up to 45 s. |
| LR-15 (T03 tests) | T06: finding SEC-058 | About 50 addresses asking for sign-in links to about 40 real accounts use up the server's 500 messages an hour, and then no sign-in link or invitation goes out for an hour (`control/email.rs:49-56`); not run |
| LR-16 (T03 tests) | T08: the tests' fault (they asked before their tunnels' certificates were issued); fixed in `pooled_connections_carry_only_their_own_tunnels_requests` and five other places (`HostileAgent::cert_ready`) | `pooled_connections_carry_only_their_own_tunnels_requests` failed once in a TLS connect while the whole suite ran, and passed alone and on the rerun: a flaky test, or a server that refuses a connection under load |
| LR-14 (T02 review, ASVS) | T08: under EXC-24 (proposed) | No OCSP stapling (12.1.4), no ECH (12.1.5), no CSP `report-to` (3.4.7), no COOP on the callback page (3.4.8), no inactivity timeout on the tunnel cookie (7.3.1), HSTS without `includeSubDomains` (3.4.1): decide each as a finding, an exception or n/a |
| LR-05 (T01 review; again T03-R-8) | T09: dismissed (review): every inline `is_admin()` equals `authorize(_, Resource::Org)` today (`authz.rs:143`); two more since the lead (`mgmt/picker.rs:55`, `mgmt/extract.rs:102`). A rule breach without effect: route them through `authorize` in a later cleanup | `api_status` in `mgmt/upgrades.rs` relies on `is_admin()` alone. Inline `is_admin()` checks beside `authorize` (`mgmt/api.rs:446`, `control/tags.rs:217`, `:238`, `control/views.rs:284`, `mgmt/ui.rs:189`, `:419`, `:624`): each equals `authorize(Manage, Org)` today; Info |
| LR-06 (SEC-001) | T03 | Not reachable in 0.2.0: `normalize_email` refused quotes and white space there too, and every text put into a message has control characters removed (`mail_goes_only_to_the_address_kept_and_its_lines_are_the_templates`; `git show cb242fe:crates/magicpipes-server/src/control/users.rs`). The man-in-the-middle advisories (-0560, -0562, -0565) apply to a server whose mail goes over STARTTLS: T07 |

## For the owner

Decisions only the owner can make, added as they come up: exceptions to sign, proposals (new
dependencies, design changes, wire or schema changes), fixes marked `needs-bench`.

### Decided after the final report

The owner went through `FINAL-REPORT.md`'s decisions with the auditor, one at a time, each
explained in plain terms first. Each answer is recorded here in the owner's words. A decision
recorded here changes no code by itself.

All twelve were gone through on 2026-12-02 and 2026-12-03. **Not yet decided**: 2 and 3
(skipped), and the 26 exceptions in `EXCEPTIONS.md`, none of which is signed.

| Date | Decision (final report's number) | Answer | In the owner's words |
|---|---|---|---|
| 2026-12-02 | 1. The edge rule as built (SEC-013): 403 for changes and WebSockets from other tunnels' pages on every private tunnel; the opt-out `--allow-cross-site`; one optional wire field, migration 19, IPC version 13, the Kubernetes annotation | **confirmed as built** | "confirm" |
| 2026-12-02 | 2. `max_connections_per_client` counts an IPv6 /48 as one client (SEC-077) | **skipped for now**: not confirmed, not changed; the behaviour stays as built until decided | "Skip for now" |
| 2026-12-02 | 3. The management site gives way when full: the longest-idle connection, then the one busy longest past 2 s; agents' sessions, terminals and desktops never (SEC-077, SEC-083) | **skipped for now**: not confirmed, not changed; stays as built until decided | "Skip for now" |
| 2026-12-02 | 4. The smaller changed behaviours (ledger 3 to 6h), and 6a: a `connect` connection opened with an API token is cut after 5 to 15 minutes (SEC-032) | **6a: a longer pass for API tokens, 8 hours** (option (b)). Not built: a follow-up. The auditor's further suggestion (connections that follow the token itself, option (c), on the roadmap) was not decided. The other changes were explained and no objection was raised; they stay as built | "Longer pass, 8 hours" |
| 2026-12-02 | 5. Raw TCP port tunnels share one pool of connections (SEC-091, Medium) | **add the limits**: a share of `[ports] max_connections` per member and a limit per visitor address, both settings. The defaults put to the owner as starting points were a quarter of the pool (2,500) per member and 256 per visitor address. Not built: a follow-up; SEC-091 stays open until it is | "Add the limits" |
| 2026-12-03 | 6. What a released tunnel name leaves behind (SEC-012's remainder, SEC-007; "For the owner" 1 and 7) | **a released name is held for its last owner for 30 days**; an administrator can release it sooner; after that it is free. Not built: a follow-up (it needs the database to remember who last held a name). Until it is, SEC-007 stays open and EXC-25 stays proposed; once built, EXC-25 covers only what is left after the hold | "Hold for 30 days" |
| 2026-12-03 | 7. What "Reset password" removes (SEC-009, Medium; "For the owner" 8) | **list them for review**: after a reset, the account's SSH keys and machines are shown with when each was added and a way to remove each; unused enrollment tokens are always deleted. Not built: a follow-up; SEC-009 stays open until it is | "List for review" |
| 2026-12-03 | 8. Windows: other local users (SEC-050, SEC-051's Windows half; "For the owner" 9e) | **document now, fix later**. Done now: the README says, under "Get the binaries", to run the agent on Windows only where every local user is trusted, and why. Not done: fixing and testing both on the owner's Windows machine (a follow-up; the owner types its credentials). Both findings stay open and EXC-11 stays proposed until then | "Document now, fix later" |
| 2026-12-03 | 9. Limits per member (SEC-080; SEC-081's rest; SEC-066's rest; "For the owner" 9o, 9s) | **add all three**: a cap per member across their machines for public ports (and names and new certificates); a share of the sign-in exchanges per provider that shrinks as more providers are configured; a cap on a machine's registrations per minute. Each a new setting with a default. Not built: follow-ups; SEC-080 and the two remainders stay open until they are | "Add all three" |
| 2026-12-03 | 10. The release pipeline (SEC-075; "For the owner" 9n) | **pin now, sign later**: first pin every action and base image to an exact identifier and stop release builds from restoring the cache; an SBOM, provenance and image signing as separate later work. Pinned after the audit (`7ff98fa`; SEC-075's file lists each pin); not proven by a run: that takes a run on GitHub, so it needs a push, which is the owner's to make. The later work is not started | "Pin now, sign later" |
| 2026-12-03 | 11. Three design choices ("For the owner" 9y, 9i, 9j) | The auditor's recommendation on each, accepted: **SEC-090**: the agent ends a removed tunnel's raw TCP connections itself (not built: a follow-up). **SEC-049's port**: add the optional field so the agent can check the port of the `add` check, at low priority (not built: a follow-up; an additive wire change, now approved). **SEC-062's registry lock**: leave it as it is: it fails closed and a restart recovers; no recovery code | "Yes, all three" |
| 2026-12-03 | 12. The comparison's proposals and a `SECURITY.md` ("For the owner" 9v, 9w) | **as proposed**. Done now: the six proposals are in `docs/ROADMAP.md` ("Security: what the 2026-11 audit proposed", phases 13 to 13c), in the auditor's order: a required second factor; API tokens that can't create lasting access; a signed identity for applications; an audit log export; an IP allow-list for HTTP tunnels; Public Suffix List guidance. `SECURITY.md` is at the repository's root, from the draft, with GitHub's private vulnerability reporting as the way to report and the draft's time frames (7 days to answer; 30 days for the serious, 90 for the rest). **Still the owner's to do**: turn on private vulnerability reporting in the repository's settings (the link in the file leads nowhere until then) | "Yes, as proposed" |
| 2026-12-03 | Exceptions, group 1 (what the product is for; EXC-03 and EXC-04 as clarified: anonymous only on a public tunnel): EXC-01, EXC-03, EXC-04, EXC-09, EXC-16 | **accepted** (`EXCEPTIONS.md`) | "accept" |
| 2026-12-03 | Exceptions, group 2 (what whoever runs the server can see): EXC-02, EXC-06, EXC-07, EXC-12 | **accepted** (`EXCEPTIONS.md`) | "Accept" |
| 2026-12-07 | Exceptions, group 3 (limits that come from how networks and standard tools work): EXC-08, EXC-10, EXC-14, EXC-17, EXC-21 | **accepted** (`EXCEPTIONS.md`) | "Accept" |
| 2026-12-07 | Exceptions, group 4 (capacity limits): EXC-18, EXC-22, EXC-26 | **accepted** (`EXCEPTIONS.md`) | "Accept" |
| 2026-12-07 | Exceptions, group 5 (features the product doesn't have yet): EXC-05, EXC-15, EXC-19, EXC-20, EXC-23, EXC-24 | **accepted** (`EXCEPTIONS.md`) | "Accept" |
| 2026-12-07 | Exceptions, group 6 (the three the owner's decisions touch): EXC-11, EXC-13, EXC-25 | **accepted** (`EXCEPTIONS.md`) | "Accept" |

**Built after the final report** (2026-12-03, on top of `8e54630`, one commit per decision; not
pushed). When this was written none of it had been read by anyone but its author. **Since
2026-12-07 it has**: an independent reviewer read all eight commits
(`turns/after-audit/REVIEW.md`: one holds, seven hold with remarks, none fails; its R-1 to R-6
are lead LR-67), and the auditor ran the gates on the merged branch ("Now"). The rows above stay as they were written, "not built" included. Where a decision left a
detail open, the conservative choice was taken; the list is below the table, for the owner to
confirm or change.

| Decision | What was built | Commit | Findings |
|---|---|---|---|
| 5 | A share of `[ports] max_connections` per member (a quarter unless set) and a limit per client address (256) | `990e8ce` | SEC-091 |
| 9 | Limits per member (tunnels, ports, new certificates a day), a provider's share of the sign-in exchanges, a rate on a machine's registrations | `d6cafc8` | SEC-080, SEC-081, SEC-066 |
| 7 | After "Reset password": the account's SSH keys and machines listed, with a way to remove each; unused enrollment tokens deleted | `8072ad6` | SEC-009 |
| 6 | A removed tunnel's name kept 30 days for whoever had it, a private one only as private; an administrator releases it sooner | `72b50e4` | SEC-007, SEC-012's remainder |
| 4 (6a) | An 8-hour connect pass for an API token, never past the token's expiry | `1695463` | SEC-032 |
| 11 | The agent ends a removed tunnel's raw TCP connections, and UDP flows, itself | `7021010` | SEC-090 |
| 11 | The server says the port of its public addresses (protocol 14); the check after `add` goes to no other | `5ec90c6` | SEC-049 |

Choices the decisions did not settle, the conservative one taken each time:

- **Port connections (SEC-091)**: an IPv6 /48 counts as one address. `magicpipes connect`
  connections keep their own limit of 64 per person rather than counting in a member's share.
- **Limits per member (SEC-080, SEC-081, SEC-066)**: the defaults are 100 tunnels, a quarter of
  the port range and 20 new certificates a day per member; 16 sign-in exchanges in all; 60
  registrations a minute per machine. Administrators and service agents are not under the
  per-member caps. A removal is counted and never refused.
- **Password reset (SEC-009)**: the enrollment tokens deleted include ones an administrator made
  for the person and ones the person made for anyone. The review page opens in a new tab.
- **Removed names (SEC-007)**: "last owner" is the person, from any of their machines, or the
  service agent. A private name comes back only as private **even for its owner**, because a
  thief holds the owner's own token: a member can no longer make a private tunnel public by
  removing it and adding it again, and asks an administrator to release the name or takes another.
  Only administrators release. Every kind of tunnel's name is held. 1,000 names are kept per
  holder, and at that limit new names are refused rather than the oldest hold dropped.
- **API-token passes (SEC-032)**: 8 hours is fixed, not a setting, and never past the token's
  expiry. **Deleting an API token no longer stops a pass already given within 15 minutes, only
  within 8 hours**; "Sign out everywhere", a password reset and disabling the account still end it
  at once. This is the price of the decision and worth the owner's eye.
- **Removed tunnels (SEC-090)**: UDP flows end with the removal too, one step past the decision's
  words.
- **The port (SEC-049)**: the server says its port in the enrollment answer and on every
  handshake; the agent keeps the first it is told and never replaces it from the wire. An operator
  who changes the public port clears `public_port` in each machine's `config.json`, or runs
  `magicpipes login` again. The first value still comes from the server, so a server hostile at
  that moment chooses once. With protocol 14 the Health page shows agents not yet upgraded as on
  an older protocol.

Still not built: decision 8 (the two Windows findings) and 10 (the release pipeline, separate
work). SEC-009's two earlier tests (`a_password_reset_ends_what_an_intruder_added` and
`a_password_reset_ends_an_ssh_key_an_intruder_added`) stay ignored: they assert the strict
reading, which the owner did not choose.

**Measured** with `scripts/bench` on 2026-12-03, release builds, the builds taking turns (CLAUDE.md
"Performance rules"). Two of the seven commits touch the data path: SEC-091 counts a raw-port
connection for its member and its address when it is accepted, and SEC-090 gives each of the
agent's streams a second cancellation token. Both act once per connection, not per byte or per
request. The rest is control plane, and one header on the handshake (SEC-049).

- **Static Linux** (aarch64 musl, a 4-CPU Lima VM), `8e54630` against `5ec90c6`. The `traffic`
  suite twice, three rounds each, once with each build first. First run: every line's runs overlap.
  Second run: two lines don't, `small_c16` 72,111 → 68,740 req/s (−5%; the first run had 72,814 →
  70,695, overlapping) and `iperf_1` 13.7 → 11.9 Gbit/s (−13%; the first run had 12.6 → 13.6).
  Each was then measured alone for six rounds:
  - small requests, 16 at a time: 71,477 → 71,398 req/s (±3%, ±4%); with the old server and the
    new agent 72,085, and the reverse 71,620. No difference.
  - raw ports: one connection 12.4 → 12.5 Gbit/s (the first measurement after a start varied by
    ±30% on both builds: 10.5 → 10.7), four at once 30.9 → 30.8, the other direction 15.5 → 15.1
    (±16% on both). No difference.
  - The other lines, first run then second: `small_c64` 107,761 → 109,387 and 104,099 → 101,126
    req/s; `small_c150` 121,276 → 128,618 and 123,120 → 121,626; `small_c400` 144,304 → 142,190
    and 138,505 → 134,943; `new_connections_c16` 12,708 → 12,939 and 12,387 → 11,480 (±13%);
    `download_1` 1,661 → 1,650 and 1,703 → 1,681 MB/s; `download_4` 2,567 → 2,642 and 2,533 →
    2,425 (±13%); `upload_1gib` 670 → 642 and 662 → 666 ms; a small request during downloads 0.17
    → 0.23 ms (±23% before) and 0.23 → 0.22; `small_file_c16` 26,786 → 26,196 and 26,372 →
    26,195 req/s; `management_c8` 102,841 → 101,609 and 101,814 → 101,109. All overlap.
  - Memory (`memory` suite, twice): the agent is unchanged, 6.87 → 6.83 and 6.90 → 6.90 MB idle,
    7.40 → 7.33 and 7.43 → 7.43 MB ten seconds after load. **The server read higher at idle in
    both runs**, 37.1 → 40.3 MB (no overlap) and 38.0 → 39.3 MB (overlap), and after small
    requests 49.0 → 51.2 (no overlap) and 49.8 → 50.5 (overlap); ten seconds after load it is the
    same, 35.9 → 36.5 and 36.1 → 36.3. One to three megabytes more at idle is likely real; its
    cause was not looked for.
  - `control` suite (traffic while tags change and while the database is written): 59,208 →
    59,210 and 66,074 → 67,265 req/s; tag changes themselves 759 → 805 a second. All overlap.
  - Static files, because `small_file_c16` read lower in every run so far (−4% on macOS, −2% and
    −1% here): alone for six rounds, 24,998 → 24,920 req/s, and a second time in the same run
    25,212 → 24,297 (±9%: two of the new build's six rounds were low); then eight rounds with
    the new build first, 23,518 → 24,081 and 24,520 → 23,610, with low rounds on both builds.
    Listings: 674 → 651 and 679 → 647 a second, then 597 → 565 and 604 → 602 (±14% to ±41%). No
    difference that outlasts a repeat, and no commit touches the agent's file serving.
- **macOS** (arm64), `8e54630` against `7021010`, the commit before SEC-049's, `traffic` once,
  three rounds. Most lines overlap. Without overlap: `small_c150` 55,231 → 55,764 req/s (+1%),
  `download_4` 2,739 → 2,666 MB/s (−3%), `iperf_1` 18.5 → 18.1 Gbit/s (−2%), `iperf_reverse` 19.0
  → 18.2 (−4%), `small_file_c16` 24,790 → 23,917 req/s (−4%). Of these four slower lines, three
  are not slower on Linux in both runs and the fourth, `small_file_c16`, was repeated there (above);
  none is on a path a commit changed per request or per byte. They were not repeated on macOS, so
  a 2 to 4% cost there is not excluded.
- **Not measured**: a shaped link (the `wan` suite), the `ssh`, `unix` and `connect` suites,
  Windows, and x86-64. The six- and eight-round runs used a copy of `bench.sh` with the same steps cut
  down to one test; the copy is not in the repository.

**The two that matter most (SEC-013 is High and open until decided; SEC-012 was High):**

1. **SEC-012: what a name's next holder inherits (T02 to T04).** Verified in Chrome since T04:
   a service worker a public tunnel left in a visitor's browser reads nothing of the next
   tunnel of that name and can't finish a sign-in there, for the four kinds of worker tried.
   **The evidence is Chrome's only; Firefox and Safari were not tried** (lead LR-30). What is
   left is Low: the previous holder's cached page shows once at the tunnel's address (a fake
   form is possible), one tab may hang once, and a refusal page can name the visitor (SEC-038,
   T05). Choose: (a) a released name stays with its account and only an administrator hands it
   to someone else; (b) a name another owner held, or that was public, can't become a private
   tunnel's without an administrator's word; (c) sign EXC-25 and tell people. A rule about names
   would also settle SEC-007, the rest of SEC-017 and ISO-R5.
2. **SEC-013: a page on one tunnel acts on another as its visitor (T02).** **Decided by the
   owner, 2026-11-30: (a).** In the owner's words, after the two options were explained in
   plain terms: "nobody uses this yet, not really released yet so I'd say go with a". On
   T09's fix list. The opt-in needs a per-tunnel setting, so the approval is read as covering
   the smallest additive wire or schema change that carries it. **Built and verified in T09
   (`662bef8`), for you to see**: private tunnels answer 403 to `POST`, `PUT`, `PATCH`,
   `DELETE` (any method but `GET`, `HEAD`, `OPTIONS`, `TRACE`) and to WebSocket handshakes
   that a browser sends from another tunnel's page or another site; existing tunnels get the
   new default. The opt-out is `magicpipes add … --allow-cross-site` (Kubernetes: the
   annotation `magicpipes.io/cross-site: allow`). It added: an optional wire field
   `RegisterTunnel::cross_site` (no protocol version bump), migration 19
   (`tunnels.cross_site`, default 0), IPC version 13, `"cross_site": true` in the API's
   tunnel JSON. The release-notes line is in `turns/T09/FIXES.md`. What it doesn't cover: a
   browser that sends neither `Sec-Fetch-Site` nor `Origin` (Internet Explorer 11, Firefox
   before 70), and a `GET` that changes something. The choice was: (a) an edge
   rule for private tunnels: refuse `POST`, `PUT`, `PATCH`, `DELETE` and WebSocket handshakes
   whose `Sec-Fetch-Site` is `same-site` or `cross-site` (or whose `Origin` isn't the tunnel's
   own), unless the tunnel opts in. It breaks a front end on one tunnel calling an API on
   another, identity providers that post back into a private application (SAML POST binding,
   `response_mode=form_post`) and WebSockets between tunnels; clients that aren't browsers are
   unaffected. (b) An exception: application owners check `Origin` themselves (the README now
   says so).

**Behaviour that changed and needs your confirmation:**

3. **SEC-003 (T01).** `magicpipes add --public` over an existing private tunnel is refused with
   `public_not_allowed`; remove and add again. 0.2.0 allowed it.
4. **SEC-008 (T02, T03).** `magicpipes add` over an existing public port takes a narrower
   allow-list but refuses a wider one, `--allow-any` included ("remove it first"); a wider list
   from any other client is kept as stored and audited (`tunnel.allow_kept`). 0.2.0 replaced the
   list in place.
5. **SEC-012's measures on private tunnels (T02, T03).** (a) A browser's first sign-in to a
   tunnel clears that origin's cache and storage (`Clear-Site-Data`), so a private application
   loses local storage, IndexedDB and its own service worker once per browser and tunnel (a
   `__Host-mp_cleared` cookie remembers it for 400 days). Browsers that signed in before this
   change are cleared once. (b) A browser without that marker asking for a service-worker script
   on a private tunnel gets a worker that removes itself. (c) Applications can no longer set
   cookies named `__Host-mp_*`. (d) `/.magicpipes/` is MagicPipes' on public tunnels too.
5a. **SEC-021 (T03).** `GET /.magicpipes/logout` no longer signs out; it shows a page with a
   button. A link to it in an application now takes one more click.
5b. **SEC-020 (T03).** 19 forwarding headers a client sends are dropped (`X-Forwarded-Port`,
   `X-Forwarded-Prefix`, `X-Original-URL` and others) unless the peer is a trusted proxy.
5c. **SEC-022 (T03).** While an attack keeps a sign-in limiter's table full, accounts and clients
   that don't fit share counters; a client whose shared counter is blocked can't sign in with a
   password for up to 5 minutes (lead LR-17, T06).
6. **SEC-010 (T02).** While the directory can't be reloaded after a change, nobody is admitted to
   any private tunnel (retried every 5 s). Before, the old grants stayed.

6a. **SEC-032 (T04): API tokens and `magicpipes connect`.** An open terminal, desktop or
   `connect` connection now ends when the session or pass that opened it expires. For a
   connection opened with an API token that is its short pass: **the connection is cut 5 to 15
   minutes after it opens**, where 0.2.0 let it run. A script holding a long database or SSH
   connection through `connect` with a token will see it. Choose: (a) keep it; (b) a longer pass
   for API tokens; (c) have open connections follow the token instead of the pass (the token's
   state published to the data plane: a design change). The auditor suggests (c), and (b) until
   then. Browser sign-ins are not affected in practice: their pass lasts as long as the sign-in.
6b. **SEC-027 (T04).** A tunnel cookie made by 0.2.0 no longer works: every visitor of a private
   tunnel signs in once more after the upgrade (automatic while signed in to the management
   host), and again if both versions run during an upgrade without downtime.
6c. **SEC-030 (T04).** Removing a sign-in provider signs out whoever signed in through it and
   ends their tunnel cookies and connect passes; their other sessions stay, with open terminals
   and desktops closed once.
6d. **SEC-031 (T04).** GitHub rules now hold to an organization's or team's numeric id, bound at
   the first sign-in that matches. An organization deleted and made again under the same name no
   longer matches until an administrator makes the rule again. See SEC-037 for what binding at
   first sign-in leaves.
6e. **SEC-028, SEC-033 (T04).** Headers spelt with `_` in place of `-` that would read as a
   forwarding or identity header are dropped. An application's own sign-out form posted from a
   page with `Referrer-Policy: no-referrer`, in a browser without Fetch Metadata, gets the page
   with the button.

6f. **T05's fixes.** SEC-044: an Ingress whose backend is an `ExternalName` Service is no longer
   served. SEC-036: behind a trusted proxy, a connection whose PROXY header names no client is
   the unknown client `[::]` (it passes only allow-lists open to everyone, and all such
   connections share one client's limits). SEC-035: a response from a private tunnel is cut
   when its visitor loses access or the cookie expires (the connection closes mid-body).
   SEC-038: a refusal to an earlier tunnel's cookie no longer names the person. SEC-042: a web
   terminal's program no longer sees `MAGICPIPES_TOKEN` or `MAGICPIPES_API_TOKEN`. SEC-041: the
   CLI shows control characters in a server's text as escapes.

6g. **T06's fixes.** SEC-058: sign-in links now have their own 300 of the server's 500 messages
   an hour, and invitations, confirmations and alerts the other 200 (README and the example
   configurations say so). SEC-052: archive downloads have a share per client address and per
   tunnel. SEC-054: after an upgrade the server asked for fails, the agent waits 10 minutes,
   doubling to 24 hours, before taking another. SEC-057: a client in a blocked overflow bucket
   waits up to 30 seconds instead of being refused for five minutes. SEC-023: a full
   device-login table drops a login of the network that holds the most. SEC-051: the CLI
   refuses an agent socket that isn't its own user's. SEC-049: the `add` check connects only to
   the tunnel's own hostname. SEC-056: new terminal links are one character longer.

6h. **T07's fixes.** SEC-069: when a listener is full, the connection that has waited longest
   without sending a request is closed to make room. SEC-065: the DNS responder gives each
   source a share of its rate and keeps a reserve for queries about a live challenge.
   SEC-066: the audit log is pruned from whoever wrote the most, not simply the oldest.
   SEC-068: an account's first sign-in link of the hour has a reserve of 100. SEC-070: audit
   reports that don't fit their queue are counted and the count written (`audit.dropped`).
   SEC-071: pre-release versions compare by SemVer. SEC-072: a failed webhook or provider
   request reads the same whatever went wrong. SEC-074: repeated refusals write one line an
   interval with a count. SEC-073: a warning when mail goes in clear to another host. SEC-049:
   `login` refuses a base domain that reads as an IP address.

**Other decisions:**

7. **SEC-007.** Should a name that was private stay private for new registrations until its
   owner or an administrator releases it? (Part of 1.)
8. **SEC-009.** What "Reset password" does about SSH keys, machines and unused enrollment tokens:
   remove those added recently, remove all, or list them for review. The fixer suggests listing
   them and always deleting unused enrollment tokens.
9. **SEC-005 / SEC-011.** Should administrators be able to add reserved names, or approve names?
9a. **SEC-024.** An actor for what the server does on its own (`session.ended`, the idle
    `user.disable`), which the audit log shows as `anonymous`.
9b. **A required second factor** (L17, EXC-05, EXC-20): a setting that requires sign-in codes
    for password accounts or for administrators, and one that turns the admin token off.
9c. **SEC-029 (T04).** New recovery codes carry 120 bits, where `CLAUDE.md` asks 192 for secrets
    kept as digests; 192 bits would be 39 symbols to type. Accept 120, or ask for more.
9d. **SEC-030's sibling.** A provider removed from the configuration file still leaves its
    sessions until they expire; ending them at start-up is possible.
9e. **Windows (T05).** Nothing in this audit ran on Windows. By reading, two things are worse
    there than the documentation says, both Medium: a served file is opened twice by name, so a
    link swapped in between is served from outside the folder (SEC-050); and another local user
    can create the agent's named pipe first, receive the CLI's requests and answer them
    (SEC-051). Both need a Windows machine to reproduce and to test a fix, and the audit's rules
    keep it to this computer. EXC-11 can't be proposed as written. Choose: fix them with the
    Windows test machine, or say in the README that the agent on a shared Windows machine isn't
    supported.
9f. **SEC-037.** Unbinding a GitHub rule lets the next matching sign-in bind it again. A field
    for the organization's id when a rule is made (typed, or read from the administrator's own
    GitHub view) closes that; not built.
9g. **SEC-035, public tunnels turned private.** A response that began while the tunnel was
    public runs to its end; covering it costs every public response a little. Not built.
9h. **A dev-dependency.** The trust tests use `russh` (the server's own version) from
    `magicpipes-cli`'s `[dev-dependencies]`: no new crate, license or source.
9i. **SEC-049, the rest.** The agent can't check which port the server's answer names for the
    `add` check without knowing the server's public port: that needs an optional field in the
    enrollment answer or the handshake (an additive wire change, a protocol version). Not built.
9j. **SEC-062, the registry lock.** A panic while holding it stops every registration and ping
    until a restart (it fails closed). Recovering means rebuilding the registry from the
    database when the lock is found poisoned. Not built; no input is known to cause such a panic.
9k. **SEC-055 / EXC-18.** Four addresses per agent connection shut out that agent's other
    tunnels. Sign EXC-18, or ask for a share per tunnel.
9l. **SEC-064's severity.** The auditor rated it Medium; by the letter of the plan's scale ("one
    unauthenticated client stopping every tenant") it can be read as High. It is first on T07's
    fix list either way.
9m. **The listeners' connection places: SEC-064, SEC-077, SEC-083 (all verified).** Three
    behaviours changed to close them, **each for you to confirm or change**:
    (i) T08: when every place of the **management host** is taken and no connection is idle,
    the connection busy longest, past 2 s, is closed for the newcomer (`mgmt/mod.rs`
    `BUSY_GIVES_WAY`); sessions of agents, terminals and desktops are never cut; an answer
    nobody reads is closed after 30 s. T09 (SEC-083): requests that follow each other on one
    connection without a 2 s pause count as one busy spell, so a browser loading many things
    on one connection for over 2 s can be the one closed, only while every place is taken.
    (ii) T09 (SEC-077): **`max_connections_per_client` counts an IPv6 /48 as one client**, not
    a /64, on the tunnels' listener (64), the management host (64) and the SSH gateway (32,
    and its 8 unauthenticated connections). A large office or a mobile carrier whose users
    share one /48 gets 64 connections in all, as everyone behind one IPv4 address already
    did. Nothing smaller closed it without cutting innocent requests.
    (iii) T08 (SEC-082): a request's head is dependably served up to 64 KiB (corrected
    2026-12-09, SEC-084; T09 had said about 110 KiB) and an application's
    response head in about 64 to 100 KiB (it was about 400 KiB); SEC-084 follows from it.
    What remains, proposed under EXC-26: as many separate networks as there are places (157
    /48s or IPv4 addresses for the tunnels at the defaults), each within its share, still
    fill a listener. SEC-064 was rated Medium in T06 and re-rated High in T07 (9l).
9n. **SEC-075: the release pipeline** (not changed by the audit; pinned after it in `7ff98fa`,
    not proven by a run; the SBOM, provenance, signing and licenses are later work). Pin every
    action to a commit; no restored cache in release builds; base images by digest; an SBOM and
    a provenance attestation with each release; signed images; third-party licenses in the
    images too.
9o. **SEC-066's rest.** A machine's registrations still have no rate (about 600 a second on one
    connection, each an audit row and a publish). A limit is a new documented number.
9p. **SEC-078 / EXC-19.** A setting that turns plain HTTP to this machine off for webhooks and
    providers, and whether HTTPS to private addresses should be refused.
9q. **Logging.** A private tunnel's refusals aren't logged at the default level; nothing lists
    which events go to the audit log and which to the text log (ASVS 16.1.1); the audit log
    lives in the server's own database (16.4.3).
9r. **SEC-082's figure.** One agent connection can make the server hold about 184 MiB by the
    documentation after T08's fix (it was 295 to 342 MiB measured, against a documented 128),
    736 MiB a machine and about 18 GiB a member at the defaults; by the reviewer's reading the
    true bound is 200 to 215 MiB a connection (T09 measures). Bringing it to 128 MiB means
    smaller windows or buffers, which costs throughput; not tried. EXC-22 now gives these
    figures.
9s. **SEC-081's rest.** Each sign-in provider may hold half of the 16 code exchanges, so two
    stalled providers hold them all and a third's sign-ins are refused as busy. A share that
    follows the number of providers, or more places, closes it; not built.
9t. **A lock-file bump made during T08** (SEC-086): `curve25519-dalek` 5.0.0 to 5.1.0 for
    RUSTSEC-2026-0620, published that day; `cargo deny check` failed without it. No manifest,
    license or source change. The same kind of change as SEC-001 and SEC-047.
9u. **The Lima VM was used in T08.** Earlier turns left it alone as yours. T08's fixer started
    a Lima VM on this computer to run `scripts/bench` on static Linux, as CLAUDE.md
    asks for data-path changes, and stopped it afterwards (`limactl list` shows every VM
    stopped). Nothing left this computer. Say if a future audit should leave it alone.
9v. **Parity proposals** (`turns/T08/PARITY.md`), none built: a rule at the edge or a Public
    Suffix List entry for separate browser sites (with 2); a per-tunnel "second factor
    required" and an IP allow-list for HTTP tunnels; a signed identity token for applications
    instead of the plain `X-MagicPipes-User` header; API tokens that can't mint lasting
    credentials; a hold period for a released name (with 1 and 7); an export stream for the
    audit log; an organization setting that requires a second factor (with 9b); a
    TLS-passthrough tunnel kind; SCIM; an SBOM with each release (with 9n).
9w. **A threat model in the product's documents** (ASVS 15.1.1, 14.1.1, 16.1.1; Proactive
    Controls C4). `docs/security/AUDIT-PLAN.md` and `ISOLATION.md` are one, but
    ARCHITECTURE.md states no assets, zones or attackers, classifies no stored data, and lists
    no log events; there is no `SECURITY.md`. A draft is at
    `docs/security/turns/T08/SECURITY-draft.md`: it needs your contact address and your
    remediation time frames before it can go to the repository's root.
9x. **SEC-091 (Medium, open): raw TCP ports share one pool.** `[ports] max_connections`
    (10,000) is one count for every port tunnel of every agent, with no share per client or
    per machine, and no idle time-out by default: one member with 6 to 12 machines whose
    applications never close can hold it all, and every other tenant's TCP port tunnels
    refuse connections. Found by reading in the last fix turn; no test, no fix. A share per
    client and per machine is a new documented number: yours.
9y. **SEC-090 (Info).** A raw TCP stream that a hostile server keeps open still reaches its
    target after `magicpipes remove`; ARCHITECTURE.md says raw connections "keep going" on
    purpose. Either the agent ends a removed tunnel's streams itself, or the documentation
    says a removal ends new connections only.
9z. **SEC-092 (Low) and SEC-093 (Info)**, found by the last review, by reading, not fixed: a
    sign-in finishing while its provider is removed still verifies the email and re-enables
    the account (move both writes into the session's transaction); an unknown sign-in rule
    kind is read as an allowed domain (skip it instead).
9aa. **People who take a risk and aren't told** (T09 review of every exception's "Told
    where"): nothing in the README says there is no device posture check (EXC-15), that the
    admin token takes no second factor (EXC-05), that administrators can't require sign-in
    codes (EXC-20), that every member sees a public tunnel's owner's email (EXC-01), that a
    sibling tunnel on the same machine can be shut out by four addresses (EXC-18), that a
    webhook can reach any port on the server's machine (EXC-19), that plain HTTP to a LAN
    `--host` can be read on the way (EXC-21), the memory total per member (EXC-22), or how
    wide an API token is (EXC-23); the Windows pipe (EXC-11) is in ARCHITECTURE.md only.
9ab. **Every browser result is Chrome's only** (LR-30): Firefox no longer serves the protocol
    the browser scripts speak, and porting them was not done; Safari was not tried.
9ac. **A dev-dependency feature** (T09): `magicpipes-core` enables tokio's `test-util` for its
    tests (a paused clock for SEC-088's test). No new crate, license or source.
9ad. **The Lima VM was used again in T09**, for the Linux-only checks the assignment allowed
    (SEC-088 on Linux, benchmarks), and stopped afterwards (`limactl list`: every VM stopped).
9ae. **From T10**: SEC-092's original test stays ignored with a reason that is out of date (its
    stage can't hold once the fix is in): rewrite it to delete the provider before the call.
    Two places read an unknown stored value as a known one (LR-62): a tunnel of an unknown
    kind as HTTP, an unknown role as Member; failing closed there is a product decision. On a
    Mac, one tunnel's flood can starve other senders of network buffers (LR-63).
10. **Exceptions proposed, for your signature** (`EXCEPTIONS.md`): EXC-01, EXC-02, EXC-03,
    EXC-04, EXC-05, EXC-06, EXC-07, EXC-08, EXC-09, EXC-10, EXC-12, EXC-13, EXC-14, EXC-15,
    EXC-16, EXC-17, EXC-18, EXC-19, EXC-20, EXC-21, EXC-22 (figures corrected in T08), EXC-23,
    EXC-24, EXC-25 (if no rule about names), EXC-26. EXC-11 (Windows) is proposed only with
    the honest text T08 gives it, and nothing on Windows was tested (9e).
    EXC-13 covers SEC-014 and SEC-084 and shouldn't be signed before 1 and 2 are decided. In
    EXC-01 and EXC-06: every member sees every public tunnel with its owner's email address,
    and any machine learns that any name is taken; neither is documented.
11. **`needs-bench` on static Linux**: SEC-006, SEC-012, SEC-015, SEC-016, SEC-017 (T02),
    SEC-019, SEC-020, SEC-021, SEC-025 (T03), SEC-027, SEC-028, SEC-032, SEC-033 (T04) and
    SEC-035, SEC-038, SEC-045 (T05), SEC-048, SEC-052 (T06), SEC-064/SEC-069, SEC-070,
    SEC-074 (T07): all data path. **T09 was measured on macOS and static Linux**
    (`turns/T09/FIXES.md`: SEC-077's /48 key, SEC-088's retry wrapper; the edge rule is not
    on the bench's path, whose tunnels are public): within noise but **`small_c400` 3% and 7%
    lower on Linux in both runs, unexplained**; `upload_1gib` the same for both builds; the
    `wan` suite, which matters for `mux.rs`, was not run. **T08 was measured on static Linux** (the Lima VM, 9u) and
    macOS, `turns/T08/FIXES.md`: SEC-064, SEC-077 and SEC-082 together; small requests, new
    connections, downloads and management requests within the runs' spread on Linux; the
    server's memory after load down from 56-61 MB to 36-37 MB; **`upload_1gib` 12% and 20%
    slower in the two Linux runs, cause not found** (LR-50): it needs a run on another Linux
    machine. The `wan` and `memory` suites were not run. T07 on macOS: new connections 4% slower (±3%), which fits
    the accept-path change; not run again because that code changes again in T08. T06 on macOS, run
    twice: nothing repeats outside the noise. T05 on macOS (3 alternating rounds): flat
    but for `small_file_c16` 2% worse, not run again; the suite's tunnels are public, so
    SEC-035's check per frame on private tunnels is unmeasured. T04 on macOS (3 alternating rounds, traffic, connect and memory suites): two
    figures were worse without overlap (`memory_server_after_all_of_it` +10%,
    `connect_download_4` -3%); the fixer ran both again and neither came back. A private
    tunnel's requests aren't in any suite, so the gate's added string per request is unmeasured.
    Earlier turns: macOS, traffic suite: T02's run
    showed nothing outside the noise. T03's fixer measured `upload_1gib` 14% worse (±13%) and
    did not re-run; the auditor re-ran the same two builds (`scripts/bench/compare.sh base new`,
    3 rounds): `upload_1gib` +4% worse with the runs overlapping, small requests within 1%,
    `iperf_1` 7% better, server memory after the suite 83.0 against 93.1 MB (the fixer's run had
    it the other way round: 92.1 against 85.5). So nothing consistent on macOS, and `CLAUDE.md`
    says a Mac result can move 10% from code layout alone. The `memory` and `wan` suites and
    musl were not run; the audit did not start the Lima VM, which is the owner's.
12. **EXC-23**: credentials as wide as their user (lead L02); proposed in T08, with the parity
    proposal for narrower API tokens (9v).

## Not done or not checked

What a turn skipped and why (a browser test with no Chrome, a Windows path with no Windows).

- T01: names under a wildcard hostname for L01 (needs a server CA in the test configuration);
  ISO-I8 through an administrator-made provider and through tag rules end to end (T03, with
  `FakeOidc`; the fixer's unit test covers the rule entry); ISO-I7 for SSH keys, terminals and
  desktops (T04); alert email and webhooks end to end (T03).
- T01: the reviewer did not fetch the ASVS 5.0.0 text (requirement numbers from memory of its
  structure), read `mgmt/accounts.rs` and `mgmt/ui.rs` only at the `is_admin()` sites, did not
  read `gateway.rs`, and did not sweep the scope for panics (T06 does).
- T01: Windows clippy (CI's job) was not run; no Windows here. `scripts/bench` not run: no
  data-path file changed. `scripts/smoke-test.sh` not run.
- T02: a name under a wildcard hostname (ISO-R1, L01); a provided certificate naming the
  management host end to end (unit test only); ISO-I3 payloads through provider fields (T03);
  ISO-B2 by a form navigation; framing and caching of the callback in a browser (headers only).
- T02: the fixer's benchmark is macOS, traffic suite only. Static Linux, `memory` and `wan` were
  not run. The benchmark's requests carry no cookies, so SEC-006's and SEC-017's per-request cost
  isn't in it.
- T03: the first reviewer checked the fixes and the ASVS chapters but read the scope's code only
  along the fix paths; the auditor ran a second fresh reviewer for the rest (`turns/T03/REVIEW.md`
  "Second pass"). Neither used a browser other than Chrome; outbound requests from the scope
  (provider discovery, GitHub, mail) are T07's.
- T03: turning on sign-in codes and removing a password as revocations were read, not tested;
  forms to every POST route from a sibling (two tried in Chrome, the rest by the T01 matrix);
  emailed-link exhaustion (LR-15); the `Relay` worker (LR-20).
- T03: Windows clippy, `scripts/smoke-test.sh`, static-Linux benchmarks not run.
- T02: only Chrome was used. The reviewer read `listen.rs`, `proxy_header.rs`, `data/pool.rs`
  and `data/io.rs` lightly, and did not rerun clippy, `cargo deny` or e2e (the auditor did).
  Windows clippy and `scripts/smoke-test.sh` not run.
- T04: Firefox and Safari for every browser test (lead LR-30); a forged UDP source end to end
  (one address in the harness); the gateway's limit of 32 authenticated connections per client;
  a mutation corpus for the RDP framing parser (T06, L33); the WebSocket part of SEC-032's fix
  has no test (T05). The reviewer did not read the vendored browser clients' code (xterm.js,
  noVNC, IronRDP's web client): T07 looks at their versions and sources.
- T04: static-Linux benchmarks (the Lima VM's port was in use by another program, and the VM is
  the owner's), Windows clippy and `scripts/smoke-test.sh` not run.
- T05: nothing on Windows (L25, EXC-11, SEC-050, SEC-051); a second local user against the
  agent's socket; descriptors passed during a take-over; `MAGICPIPES_INGRESS_NAMESPACE`
  (`FakeKube` serves cluster-wide lists only); `MAGICPIPES_TEST_RELEASE_KEY` in a release build
  (by reading); a changed `--local-https` certificate (by reading; T06); SEC-038 and OSC 8 links
  in Chrome; SEC-037's page with real key presses. The reviewer did not read `core/mux.rs`,
  `agent/kube.rs`'s HTTP client, `agent/udp.rs`, `agent/unix.rs`, `declared.rs` or
  `agent/health.rs` in depth (T06 covers `mux.rs` and `kube.rs`'s parsing), and delegated the
  reading of `agent/serve/`, `agent/shell/`, upgrade and IPC code to three readers of its own.
- T05: static-Linux benchmarks, Windows clippy and `scripts/smoke-test.sh` not run.
- T06: the test author did not reach: ISO-Q1 for the management host counted apart, the DNS
  responder (L31), UDP flows by forged source (L32), the gateway's authenticated connections
  per client, many IPv6 /64s; ISO-Q3 beyond publish rate (connections, windows, slow reads, RPC
  floods, ACME orders, ports); ISO-Q5 for a stalled provider, mail server, webhook receiver,
  DNS client and database; the `use_code` table; LR-32; LR-34; V16 under a flood. All go to T07.
  SEC-053's test and LR-35 at Linux's depth need Linux and were not run (LR-35 was run
  2026-12-07: SEC-094); SEC-051 needs a second
  local user.
- T06: two start-up waits in the harness failed once each under the whole suite's load (a T05
  test at "the agent never connected", an e2e at "port never opened") and pass alone: T09, with
  LR-16.
- T06: the reviewer did not read `data/ports.rs`' UDP flows (L32), `agent/shell/` (LR-32,
  LR-34), or the locks still taken with `.unwrap()` for input that could panic under them; and
  did not run the whole suites, clippy, `cargo deny` or the browser tests (the auditor did).
  The mutation tests don't cover `gateway.rs`' RPC dispatch end to end, UDP datagrams in
  `data/ports.rs`, or yamux's own frame parser.
- T06: SEC-053's test (Linux only) was never run; SEC-051's peer check has no test (one user);
  static-Linux benchmarks, Windows clippy and `scripts/smoke-test.sh` not run.
- T07: the test author again did not reach: LR-40 (server memory with a hostile agent), LR-41
  (an RPC flood's effect on others), ACME orders, certificates and ports one agent can use up,
  the gateway's authenticated connections per client, many /64s end to end, a stalled provider
  and DNS client, LR-32, LR-34. **They are T09's first tests**: ISO-Q3 and ISO-Q5 can't be
  closed without them. SEC-048's rest can't be tested (no `.await` in the window). L32 was read,
  not run. Nothing against upstream sources (no fetching): actions' commits, the vendored
  xterm.js and noVNC files against their packages.
- T07: the auditor's full run of `cargo test --locked --workspace` on `c3310ae` failed on two
  tests (see "Now"); every other gate passed. The benchmark was not rerun by the auditor (the
  accept path changes again in T08). The reviewer did not fetch the ASVS text (LR-46), did not
  read `handover.rs`, `upgrading.rs`, `control/upgrades.rs`, `store/mod.rs` or `certs/` beyond
  the DNS responder line by line, and did not re-check the vendored assets. The Settings page
  (SEC-073) and the Kubernetes manifests (SEC-076) were not tried.
- T06, T07: (recorded in their verdicts) parts of W6 were moved on twice; T08's test author
  covered them, except what LR-47 and LR-48 list.
- T08: the tunnels' side of SEC-077, SEC-083 and SEC-084 have no test (found by review, by
  reading). SEC-082 was measured on macOS in a debug build, download direction only; its
  Linux number comes from the bench suite, not from the trust test. Floods at the default
  sizes (1,024 and 10,000 places) were not run: shown at test size.
- T08: the reviewer could read Zscaler's documentation only through search snippets (the
  pages need scripts), tried no vendor product, read hyper's buffers from memory of hyper 1.x
  and did not assess ASVS 15.3.6 (LR-54). The fixers did not run each fix-list test against
  the unfixed code; the auditor's reproduction on `a8255a0` stands for that.
- T08: SEC-076's NetworkPolicy was not applied to a cluster. The `wan` and `memory` bench
  suites, Windows clippy and `scripts/smoke-test.sh` were not run. Firefox and Safari: not
  tried (LR-30). No page changed in T08, so none was looked at in a browser.
- T09: SEC-091, SEC-092 and SEC-093 have no test (found by the fixer and the reviewer, by
  reading, in the last fix turn). SEC-088's Windows error code was not exercised. SEC-082's
  figure is not verified on Linux (LR-59); `every_buffer_full_holds_no_more_than_the_documented_bound`
  stays ignored (the stand-in agent needs the retry). SEC-053's Linux-only test has still
  never checked anything: it returns at once on macOS and was not run in the VM.
- T09: Firefox (LR-30) and Safari not tried; SEC-084 not tried in Chrome with 28 cookies;
  SEC-073's page not judged at 320 px (headless Chrome won't go that narrow); the DNS test's
  Linux variant not run. `trust` failed once in each of two of the test author's five
  regression runs with "port … never opened" while a test's server started (cause unknown;
  the machine was busy); it did not happen in the auditor's runs.
- T09: the reviewer did not fetch the ASVS text, did not read the vendored browser bundles
  for 15.3.6, did not go through V1 requirement by requirement for `mgmt/chart.rs` and
  `control/checks.rs`, and checked the exceptions' "Told where" through a read-only helper
  with spot checks. The `wan` bench suite and a build with T08's wrapper alone were not run.
- T10: SEC-092's own test was not rewritten after its fix (no test author ran after the
  fixer); its cross-connection case was checked against SQLite by the reviewer, not through
  two servers. Nothing on Linux or Windows; no browser but Chrome; no benchmark (nothing in
  T10 is on the data path). The harness's "port never opened" (LR-64) was not caught with its
  new output.
