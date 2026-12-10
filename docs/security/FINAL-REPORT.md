# MagicPipes security audit: final report

Auditor, 2026-11-30. Ten turns, 2026-11-21 to 2026-11-30, on the branch
`claude/magicpipes-security-audit-d49c74` (from `2c5803b`, release 0.2.0 plus the audit plan).
**Nothing was pushed, tagged or published; every commit is local to that branch.** The record
behind every sentence here is `docs/security/`: `LEDGER.md` first.

## In short

- **What it was.** A ten-turn audit of the whole product: who can reach what, whether tunnels
  stay apart from each other, sign-in and sessions, ports and terminals, the agent on your
  machine, what one user can use up for everyone else, configuration and releases, and a
  comparison with Zscaler Private Access, Cloudflare Access and ngrok. Each turn a test author
  wrote attacks as tests, a fixer fixed what the tests showed, a reviewer read the fixes and
  the code, and the auditor reran everything and decided.
- **What it found.** 93 findings: 4 High, 22 Medium, 48 Low, 19 Info. None was Critical.
- **Where it stands.** All four High findings are fixed and verified. Of the Medium ones, 16
  are fixed and verified, 1 is fixed with a number still unconfirmed on Linux, and 5 are open,
  each for a reason only you can settle (two decisions, one new limit, one exception to sign,
  and two that need a Windows machine). Of the 67 Low and Info findings, 58 are fixed and verified; the rest are listed under "What is still open".
- **What changed for users.** The fixes changed some behaviour on purpose. The three largest
  are listed under "What you need to decide" (1 to 3) because they are yours to confirm.
- **What is yours.** Twelve decisions below, and 26 exceptions to sign or reject: risks the
  product takes on purpose (a public tunnel is anonymous, for instance), written down with
  their limits. None counts as accepted until you say so.
- **The gates at the end.** On the last product commit, run by the auditor: clippy clean, `cargo
  deny check` passes, the whole test suite passes three times out of three, and the Chrome
  tests pass. Thirteen ignored tests fail on purpose: each is the record of an open finding
  or of what an exception costs.

## What you need to decide

In the order the auditor would take them. Each says what it is in plain terms, what the choices
are, and where the detail is (`LEDGER.md`, "For the owner", by number).

**Answers given after this report was written are in `LEDGER.md`, "Decided after the final
report".** This list is as it stood at the end of the audit.

**Confirm, change or undo: behaviour the audit changed**

1. **Private tunnels refuse changes that come from other tunnels' pages** (SEC-013; ledger 2).
   You chose this on 2026-11-30. Before, a page on one tunnel could press buttons on another
   private tunnel as whoever was visiting. Now such requests get a 403. An application that
   needs them (a front end on one tunnel calling an API on another) is added with
   `magicpipes add … --allow-cross-site`. To carry that switch the fixer added one optional
   field to the agent-to-server message, one database column, a bump of the CLI-to-agent
   version and a Kubernetes annotation, all backward compatible: older agents and servers keep
   working. **To confirm**: that this shape is what you wanted. A line for the release notes
   is in `turns/T09/FIXES.md`.
2. **A whole IPv6 /48 network now counts as one client for connection limits** (SEC-077;
   ledger 9m). Before, one ordinary internet connection could hold every connection place of
   the public listener and make every tunnel unreachable. Now `max_connections_per_client`
   (64) applies to an IPv6 /48, as it always did to one IPv4 address. **The cost**: a large
   office or a mobile carrier whose users share one /48 gets 64 connections in total.
   **To confirm**, or to choose a larger number.
3. **The management site gives way when it is full** (SEC-077, SEC-083; ledger 9m). When all
   1,024 places are taken, the connection that has been busy longest, past 2 seconds, is
   closed for a newcomer; agents' sessions and open terminals are never closed. A legitimate
   request that takes over 2 seconds (a sign-in waiting for its provider) can be cut, only
   while the site is full. **To confirm**, or to change the 2 seconds.
4. **Smaller changed behaviours** (ledger 3 to 6h): some thirty, each one line there. The ones
   people will notice: `magicpipes add --public` over a private tunnel is refused (remove it
   first); every visitor of a private tunnel signs in once more after upgrading from 0.2.0;
   a `connect` connection opened with an API token ends after 5 to 15 minutes (ledger 6a: the
   auditor suggests a longer pass for tokens); a sign-out link now takes one more click;
   request headers are dependably served only up to 64 KiB, and 128 KiB or more are always
   refused (corrected 2026-12-09, SEC-084: this said "over about 110 KiB are refused").

**Decide: findings left open for you**

5. **Raw TCP port tunnels share one pool of connections** (SEC-091, Medium; ledger 9x). All
   port tunnels of all users share 10,000 connections with no share per user, so one member
   with a handful of machines can hold them all and stop everyone else's TCP tunnels. Found in
   the last fix turn; a test records it; not fixed, because the fix is a new limit (per client
   and per machine) and new limits are yours.
6. **What a released tunnel name leaves behind** (SEC-012's remainder, SEC-007; ledger 1, 7).
   When someone removes a tunnel and someone else takes the name, the new owner inherits
   nothing dangerous (verified, in Chrome), but a visitor's browser may show the old owner's
   cached page once. Choose: a released name stays reserved for its last owner for a while;
   or accept it as written (EXC-25).
7. **What "Reset password" should remove** (SEC-009, Medium; ledger 8). Today a reset leaves
   SSH keys, machines and enrollment tokens an intruder may have added. Choose: remove recent
   ones, remove all, or list them for review. The fixer suggests listing them and always
   deleting unused enrollment tokens.
8. **Windows** (SEC-050, SEC-051; ledger 9e). Nothing in this audit ran on Windows. By
   reading, on a Windows machine shared with other users, another local user can intercept
   the CLI's requests to the agent, and a served folder can be made to serve files outside
   it. Choose: test and fix with your Windows machine, or say in the README that the agent on
   a shared Windows machine isn't supported.
9. **Limits per member** (SEC-080, SEC-081's rest, SEC-066's rest; ledger 9o, 9s). One member
   with several machines can take every public port; two stalled sign-in providers block a
   third; a machine's registrations have no rate. Each needs a new number from you.
10. **The release pipeline** (SEC-075; ledger 9n). The workflows trust tags that can move
    (actions, base images) and publish no SBOM, provenance or image signatures. Not changed
    by the audit: CI is yours.
11. **Three design choices** (ledger 9y, 9i, 9j): whether `magicpipes remove` should cut raw
    TCP connections a hostile server keeps open (SEC-090); an optional field so the agent can
    check which port the server's answer names (SEC-049); recovery when the registry's lock
    is poisoned by a panic (SEC-062; no input is known to cause one).
12. **Proposals from the comparison with other products** (`turns/T08/PARITY.md`; ledger 9v),
    none built: a second factor administrators can require; API tokens that can't create
    lasting credentials; a signed identity token for applications instead of a plain header;
    an export stream for the audit log; an IP allow-list for HTTP tunnels; a Public Suffix
    List entry for public deployments. And a `SECURITY.md`: a draft that needs your contact
    address and time frames is in `turns/T08/SECURITY-draft.md`.

**Sign or reject: the exceptions** (`EXCEPTIONS.md`; ledger 10)

EXC-01 to EXC-26, all `proposed`. Each says what isn't met, who is exposed to whom, what it does
not allow, which test holds that edge, and where the person taking the risk is told. Two notes:
EXC-11 (Windows) is proposed only with a text that says nothing there was tested. And for about
a dozen exceptions the README doesn't yet tell the person taking the risk (ledger 9aa): no
device posture check, the admin token takes no second factor, how wide an API token is, and
others.

## What was checked

| Turn | Workstream | What it established |
|---|---|---|
| T01 | Authorization and tenancy | 151 routes × 15 principals answer as the matrix says; five fixes |
| T02 | Tunnel-to-tunnel isolation | Routing, pooling, cookies and identity headers hold between tunnels; in a browser they didn't (SEC-012, SEC-013) |
| T03 | Identity, sessions, the management site | Sign-in, providers and sessions hold; the sign-in limiters didn't when full (fixed) |
| T04 | Ports, SSH, terminals, desktops | Each entry point reaches only its own kinds; revocation reaches open connections |
| T05 | The agent and its machine | A hostile server reaches only what the local user configured |
| T06 | Shared resources and failure | 19 seeded mutation tests over every parser; limiters, floods, panics under locks |
| T07 | Platform, configuration, supply chain | Outbound requests, mail, file modes, versions, the release pipeline (by reading) |
| T08 | Zero-trust parity and policy | 15 capabilities against three vendors: 5 hold, 7 gaps, 3 exceptions; ASVS chapters from the text |
| T09 | Regression | Every verified finding's test checked; every fix read together; both open High findings closed |
| T10 | Closure | The test suite made reliable; the last review's findings tested; this report |

Against: OWASP ASVS 5.0.0 at Level 2, the Top 10:2025, the API Security Top 10 2023, Proactive
Controls 2024, and NIST SP 800-207 for the comparison. `OWASP-COVERAGE.md` has a status and its
evidence for every row; `ISOLATION.md` for every isolation invariant. No row is unassessed and
no invariant is unknown.

The tests the audit added stay in the repository: `crates/magicpipes-cli/tests/trust.rs` and
`flood.rs` (128 tests, 17 of them ignored: Chrome tests, measurements, and records of what an open finding or an exception costs), the harness in `tests/common/` (a hostile agent, a hostile server, fake
identity providers, mail, Kubernetes and release servers), Chrome scripts, and unit tests beside
the code. They run in the ordinary `cargo test --workspace`.

## What was found

| Severity | Findings | Verified fixed | Fixed, not fully verified | Open or for you |
|---|---|---|---|---|
| High | 4 | 4 | 0 | 0 |
| Medium | 22 | 16 | 1 (SEC-082) | 5 (SEC-007, 009, 014, 050, 091) |
| Low | 48 | 41 | 0 | 7 (SEC-049 port, 055, 067, 075, 078, 080, 084) |
| Info | 19 | 17 | 1 (SEC-053) | 1 (SEC-090) |

The four High findings, in plain terms:

- **SEC-012**: whoever held a tunnel's name before could, through a script the old tunnel
  left in a visitor's browser, read the tunnel that took the name next. Fixed; verified in
  Chrome.
- **SEC-013**: a page on one tunnel could act on another private tunnel as its visitor. Fixed
  by the rule you chose.
- **SEC-064 and SEC-077**: one client with an ordinary internet connection could hold every
  connection place and make the server unreachable for everyone. Fixed in three steps over
  three turns (the first fix did not work, which the reviewer caught).

Others worth knowing: a dependency advisory failed the gate three times during the audit and
was fixed each time (SEC-001, SEC-047, SEC-086); one agent connection made the server hold 300
MiB where the documentation said 128 (SEC-082: now 105 to 155 MiB measured on macOS, about 184 documented); on a
Mac, a particular flood of stalled uploads and downloads took a machine's tunnels offline for
a second (SEC-088, fixed).

`LEDGER.md`'s Findings table has all 93, each with its file in `findings/`.

## What was changed in the product

About 180 local commits. Outside `docs/security/` and the tests:

- **Behaviour**: the items under "What you need to decide" 1 to 4.
- **Wire and storage**: one optional field in the agent-to-server protocol
  (`RegisterTunnel::cross_site`); two database migrations appended (18: GitHub rules bound to
  ids; 19: `tunnels.cross_site`); IPC version 13. Each has its compatibility test; no shipped
  format was edited.
- **Dependencies**: lock-file updates only, for published advisories (`lettre`, `url`,
  `curve25519-dalek`); `russh` as a dev-dependency of the CLI's tests (the server's own
  version); tokio's `test-util` feature for the core's tests. No new crate, license or source.
- **Documentation**: README, ARCHITECTURE.md, KUBERNETES.md, both example configurations and
  `skills/magicpipes/SKILL.md` follow the fixes.

## What is still open

| Finding | Severity | What it is | Why it is open |
|---|---|---|---|
| SEC-091 | Medium | Raw TCP ports share one connection pool | A new limit: yours (5) |
| SEC-007 | Medium | A name that was private can be taken as public | Your rule about names (6) |
| SEC-009 | Medium | A password reset leaves keys and machines | Your choice (7) |
| SEC-050, SEC-051 (Windows half) | Medium | Windows: other local users | No Windows machine (8) |
| SEC-014 | Medium | A tunnel's page can set cookies for every tunnel | EXC-13, to sign |
| SEC-082 | Medium | Memory one agent connection can hold | Fixed; the documented figure held on macOS, not measured on Linux |
| SEC-049 (port), SEC-055, SEC-062 (registry lock), SEC-067, SEC-075, SEC-078, SEC-080, SEC-081 (two providers), SEC-084, SEC-090 | Low, Info | See their files | Each is either under a proposed exception or one of decisions 9 to 11 |
| SEC-092 | Low | A refused sign-in still changed the account | Fixed and verified by the fixer's test and the reviewer; its original test can no longer set up its case and stays ignored: to rewrite |
| SEC-053 | Info | A terminal's program reading the agent's tokens from its parent | Fixed; its test needs Linux and was never run |

## What was not checked

- **Windows**: nothing ran there.
- **Browsers other than Chrome**: every browser result is Chrome's. Firefox no longer speaks
  the protocol the test scripts use, and porting them was not done; Safari was not tried.
- **Linux**: tests ran on macOS. The fixers measured performance on static Linux in a local
  VM for T08 and T09; SEC-082's memory figure and SEC-053's test were not run there.
- **Performance** (`needs-bench`; ledger 11): fixes from T02 to T07 were measured on macOS
  only. T08 on Linux: an upload test 12% and 20% slower in two runs, cause not found. T09 on
  Linux: 400 concurrent small requests 3% and 7% lower in two runs, unexplained. The
  shaped-link (`wan`) suite was never run, and T09 changed the session's socket handling.
  **Before a release, run `scripts/bench` on Linux against 0.2.0.**
- **Floods at real sizes**: connection limits were shown at test size (4 places), not 10,000.
- **Kubernetes**: the examples were read, not applied to a cluster.
- **The release pipeline**: read, not run.
- **Vendored browser code** (xterm.js, noVNC, IronRDP's web client): versions and sources
  checked, code not read.
- **The Lima VM** on this computer was started and stopped by the T08 and T09 fixers for the
  Linux measurements CLAUDE.md asks for. Nothing else on it was touched and nothing left this
  computer.

## Gates at the end

Run by the auditor on `bfe474e`, the last commit that changes the product, on macOS with Rust
1.99.1 and Chrome.

| Gate | Result |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `cargo deny check` | passes (advisories, bans, licenses, sources ok) |
| `cargo test --locked --workspace --no-fail-fast` | **passes in three of three full runs**: server unit 336 passed / 3 ignored, `trust` 110 / 17, `flood` 1, `e2e` 87 / 8, CLI unit 67, core 54 |
| `cargo test -p magicpipes-cli --test e2e browser_ -- --ignored` | 6 passed (Chrome) |
| `trust -- --ignored --test-threads 1` | 7 passed: five Chrome tests (SEC-012's three, the management host's, SEC-013's) and two measurements (SEC-082, both within the documented 184 MiB). 10 failed, as recorded, each the record of an open finding or of what an exception costs: SEC-007, SEC-009 (two), SEC-014, SEC-049's port, SEC-055, SEC-080, SEC-081's two providers, SEC-090, SEC-091 |
| `magicpipesd -- --ignored` | 3 failed, as recorded: SEC-062's registry lock, SEC-067, and SEC-092's original test (it fails at its setup, not at the finding) |

## Where things are

| File | What |
|---|---|
| `docs/security/LEDGER.md` | The audit's memory: every finding, lead and decision |
| `docs/security/findings/SEC-NNN-*.md` | One file per finding: what happens, how to see it, the fix, who verified it |
| `docs/security/EXCEPTIONS.md` | The 26 exceptions to sign |
| `docs/security/ISOLATION.md`, `OWASP-COVERAGE.md` | The invariants and the OWASP rows, each with its status and evidence |
| `docs/security/turns/TNN/` | Each turn's assignment, tests, fixes, review and verdict |
| `docs/security/turns/T08/PARITY.md`, `SECURITY-draft.md` | The comparison and the draft policy |
