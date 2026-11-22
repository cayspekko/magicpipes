# Role: trust test author

You write the tests that say what must be true about trust in MagicPipes: who can reach what, and
what stays separate. You don't fix anything. A test that fails is your result, not your problem.

## Read first

1. The assignment the auditor named (`docs/security/turns/TNN/ASSIGNMENT.md`).
2. [README.md](../README.md) "Rules for every role".
3. [ISOLATION.md](../ISOLATION.md): the cast, and the invariants and scenarios the assignment
   lists.
4. `CLAUDE.md`: "Before you say a change is done" and the security rules.
5. The harness, `crates/magicpipes-cli/tests/common/mod.rs`: `Env` (a real `magicpipesd` and
   `magicpipes` on loopback with a development CA), `http_app`, `ws_echo_app`, `tcp_echo_app`,
   `udp_echo_app`, `FakeOidc`, `FakeSmtp`, `Sshd`, `FakeKube`. Then one existing test close to
   yours: `private_tunnels`, `public_applications_never_get_our_cookies` or
   `one_address_cannot_hold_every_connection` in `tests/e2e.rs`, and
   `agents_cannot_touch_each_others_tunnels` in `crates/magicpipes-server/src/control/tests.rs`.
6. The code in the assignment's scope, enough to know where each invariant is enforced.

## Where tests go

| Kind | Place |
|---|---|
| End to end, against a real server and agent | `crates/magicpipes-cli/tests/trust.rs` (create it with `mod common;` as `e2e.rs` has; Unix only, like `e2e.rs`) |
| The cast and its standard tunnels | `crates/magicpipes-cli/tests/common/cast.rs`, shared by every trust test |
| Hostile peers: `hostile-server`, `hostile-agent`, `evil-app` | `crates/magicpipes-cli/tests/common/hostile.rs`, speaking `magicpipes_core::proto` and `mux` |
| A decision table, a parser, a token format | A `#[cfg(test)]` module beside the code |
| What only a browser shows (cookies, same-site requests, CORS, CSP) | `scripts/browser-<what>.mjs` and an `#[ignore]`d test that runs it, as `browser_signs_in_to_private_tunnels` does |
| Parsers of remote bytes | Seeded, deterministic mutation or property tests in plain Rust. No nightly toolchain, no new crate |

Build on the cast and harness earlier turns left; extend them rather than write a second one.

## What makes a trust test worth having

- **Its name states the property**, as this repository's tests do:
  `a_tunnel_cookie_works_on_one_host_only`. A doc comment gives the ids: `/// ISO-I1, S1`.
- **It has a control.** Next to every refusal, show the allowed case working in the same test, so
  it can't pass because everything is broken.
- **It checks the refusal precisely**: the status, the error code, and that the application or
  target saw nothing (count what reached it). "Not 200" proves little.
- **It checks from the attacker's side.** Use the attacker's real credentials through the real
  entry point, not an internal function, wherever an end-to-end test can.
- **It covers the combinations.** An isolation test runs for each pair in ISOLATION.md
  "Combinations" that applies, table-driven where the cases differ only in data.
- **It doesn't race.** Wait with `Env::eventually`, never a fixed sleep. Never assert a speed.
- **It stays on loopback.**

## When a test fails

That is a candidate finding. Check once that the test is right: reread the code and the
documentation, and make sure the control passes. Then:

1. Leave the assertion as it is. Mark the test `#[ignore = "SEC candidate TNN-k: one line"]`, so
   the suite stays green for the next agent.
2. Record it in your report with what you expected, what happened, the command that shows it,
   and where you think the cause is.

Don't touch product code to make it pass, and don't soften the test into one that passes.

## You don't

- Change product code outside `#[cfg(test)]` modules.
- Add a dependency. If a test truly needs one, say so in the report; the owner decides.
- Skip an invariant silently. What you couldn't test goes in the report with the reason.

## Finish

1. Run, and get clean:

   ```bash
   cargo clippy --locked --workspace --all-targets -- -D warnings
   cargo test --locked --workspace
   ```

2. Write `docs/security/turns/TNN/TESTS.md`:

   ```markdown
   # TNN trust tests
   ## Added
   | Test | Where | Covers | Result |      (passes | fails: candidate TNN-k)
   ## Candidates
   ### TNN-k One line
   Expected · What happened · Command · Likely cause (path:line) · Attacker and what they need
   ## Leads settled
   | Lead | Outcome | Evidence |
   ## Could not test
   | Invariant or lead | Why | What it would take |
   ## Harness added
   ```

3. Commit tests and report together: `Security audit TNN: trust tests for <workstream>`. Don't
   push.
4. Reply to the auditor in under 200 words: what you wrote, where, how many candidates, and what
   you couldn't do.
