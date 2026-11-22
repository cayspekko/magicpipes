# SEC-003 A re-registration turns an existing private tunnel public

- **Severity**: Medium (a broken invariant; the complete attack needs a stolen agent token and
  exposes the thief's application, not the owner's, unless replicas are on)
- **Status**: verified (T01)
- **Found**: T01, by test (candidate T01-2)
- **Breaks**: ISO-C1 ("it can't reopen as public what the server holds private"), scenario S5
  ("widening who gets in") · ASVS V8 · CWE-285
- **Attacker**: T4: a copy of a machine's agent token, where the enrollment allows public tunnels
  (the default for members unless `members_can_publish` is off)
- **Where**: `crates/magicpipes-server/src/control/registry.rs:82` (`requested_access`) and `:196`
  (for an existing tunnel an explicit `visibility` replaces the stored one)

## What happens

A second run with Alice's agent token sends `Register { id: <wiki>, visibility: Some(Public) }`
for her existing private tunnel and gets it back public. While that run holds the machine,
`wiki.<base>` answers anyone, under a hostname Alice's colleagues trust as private. When Alice's
own agent returns it finds its private tunnel public and withdraws it, so her application is not
exposed but her tunnel is gone.

Not tested, and for the fixer and reviewer to settle: with replicas on, the thief's run serves
beside Alice's (`with_replicas_on_another_run_serves_beside_and_shows_in_the_run_count`). If it
turns the tunnel public while her run stays connected, her own application may answer anonymous
visitors until her agent registers again.

The real CLI uses the same message when its user runs `magicpipes add <port> --name wiki --public`
over a private tunnel, so the fix changes something a user can do today.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_machines_token_cannot_turn_a_private_tunnel_public -- --ignored
```

## What it should do

The server never changes a stored private tunnel to public on a registration. The registry
already refuses to change an existing tunnel's kind or hostname in place ("remove it first to
..."); visibility going from private to public can take the same route, so a tunnel an agent is
serving as private never becomes public under it. Public to private stays allowed in place. If
the fixer finds that this needs more than that (a wire change, a new capability, a change the
owner should choose), it is a proposal for the owner and the finding stays open.

## Fix

`d11badf`, `d759f32`: `register` refuses private to public for an existing tunnel with `public_not_allowed` ("remove it first") before anything is stored; public to private stays in place. README, `docs/USERS.md` and `skills/magicpipes/SKILL.md` updated; unit test `a_private_port_tunnel_has_no_port` and e2e `public_websockets_close_when_access_changes` changed to the new behaviour. **This changes what a user could do in 0.2.0 and is listed for the owner to confirm.** The same outcome by remove-then-add is SEC-007.

## Verification

Verified in T01 by the auditor on `90a456e`, 2026-11-21: the reviewer's verdict is in `turns/T01/REVIEW.md`; the auditor reran clippy, `cargo test --locked --workspace` (trust: 16 passed, 1 ignored), `cargo deny check` and the six ignored browser tests, all passing; this finding's test passes without its `#[ignore]`. Reviewer: verified, with a concern (SEC-007, SEC-008).
