# SEC-003 A re-registration turns an existing private tunnel public

- **Severity**: Medium (a broken invariant; the complete attack needs a stolen agent token and
  exposes the thief's application, not the owner's, unless replicas are on)
- **Status**: open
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

## Verification
