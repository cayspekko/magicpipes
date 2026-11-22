# SEC-007 A machine's token still makes a private hostname public: remove, then add

- **Severity**: Medium (SEC-003's outcome by another path; needs a stolen agent token)
- **Status**: open: the audit half is fixed and verified (T02); whether a private name must stay private is the owner's decision
- **Found**: T01, by review (candidate T01-R-1); no test yet
- **Breaks**: ISO-C1, scenario S5 · ASVS V8 (8.4.1) · CWE-285
- **Attacker**: T4: a copy of a machine's agent token whose enrollment allows public tunnels
- **Where**: `crates/magicpipes-server/src/control/registry.rs` `unregister` (about `:465`) then
  the new-tunnel path of `register` (about `:262`); neither step is in the audit log

## What happens

SEC-003's fix refuses to change a private tunnel to public in place. The token's holder can still
send `Unregister { id }` for `wiki` and then `Register { name: "wiki", visibility: Public }`: the
name and `wiki.<base>` are free again, so a new public tunnel takes them. A hostname Alice's
colleagues trust as private answers anyone with the thief's content while the thief's run holds
the machine. The audit log records neither the removal nor the new tunnel.

An agent managing its own tunnels is the design (ISO-C1's first half), and the server can't tell
the thief's run from Alice's. So part of this is the owner's decision.

## How to see it

No test yet (T02 writes it): extend `a_machines_token_cannot_turn_a_private_tunnel_public` in
`crates/magicpipes-cli/tests/trust.rs`: after the refused change in place, the thief sends
`Unregister` for `wiki`'s id and `Register { name: "wiki", visibility: Public }`. Assert what the
audit log says about both steps, and whether `wiki.<base>` ever answers a client with no cookie.

## What it should do

At the least, the audit log names an agent's removal of a tunnel and the creation of a public
one, with the run's address, so the owner and administrators can see it happened. Whether a name
that was private must stay private for new registrations until its owner releases it (the T01
fixer's proposal 2) is a product decision: a proposal for the owner, and until then this finding
is fixed only as far as the audit entries, with the rest excepted or deferred by the owner.

## Fix

`bb58d20`: `tunnel.create`, `tunnel.change` and `tunnel.remove` audit entries with the agent, the tunnel and the address of the agent's connection. The name half is not fixed: `a_private_name_stays_private_through_remove_and_add` stays ignored.

## Verification

T02: reviewer verified the audit half; `an_agents_removals_and_new_tunnels_are_in_the_audit_log` passes for the auditor on `eb5e46c`.
