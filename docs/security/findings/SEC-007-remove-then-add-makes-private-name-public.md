# SEC-007 A machine's token still makes a private hostname public: remove, then add

- **Severity**: Medium (SEC-003's outcome by another path; needs a stolen agent token)
- **Status**: fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), `72b50e4`: a removed tunnel's name is held for whoever had it for 30 days, and one that was private comes back only as private (the owner's decision 6 of 2026-12-03). The audit half was fixed and verified in T02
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

### After the audit (`72b50e4`; reviewed after the audit, `turns/after-audit/REVIEW.md`)

The owner decided (ledger "Decided after the final report", 6): a released name is held for its
last owner for 30 days; an administrator can release it sooner; after that it is free.

- **The hold** (`control/held.rs`, `store/held.rs`, migration 20). Every way a tunnel goes (the
  agent's `Unregister`, an administrator's delete, a revoked machine, a removed hostname) first
  writes a row for its name and hostname, kept for `[agents] name_hold_days` (30). While it runs,
  a new tunnel takes the name or the hostname only for the same holder: the person who owned the
  machine (any of their machines), or the service agent itself. Anyone else gets `name_taken`,
  worded so that it says nothing of who had it.
- **A private name stays private.** The hold remembers that the tunnel was private, and then the
  name comes back only as private (`public_not_allowed`), from whichever machine. That is what
  closes this finding: the thief's `Unregister` then `Register { visibility: Public }` with the
  machine's own token is refused, and `a_private_name_stays_private_through_remove_and_add`
  passes without its `#[ignore]`. The thief can still add `wiki` again as private.
- **Release** is an administrator's (`DELETE /api/v1/held-names/{name}`; the page "Removed names"
  under Tunnels; audit `name.release`), never the machine's, since the machine's token is what
  may have been copied. `GET /api/v1/held-names` lists what is kept and for whom.
- **Bounded**: at most `[agents] max_held_names` (1000) holds per person or service agent. At the
  limit their new tunnels take only names they already hold (`limit_reached`); no hold is dropped
  to make room, since that would free a name early for whoever churns names. Ended holds are
  deleted hourly.

**What changes for people, for the owner to confirm**:

1. A member can no longer make a private tunnel public by removing it and adding it again. They
   publish under another name, or ask an administrator to release the name. SEC-003's refusal now
   says so. On a server whose only user is its administrator this is one click.
2. A name someone removed can't be taken by anyone else for 30 days, including a name of someone
   who has left (their account's holds stay) and of a revoked service agent (kept for nobody).
3. Machines that make up a new name for every tunnel (a preview per pull request, say) are refused
   a new name once 1,000 are kept for them; raise `max_held_names`, or set `name_hold_days = 0`
   for the old behaviour.

**Choices the decision did not settle** (the conservative one taken): "its last owner" is the
person, not the one machine; a private name comes back only as private even for its owner (the
test requires it, since the thief uses the owner's own token); only administrators release, not
the owner from their account; every kind of tunnel's name is held, not only HTTP ones; the limit
of 1,000 and refusing at it rather than dropping the oldest.

**Tests that had to change**, because each passed a removed name straight to someone else or
back to public. `an_agents_removals_and_new_tunnels_are_in_the_audit_log` took the thief's public
registration to succeed: it is refused now, so the test asserts that, and looks for the audit
entry of the private tunnel the thief can still make. In `trust`
`a_released_name_hands_its_next_holder_nothing`, `a_released_port_or_name_hands_its_next_holder_nothing`,
`a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next`,
`a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next` and the Chrome tests in which
`app` passes from one owner to another, an administrator releases the name first (the helper
`release_name`, which also asserts that the name was held). `e2e`
`public_websockets_close_when_access_changes` asserts that removing a private tunnel and adding
it as public is refused, then releases the name. What each of them checks about the next holder
is unchanged.

**The page, looked at in a browser** (saved with `MP_SAVE_PAGE` and served from localhost): with
no names and with 20 (people, a revoked machine, a revoked service agent, private and public, a
40-character name), light and dark, at 1180, 1024 and 320 px. The table is as wide as its box at
1180 (1030 of 1030 px) and 1024 (959 of 959); at 320 it scrolls inside its box (842 in 286) and
the page does not scroll sideways. Tab reaches each Release button with a visible outline; the
button is 28 px high and its confirmation names the tunnel and the effect.

Tests: `trust` `a_private_name_stays_private_through_remove_and_add` (un-ignored),
`a_removed_name_is_kept_for_whoever_had_it_until_an_administrator_releases_it`,
`a_held_private_name_comes_back_private_or_once_released_as_anything`; `control`
`a_removed_tunnels_name_is_kept_for_whoever_had_it`,
`names_kept_for_one_holder_have_a_limit_and_the_hold_can_be_turned_off`; `store`
`a_held_name_is_found_by_name_or_hostname_until_it_ends_and_stays_private`,
`a_database_from_before_held_names_gets_the_table_and_keeps_working` (migration 20 on an old
database, and the previous release's statements on the migrated one).

## Verification

T02: reviewer verified the audit half; `an_agents_removals_and_new_tunnels_are_in_the_audit_log` passes for the auditor on `eb5e46c`.

After the audit: not verified. Nobody but the author has reviewed the hold.
