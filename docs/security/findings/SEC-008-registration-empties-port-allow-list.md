# SEC-008 A registration empties a public port's allow-list in place, opening the port to everyone

- **Severity**: Medium (the owner's own application answers the whole internet; needs a stolen
  agent token, or a re-registration that sends an empty list by mistake)
- **Status**: verified (T03); behaviour change for the owner
- **Found**: T01, by review (candidate T01-R-2); no test yet
- **Breaks**: ISO-C2 ("a reconnect can't change visibility, tags or checks": the allow-list is a
  port's equivalent), scenario S5, the edge of EXC-01 · ASVS V8, V2 (2.2.3) · CWE-285
- **Attacker**: T4: a copy of the agent token of a machine that has a public TCP or UDP port with
  `--allow-cidr`
- **Where**: `crates/magicpipes-server/src/control/registry.rs` `register`, existing-tunnel path
  (`row.allow = allow`, about `:226`); `crates/magicpipes-core/src/cidr.rs:71` (`allowed` treats an
  empty list as anyone)

## What happens

By the reviewer's reading (not yet run): `Register { id, visibility: None or Some(Public),
allow: [] }` for an existing port tunnel replaces the stored allow-list with the empty one, which
means "anyone". The server refuses exactly this for a new port ("this would open a port to the
whole internet ... use --allow-any") but not for an existing one. Unlike SEC-003 and SEC-007, the
traffic then reaches the owner's real application if her agent is the one serving (replicas, or
the thief's run ending before hers returns). Nothing is written to the audit log.

## How to see it

No test yet (T02 writes it). A unit test in `crates/magicpipes-server/src/control/tests.rs`:
register a public port with `allow: ["10.0.0.0/8"]`, register again `{ id, visibility: None,
allow: vec![] }`, and assert a refusal or an unchanged list in the published table. A trust test
with `hostile-agent` on `laptop-a`'s token and a client outside the list, as
`a_public_tunnel_admits_anyone_and_an_allow_list_still_applies` does.

## What it should do

A registration of an existing port never widens who may connect without saying so: an empty list
keeps the stored one (a reconnect), and opening the port to anyone takes the same explicit word
it takes for a new port. If that changes what `magicpipes add` over an existing port does, the
change is listed for the owner as SEC-003's was.

## Fix

`c0e7be3`: an empty list no longer replaces a stored one (kept on a reconnect, refused with a visibility). **Not enough**: the reviewer showed that `allow: ["0.0.0.0/0", "::/0"]` still replaces the stored list in place (`turns/T02/REVIEW.md`, T02-R-2).

T03: `941d265`: a public port's list is replaced only by one inside it (`cidr::narrows`); a wider one is kept as stored and audited `tunnel.allow_kept`; the CLI refuses a wider list with "remove it first". e2e `port_tunnels` changed.

## Verification

Not verified. The two tests pass but send only the empty list.

T03: T03: reviewer verified (`turns/T03/REVIEW.md`); the auditor reran the gates and this finding's test on `50b2ffd` (`turns/T03/VERDICT.md`).
