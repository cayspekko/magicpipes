# SEC-080 One member's machines can take every public port, tunnel name and new certificate of the day

- **Severity**: Low (what members share is limited per machine, and a member may have 25 machines)
- **Status**: fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`). The owner decided on 2026-12-03 to add a limit per member (ledger "Decided after the final report", 9); built on 2026-12-03, see "Fix"
- **Found**: T08, by test (candidate T08-2); the tunnels and certificates by reading
- **Breaks**: ISO-Q3 · ASVS 2.4.1 · CWE-770
- **Attacker**: a member allowed public tunnels who can enroll machines (a device login, or tokens an administrator gives)
- **Where**: `crates/magicpipes-server/src/control/registry.rs:383-389` (`room_for_a_port` counts the machine's ports only); `config.rs:711`, `:728`, `:820` (`max_ports_per_agent` 10, `max_tunnels_per_agent` 50, `max_new_certificates_per_day` 20, `max_agents_per_user` 25)

## What happens

With 3 ports per machine and a range of 8, one member's three machines took 7 ports and another member's next request was refused ("no free tcp port left"). At the defaults one member holds 250 ports, 1,250 tunnels, and 500 new certificate names a day against a certificate authority's weekly limit for the domain. Per machine, each limit holds (`one_machine_holds_at_most_its_share_of_ports_and_tunnels`, `one_machine_orders_at_most_its_share_of_new_certificates` pass).

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust one_member_cannot_take_every_public_port -- --ignored
```

## What it should do

A limit per member beside the limit per machine, for ports, tunnels and new certificate names; or the product as it is, said in the documentation (EXC-22).

## Fix

Fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), commit `d6cafc8`: a member's machines are counted together (`control/registry.rs` `limited_member`, `tunnels_of_member`, `room_for_a_port`), with three settings in `[users]`:

- `max_tunnels_per_user`: 100.
- `max_ports_per_user`: unset, a quarter of the `[ports]` range, or `max_ports_per_agent` if that is more (so a member can always fill one machine's share).
- `max_new_certificates_per_user_per_day`: 20 (with ACME). Counted per member in a list of its own, so removing a machine gives nothing back.

Past one, a new tunnel is refused with `limit_reached`; tunnels that exist stay, and registering one again is not refused. 0 turns a limit off. Administrators' machines aren't limited per member (as with `max_agents_per_user`), and a service agent has only the limits per agent. README, `docs/USERS.md`, ARCHITECTURE.md and both example configurations say so.

What it leaves: several members together can still take every port (four, at a quarter each), and the numbers are defaults the owner may want to change.

## Verification

Not reviewed by the audit's reviewer. By the fixer, 2026-12-03, macOS: `trust` `one_member_cannot_take_every_public_port_with_several_machines` passes without its `#[ignore]`, unchanged but for one added assertion (Mallory's machines hold 3 ports together); the new `one_members_machines_order_at_most_their_share_of_new_certificates` passes; `control/tests.rs` `a_members_tunnels_are_counted_across_their_machines` and `config` `limits_per_member_and_the_registration_rate_have_defaults` pass; the tests per machine (`one_machine_holds_at_most_its_share_of_ports_and_tunnels`, `one_machine_orders_at_most_its_share_of_new_certificates`) still pass.
