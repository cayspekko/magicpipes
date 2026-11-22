# SEC-080 One member's machines can take every public port, tunnel name and new certificate of the day

- **Severity**: Low (what members share is limited per machine, and a member may have 25 machines)
- **Status**: listed for the owner: a limit per member is a new documented number. Named under EXC-22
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

## Verification
