# SEC-055 Four client addresses take an agent connection's data streams, and its other tunnels with them

- **Severity**: Low (availability of one agent's tunnels while the flood lasts; control traffic gets through)
- **Status**: excepted (EXC-18, proposed in T06): the numbers are documented and a share per tunnel is the owner's to choose
- **Found**: T06, by test (candidate T06-1; EXC-18's candidate from planning)
- **Breaks**: ISO-Q2, scenario S10 · ASVS 2.4.1, 15.2.2 · CWE-770
- **Attacker**: T1 Eve with four addresses (or one IPv6 /62), and a public tunnel whose application answers slowly or never; T3 Carol the same on a private tunnel she may use
- **Where**: `crates/magicpipes-core/src/mux.rs:65-71`: `MAX_DATA_STREAMS` 224 per connection, `MAX_DATA_STREAMS_PER_CLIENT` 64, and no share per tunnel

## What happens

With one agent connection, requests from four addresses were given 64, 64, 64 and 32 streams; a fifth address got none, and another visitor's request to a sibling tunnel on the same agent was answered 503. A ping and a registration still answered at once (`an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held` passes). With the default four connections it takes 14 addresses.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_flooded_tunnel_leaves -- --ignored
```

## What it should do

Either a tunnel can't take more than a share of its agent's data streams while a sibling waits (a design change with numbers of its own: the owner's), or the limit stays as documented under EXC-18. The test stays ignored as the record of what the exception costs.

## Fix

## Verification
