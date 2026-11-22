# SEC-002 A refused request for a taken public port names the tunnel that holds it

- **Severity**: Medium (other tenants' names disclosed)
- **Status**: open
- **Found**: T01, by test (candidate T01-1)
- **Breaks**: ISO-C1, ISO-C6 · ASVS V8 (object-level authorization; refusals that tell) · CWE-203, CWE-209
- **Attacker**: T2 Mallory or T4: any agent token whose machine may ask for a port
- **Where**: `crates/magicpipes-server/src/control/registry.rs:338` (`claim_port` puts `t.row.name` in the message)

## What happens

Mallory's machine asks for a public TCP port that Alice's tunnel holds. The answer is
`port_unavailable` with the message `tcp port 29059 is used by tunnel 'alices-secret-db'`. Walking
the port range with `--remote-port` yields the name of every tunnel with a public port, and its
port. `CLAUDE.md`: "Refusals look like 'not found' so callers learn nothing about other agents'
tunnels."

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_taken_port_is_refused_without_naming_whose_it_is -- --ignored
```

## What it should do

Refuse with `port_unavailable` and a message that names the port only, unless the tunnel holding
it is the asker's own (then the name helps and tells nothing new). Check the same for UDP ports,
hostnames and any other "taken" refusal in `registry.rs` and `hostnames.rs`.

## Fix

## Verification
