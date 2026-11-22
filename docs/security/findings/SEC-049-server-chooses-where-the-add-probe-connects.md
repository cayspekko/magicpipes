# SEC-049 A hostile server chooses where the agent's `add` probe connects

- **Severity**: Low (a TCP connection, a TLS hello and, to an HTTPS host, one GET with the user's probe path, to any host and port the agent's machine reaches; no token is sent)
- **Status**: open for the port only: the host is pinned (T06) and a base domain or hostname that reads as an IP address is refused (T07, verified). The port is still the server's choice until the agent learns the server's public port: an additive wire change, the owner's. `the_add_probe_connects_only_at_the_servers_own_port` stays ignored
- **Found**: T05, by the reviewer (candidate T05-R-2); the auditor read the path
- **Breaks**: ISO-A1 and `CLAUDE.md` "The server names a tunnel, never an address" · API Security API7, API10 · ASVS 13.2.4 · CWE-918
- **Attacker**: T5, a hostile or compromised server, when a user runs `magicpipes add` for a public HTTP tunnel
- **Where**: `crates/magicpipes-cli/src/agent/ops.rs:403` saves `TunnelInfo.public_url` as sent; `agent/probe.rs` `probe_once` parses it (`https::parse_server`) and connects there; `ops.rs:467` trusts a server-sent `authority_ca` for that connection

## What happens

After registering a tunnel the agent checks it from outside by requesting the tunnel's public address. That address comes from the server's answer and nothing ties it to the server or the name asked for, so a server can make the agent connect to `localhost:<port>` or any host on the agent's network; timing and errors tell it which ports are open.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_hostile_server_cannot_choose_where -- --ignored
```

Reproduced by the auditor on `dfd24f0`. As first written: No test yet. `HostileServer` answers `Register` with `public_url = https://localhost:<a bystander's port>`, and once with `authority_ca` set: the bystander must see no connection, and `add` must report `server_outdated` or a protocol error. Control: an honest answer is probed.

## What it should do

The agent probes only an address whose host is the hostname it was given under the server's base domain or a hostname it asked for itself, at the server's own port; anything else is refused before connecting.

## Fix

`7fd536d`: the `add` probe connects only to the hostname the agent was given under the server's base domain, or one it asked for.

## Verification

T06: reviewer: partly fixed (`turns/T06/REVIEW.md`). The test passes (it uses another host); nothing tests a foreign port.

T07: tests for the rest: `trust` `a_hostile_server_cannot_make_an_ip_address_the_tunnels_hostname` (the all-digit base domain; on T07's fix list) and `the_add_probe_connects_only_at_the_servers_own_port` (the port; stays ignored until the owner decides the wire change).

T07, `16cebef`: `login` and the `add` probe refuse a base domain or hostname that reads as an IP address. Reviewer verified; `trust` `a_hostile_server_cannot_make_an_ip_address_the_tunnels_hostname` passes on `c3310ae`.
