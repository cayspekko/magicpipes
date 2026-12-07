# SEC-049 A hostile server chooses where the agent's `add` probe connects

- **Severity**: Low (a TCP connection, a TLS hello and, to an HTTPS host, one GET with the user's probe path, to any host and port the agent's machine reaches; no token is sent)
- **Status**: the port: fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), `5ec90c6`; the owner approved the optional field on 2026-12-03. The host is pinned (T06) and a base domain or hostname that reads as an IP address is refused (T07, verified)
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

### After the audit: the port (`5ec90c6`; reviewed after the audit, `turns/after-audit/REVIEW.md`)

The owner approved the optional field (ledger "Decided after the final report", 11). Protocol 14:

- The server says the port of its public addresses (`url_port`) in the enrollment answer
  (`EnrollResponse::public_port`) and on each connection (`X-MagicPipes-Public-Port`). Both are
  optional: an older agent ignores them, an older server sends neither
  (`old_peers_still_parse` covers both).
- The agent keeps the first value it is told in `config.json` (`public_port`): from `login`, or,
  for a machine enrolled earlier, from its first connection to a server that says it. It never
  replaces it from the wire; a different value later is logged as a warning.
- The check after `add` (`agent/ops.rs` `foreign_address`) refuses an answer whose address names
  any other port, as it refuses another host: `protocol`, nothing probed, the tunnel removed
  again if this `add` made it.
- A machine that has not been told (its server is older) takes the answer's port, as before.

`the_add_probe_connects_only_at_the_servers_own_port` passes without its `#[ignore]`. The test
is unchanged; the harness's `config.json` (`tests/common/hostile.rs`), which stands for a
machine enrolled while the server was honest, now has the `public_port` such an enrollment
leaves (443, where the harness's honest answers are).

**What this leaves**: a machine's very first value comes from the server, so a server that is
already hostile when a machine enrolls, or at an older machine's first connection after the
upgrade, chooses the port once. It can't change it afterwards. **What it costs**: after the
operator changes the server's public port, `add` for public tunnels fails on every machine
until `public_port` is cleared in its `config.json` (the message says how).

**Choices the decision did not settle** (the conservative one taken): both the enrollment answer
and the handshake carry the port, so machines already enrolled are covered without enrolling
again; the first value is kept and never replaced from the wire; a mismatch refuses the `add`
rather than skipping the check.

Tests: `trust` `the_add_probe_connects_only_at_the_servers_own_port` (un-ignored); `e2e`
`the_agent_keeps_the_servers_public_port_and_its_add_check_goes_to_no_other`; the agent's
`the_probe_goes_only_to_the_servers_own_port_once_told`; `proto` `old_peers_still_parse`.

After the audit: not verified. Nobody but the author has reviewed this change.
