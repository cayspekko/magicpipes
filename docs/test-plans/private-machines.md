# Test plan: private SSH machines and desktops under the server's own domain

What changed (protocol 18, IPC 19): `magicpipes add <port> --ssh|--rdp|--vnc --private`, with no
`--hostname`, used to be refused as a usage error. It now makes a tunnel reached **only through
`magicpipes up`**: the server's SSH gateway, its browser terminal and its browser desktop answer
for it exactly as for a name nobody has. Nothing else about SSH and desktop tunnels changes: without
`--private` they are protected, as before, and at a private `--hostname` they are private, as
before.

This plan says what must hold, not how it is built. A case passes only if its "Expect" holds as
written; anything else is a finding to report, not something to adapt the test to.

## Words

- **Protected**: behind a sign-in. An SSH tunnel through the gateway (`ssh -J`) or the browser
  terminal (`/terminal/<name>` on the management host); a desktop through `/desktop/<name>`.
- **Private**: only through `magicpipes up` on the computer of someone the tunnel is shared with.
- **Shared with**: the person holds a tag of the tunnel that grants access (the owner through
  their personal tag).
- `visibility` in `--json` and the API is one of `public`, `protected`, `private`; a private one
  also has `"up_only": true` in `add --json` and in the API's tunnel JSON.

## Cases

Each case names the level it belongs at: **e2e** (a real server, agent and CLI on localhost, as
`crates/magicpipes-cli/tests/e2e.rs` does), or **unit** (next to the code).

### A. Making one

| ID | Level | Do | Expect |
|---|---|---|---|
| A1 | e2e | `add <port> --ssh --private --name box --json` on a machine owned by a user | exit 0; `visibility` is `private`, `up_only` is `true`, `kind` is `ssh`, `public_url` is `box.<base domain>:22` (not an `ssh -J` command) |
| A2 | e2e | the same with `--rdp --name pc` and `--vnc --name pi` | as A1, with `public_url` ending `:3389` and `:5900`, and no `/desktop/` address |
| A3 | e2e | `add <port> --ssh --private --tag <a tag the owner holds> --name box2 --json` | private as A1; `access`/`tags` list the tag |
| A4 | e2e | `list --json` and `GET /api/v1/tunnels` after A1 | the tunnel reads `private`; the API also says `up_only: true` |
| A5 | e2e | `add` without `--json` for A1 | exit 0; the text says it is private and reached while `magicpipes up` runs; it prints no `ssh -J` line |
| A6 | unit | parse `add 22 --ssh --private`, `--rdp`, `--vnc`, with and without `--tag`, with `--hostname` | no usage error; without `--hostname` the request asks for the "only through up" level, with `--hostname` it asks for plain private (the name does it) |
| A7 | unit | `add 22 --ssh --public` (and `--rdp`, `--vnc`) | still a usage error |
| A8 | e2e | a line `22 --ssh --name box --private` in `MAGICPIPES_TUNNELS` (declared tunnels) | the agent starts and makes the tunnel private; it does not stop over the line |
| A9 | e2e | on a server with no `[ssh]` gateway: `add <port> --ssh --json`, then `add <port> --ssh --private --name box --json` | the first fails with `ssh_disabled` (exit 6) and names `--private`; the second succeeds as in A1, since a private machine never passes through a gateway |

### B. Nothing but `up` reaches it

| ID | Level | Do | Expect |
|---|---|---|---|
| B1 | e2e | with the SSH gateway on, ask the gateway for its list (`ssh -p <gateway> <host>` with a key of the owner's account) | `box` is not listed; a protected SSH tunnel of the same owner is (the control) |
| B2 | e2e | `ssh -J <gateway> box` (or open a `direct-tcpip` channel to `box` through the gateway) as the owner | refused with the same answer as for a name that does not exist |
| B3 | e2e | signed in as the owner, `GET /terminal/box` on the management host, and the WebSocket `/terminal/box/ws` | the same status and body shape as `/terminal/no-such-name`; no WebSocket |
| B4 | e2e | signed in as the owner, `GET /desktop/pc` and `/desktop/pi` and their WebSockets | the same as `/desktop/no-such-name` |
| B5 | e2e | the tunnel's page on the management host (`/tunnels/<id>`) and the Tunnels and Apps lists | no "Open terminal" / "Open desktop" link for it; its address is shown as `box.<base>:22`; the level reads private |
| B6 | e2e | `magicpipes up --no-admin --json` as the owner (API token), then connect a TCP client to where `up` says `box` is | the bytes reach the machine's port (an echo app or an SSH banner comes back) |
| B7 | e2e | `magicpipes up` as a signed-in person it is **not** shared with | the tunnel is not in their list and cannot be reached |
| B8 | e2e | Apps (`GET /api/v1/apps` or the Apps page) as the owner | an entry for it with an address to copy and nothing to open in a browser |

### C. Levels never widen in place

| ID | Level | Do | Expect |
|---|---|---|---|
| C1 | e2e | after A1, `add <port> --ssh --protected --name box --json` | fails (non-zero exit); the message says to remove it first; the tunnel is still private (B1 and B3 still hold) |
| C2 | e2e | after A1, `add <port> --ssh --name box --tag <tag> --json` | succeeds; still `private`, `up_only: true`; the tag is added |
| C3 | e2e | after A1, `add <port> --ssh --name box --json` (nothing about the level) | succeeds; still private |
| C4 | e2e | `remove box`, then `add <port> --ssh --protected --name box --json` | succeeds as a protected tunnel (`ssh -J` address); the gateway lists it again |
| C5 | e2e | a protected SSH tunnel with a session open through the gateway (and, where a browser terminal can be opened in the test, one of those); then `add ... --private` over it | the command succeeds; the tunnel reads private; the open gateway session ends within a few seconds; a new one is refused as in B2 |
| C6 | e2e | a protected desktop with its browser WebSocket open; then `add ... --private` over it | the WebSocket is closed by the server; a new one is refused as in B4 |
| C7 | unit (server) | register a port tunnel (`tcp`, `udp`) asking for the "only through up" level | refused as an invalid request; a private port is reached so already |

### D. It stays so

| ID | Level | Do | Expect |
|---|---|---|---|
| D1 | e2e | after A1, `agent stop`, then any command that starts the agent again, then `list --json` | `box` is back, `private`; B1/B3 still hold |
| D2 | e2e | after A1, restart the server (same data directory), wait for the agent to reconnect | as D1 |
| D3 | unit (agent) | `~/.magicpipes/tunnels.json` written by 0.5.0 for a protected SSH tunnel and a protected desktop (no `up_only` field) | loads; both are still protected |
| D4 | unit (server) | a database from before this change, with protected SSH and desktop tunnels | they are still protected: in the gateway's table, with their browser pages |

### E. Old peers

| ID | Level | Do | Expect |
|---|---|---|---|
| E1 | unit/e2e | a new agent asks a server at protocol 17 for a private SSH machine | `server_outdated` (exit code 6) before anything is registered; the message names `--protected` and `--hostname` as ways out |
| E2 | unit (server) | an agent at protocol 17 registers an SSH tunnel asking for the "only through up" level, or re-registers one that is marked so | `agent_outdated`; the tunnel is not handed to it as a protected one |
| E3 | unit (core) | a register request and a tunnel answer with the level's word for `ssh`, `rdp`, `vnc` | parse; the words on the wire for the other levels are unchanged |
| E4 | e2e | a new CLI talking to an agent process still running from before (IPC 18), asking for a private SSH machine | `agent_outdated` with the advice to restart the agent, not a tunnel that reads protected |
| E5 | unit (server) | an SSH tunnel and a desktop at a private hostname (the way that existed before) | unchanged: private, answered to their agent as `private` (the word agents at 16 and 17 read) |

### F. Access rules are the same ones

| ID | Level | Do | Expect |
|---|---|---|---|
| F1 | e2e | remove the shared tag from a second person while they have a connection open through `up` | the connection ends; they can no longer reach it |
| F2 | e2e | `add ... --ssh --private --tag <a tag the owner does not hold>` | refused, as for any tunnel |
| F3 | e2e | another machine's agent tries to register or remove `box` | the same answers as for any other tunnel it doesn't manage, and nothing changes: registering by its id is `not_found`, removing by its id answers as for an id nobody has (and removes nothing), asking for its name is `name_taken`; `magicpipes remove box` there is `not_found` |

## Not covered here, and why

- A real `sshd` and OpenSSH client: only on Linux and macOS (the harness's `Sshd` needs
  `/usr/sbin/sshd`). On Windows, B1, B2 and C5 need a stand-in or are left out, and the test says so.
- A real RDP or VNC server: the cases above check who is admitted, not the desktop protocol.
- `magicpipes up` with names and usual ports needs administrator rights; the cases use `--no-admin`.

## How to run

```bash
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Report for each case: passed, failed (with the output), or not run (with the reason).
