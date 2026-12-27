# Test plan: a terminal the agent serves (`add <port> --ssh --web`)

What is new: `magicpipes add 22 --ssh --web` publishes a **website** (`"kind": "http"`) that the
machine's agent serves itself: a terminal page where someone the tunnel is shared with types an
account name and gets a shell on the machine's sshd. The agent logs in for them, with a key made
for that session and a five-minute certificate from **the agent's own certificate authority**
(`~/.magicpipes/ssh-user-ca`), naming the person by the address the server signed them in with.
The server holds no key the machine trusts.

Because it is a website, it has a website's levels: **protected** (a sign-in, from anywhere) unless
`--private` (only through `magicpipes up`); never public. Its tags say who may open it.

Nothing about `--ssh` without `--web` changes (the server's gateway and its own browser terminal).

This plan says what must hold, not how it is built. A case passes only if its "Expect" holds as
written; anything else is a finding to report, not something to adapt the test to.

## Words and facts a test needs

- **The page** is at the tunnel's address (`public_url`). `GET /` is the page, `/assets/…` its
  files, and `/ws` a WebSocket: one session. The first message on it is JSON
  `{"type":"hello","login":"<account>","cols":N,"rows":N}`. The agent answers with JSON text
  messages: `{"type":"ready",…}`, then terminal output as binary messages and keystrokes as binary
  messages from the browser; `{"type":"resize","cols":N,"rows":N}` resizes; the session ends with
  `{"type":"exit","code":N}`, `{"type":"ended","message":…}` or
  `{"type":"error","code":"<error code>","message":…}`.
- **Who is asking** reaches the agent from the server as two request headers, `X-MagicPipes-User`
  (the person's sign-in address) and `X-MagicPipes-User-Id`, which the server sets on every request
  to a protected or private website and removes from what clients send.
- **The trust line** an account's owner adds to `~/.ssh/authorized_keys` on the machine:
  `cert-authority,principals="<address>" <ssh_ca>`, where `ssh_ca` is in `add --json`.
- `add --json` also has `host_key` (the machine's host key, a `SHA256:…` fingerprint, kept with the
  tunnel) and, when a re-add found another one, `replaced_host_key`.
- **A stand-in for sshd** that runs on every system is in
  `crates/magicpipes-cli/tests/common/certsshd.rs` (`CertSshd`): it lets in what OpenSSH would with
  the `authorized_keys` lines a test gives it, records who logged in (`logins()`) and what it
  turned away (`refused()`), and can be started again on the same port with a new host key. Its
  shell answers `whoami`, `size` and `exit [n]`. A real `sshd` (`common::Sshd`, Linux and macOS
  only) is the stronger check where there is one.
- Two cases exist already in `crates/magicpipes-cli/tests/web_apps.rs`; they are the pattern, not
  the coverage. Add to that file.

## Cases

Levels: **e2e** (a real server, agent and CLI on localhost), **unit** (next to the code).

### A. Publishing it

| ID | Level | Do | Expect |
|---|---|---|---|
| A1 | e2e | `add <sshd port> --ssh --web --name box --json`, nothing else | `status` ready, `kind` `http`, `public_url` an `https://box.<base domain>` address, `visibility` `protected`, `ssh_ca` an `ssh-ed25519 …` public key, `host_key` the machine's; `list --json` shows the same tunnel with a target that says it is a terminal for that sshd |
| A2 | e2e | the same on a machine whose server-side default for new tunnels would be public | still protected: never public |
| A3 | unit/e2e | `--ssh --web --public`; `--web` alone; `--web` with `--tcp`, `--rdp`, `--vnc`, `--serve`, `--shell` | each refused as a usage error (exit code 2), before anything is published |
| A4 | e2e | `add <a port where something that isn't SSH listens> --ssh --web`; and a port nothing listens on | `local_unreachable` both times; no tunnel is left behind (`list`) |
| A5 | e2e | `add … --ssh --web --private --name vault` | `visibility` `private`, `up_only` true; from outside there is no page and no sign-in at its address (as for a name nobody has); through `magicpipes up` (use `--no-admin` and the address it prints) the page opens and a session works |
| A6 | e2e | `--protected` over the private one from A5 | refused; it stays private; `remove` then `add` protected works |
| A7 | e2e | a public website named `site` exists; `add <sshd port> --ssh --web --name site` (nothing else) | the tunnel is not public afterwards (protected), or the command is refused; in no case is a terminal page served at a public address |
| A8 | e2e | run A1's command twice | the same tunnel (`id`), the same `ssh_ca`; `replaced_host_key` absent |
| A9 | e2e | stop the agent, start it again | the tunnel comes back, still protected, the same `ssh_ca` (the authority is a file, not made anew), sessions work without another `add` |
| A10 | e2e | a server with no `[ssh]` gateway configured | A1 works there: this needs no gateway |
| A11 | e2e | Apps (`GET /api/v1/apps` as someone it is shared with, and the Apps page) | the terminal is listed among terminals (category `terminal`), and what it opens is its own address |

### B. Who gets a session

| ID | Level | Do | Expect |
|---|---|---|---|
| B1 | e2e | not signed in: `GET /`, and a WebSocket to `/ws` | sent to sign in; no session |
| B2 | e2e | signed in, holding none of the tunnel's tags | refused by the server like any protected website; the agent never sees a session |
| B3 | e2e | signed in, shared with; the account has no trust line | the page loads; the session ends with `error`, code `forbidden`, and a message containing the exact trust line for that person's address and this agent's `ssh_ca`; the stand-in recorded no login |
| B4 | e2e | after the account's owner adds that line | `ready`; `whoami` answers the account; the stand-in's login has exactly one principal, the person's address; the certificate is good for a few minutes at most (≤ 10), carries `permit-pty` and no other extension; its key id names the person's user id and the tunnel |
| B5 | e2e | the same person asks for another account (`root`) that has no line for them | `forbidden`; no login recorded |
| B6 | e2e | a second person, shared with, whose address is not in the line, asks for the first person's account | `forbidden`; adding their address to the line (comma-separated) lets them in, as themselves (their own principal) |
| B7 | e2e | `login` values that are not user names: empty, `doug;id`, `../x`, 33+ characters, with a space, with a newline | `error` with code `invalid_request` each time; nothing reaches the machine (no login and no refusal recorded by the stand-in) |
| B8 | e2e | a signed-in, shared-with person sends their own `X-MagicPipes-User: root@example.com` (and `-User-Id`) headers on the WebSocket request, once extra and once with underscores (`X_MagicPipes_User`) | the certificate still names their real address, never the one they sent |
| B9 | e2e | a WebSocket to `/ws` from a page of another origin (`Origin: https://evil.example`) with a valid cookie | refused (403); no session |
| B10 | unit | the agent's page handler gets a `/ws` request with no identity headers, with one of the two, with two values for one, with an address that has a quote, comma, space or no `@` | no session each time (403) |
| B11 | e2e | the first message is not a hello (binary data, a `resize`, garbage JSON), or nothing is sent for 10 seconds | the session ends with an `error`; nothing reaches the machine |
| B12 | e2e | ten logins that go well, one after the other; then six to an account that trusts nobody; then one more, and one that would go well | the ten open; the six are refused by the machine and say the line to add; the next two are told `rate_limited` and never reach the machine |

### C. The session

| ID | Level | Do | Expect |
|---|---|---|---|
| C1 | e2e | type, resize (`{"type":"resize",…}`), `size` | output comes back; the machine sees the new size |
| C2 | e2e | `exit 3` | `{"type":"exit","code":3}` and the socket closes |
| C3 | e2e | the browser just closes the socket | the machine's session ends (a new one can be opened; the per-person count goes back down) |
| C4 | e2e | open 9 sessions as one person | 8 are ready; the 9th ends with `error`, code `busy`; after closing one, another opens |
| C5 | e2e | the person's tag is removed (or their account disabled) while a session is open | the session ends within a few seconds; they cannot open another |
| C6 | e2e | `remove box` while a session is open; adding it again with other settings while one is open (the same `add` after the machine's host key changed); and adding it again for another port | the session ends the first two times; the third is refused (`name_conflict`: a tunnel isn't moved in place) and the session stays |
| C7 | e2e | the machine's sshd stops while a session is open | the session ends with a message; a new one says the machine did not answer |
| C8 | e2e | a large burst of output (a few megabytes) | arrives whole and in order |
| C9 | e2e | a paste of a few megabytes, in several large messages, into a shell that sends it all back | comes back whole and in order, and the session goes on (a loop that reads no output while it writes input stops for good) |

### D. The machine's host key

| ID | Level | Do | Expect |
|---|---|---|---|
| D1 | e2e | the sshd is replaced by one with another host key on the same port; open a session | `error`, code `forbidden`, message says the host key changed and to run the same `add` again; the new machine was offered no certificate (stand-in: no login, no refusal) |
| D2 | e2e | run the same `add` again | `host_key` is the new one, `replaced_host_key` the old one, same tunnel id; sessions work again |
| D3 | unit | a stored tunnel with no host key at all (hand-edited file) | sessions are refused, not opened to whatever answers |

### E. The authority

| ID | Level | Do | Expect |
|---|---|---|---|
| E1 | unit | first use | `~/.magicpipes/ssh-user-ca` is made, an OpenSSH private key, readable only by its owner (0600 on Unix); the second use reads the same key |
| E2 | unit/e2e | the file exists but is not a key | an error naming the file; it is **not** replaced; `add --ssh --web` fails without publishing |
| E3 | e2e | two machines' agents (two `HOME`s) each publish one | different `ssh_ca`: a line that trusts one agent lets nobody in through the other |
| E4 | e2e | nothing on the server (its API, its pages, its database) | holds the authority's private key or a certificate; the server's own `GET /api/v1/ssh-ca` key is a different one |

### F. Stored and wire formats

| ID | Level | Do | Expect |
|---|---|---|---|
| F1 | unit | `tunnels.json` with such a tunnel | loads as it was written, host key included; files without one (every older file) load as before |
| F2 | unit | a new CLI sends the request to an agent still running from 0.5.0 (IPC 18) | `agent_outdated` with the advice to restart the agent; in particular sshd's port is not published as a plain web app |
| F3 | e2e | `magicpipes list`, the management UI's Tunnels list and the tunnel's page (`status` names no tunnel) | name it as a terminal for that sshd (the Tunnels list's kind is "Terminal page (SSH)"); none of them, nor `status`, shows a key; none offers the server's own "Open terminal" for it (it is not an SSH tunnel to the server), and the tunnel's page doesn't offer `--public` |

## Not covered here, and why

- OpenSSH's own handling of the trust line needs a real `sshd` (Linux and macOS; `common::Sshd`).
  Where there is one, run B3, B4, B6 and D1 against it too: put the line in the test account's
  `authorized_keys`. On Windows the stand-in is all there is; say so in the report.
- How the page looks (light and dark, 1180, 1024 and 320 px wide) is checked by eye, not here.
- The agent's memory with and without this feature is measured separately.

## How to run

```bash
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Report for each case: passed, failed (with the output), or not run (with the reason).
