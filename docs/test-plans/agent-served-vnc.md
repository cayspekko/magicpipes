# Test plan: a VNC desktop the agent serves (`add <port> --vnc --web`)

What is new: `magicpipes add 5900 --vnc --web` publishes a **website** (`"kind": "http"`) that
the machine's agent serves itself: a page with the noVNC client, and a WebSocket on which the
agent carries noVNC's bytes to the VNC server its user named. It is the same idea as
`add 22 --ssh --web` (see `agent-served-terminal.md`), for a desktop.

Because it is a website, it has a website's levels: **protected** unless `--private` (only
through `magicpipes up`); never public. Its tags say who may open it. The VNC server checks its
own password, if it has one; MagicPipes neither asks for it nor keeps it.

The noVNC files moved from the server's crate to `crates/magicpipes-core/assets/vnc/` so that
both the server's own desktop page (`/desktop/<name>` on the management host, for `--vnc` without
`--web`) and the agent can serve them. **That page must work exactly as before.**

`--rdp --web` is not offered and must be refused.

This plan says what must hold, not how it is built. A case passes only if its "Expect" holds as
written; anything else is a finding to report, not something to adapt the test to.

## Facts a test needs

- **The page** is at the tunnel's address. `GET /` is the page; its script is
  `/assets/vnc/<version>/page.mjs` (the version is 16 hex digits naming this build's files; read
  it from the page), which imports noVNC from `novnc/…` beside it; `/ws` is a WebSocket:
  one desktop. On it the agent first sends the VNC server's 12-byte greeting (`RFB 003.008\n`) as
  a binary message, then carries binary messages both ways unchanged.
- When a desktop can't open, the agent closes the WebSocket with code **4502** (the machine did
  not answer, or not as a VNC server) or **4429** (too many open). A request the server did not
  put a person's name on gets no WebSocket at all (HTTP 403).
- **Who is asking** reaches the agent as the request headers `X-MagicPipes-User` and
  `X-MagicPipes-User-Id`, which the server sets on every request to a protected or private website
  and removes from what clients send.
- A VNC server stand-in is a TCP listener that writes `RFB 003.008\n` and then does whatever the
  case needs; `crates/magicpipes-cli/tests/web_apps.rs` has one (`vnc_server`) that echoes, and one
  test (`the_agent_serves_a_vnc_desktop`) that is the pattern, not the coverage. Put the cases of
  this plan in a file of their own beside it, `crates/magicpipes-cli/tests/web_vnc.rs`, with the
  helpers they need. No real VNC server or browser is needed for these cases.

## Cases

Levels: **e2e** (a real server, agent and CLI on localhost), **unit** (next to the code).

### A. Publishing it

| ID | Level | Do | Expect |
|---|---|---|---|
| A1 | e2e | `add <vnc port> --vnc --web --name pi --json` | `status` ready, `kind` `http`, `public_url` an `https://pi.<base domain>` address, `visibility` `protected`; no `ssh_ca` and no `host_key`; `list --json` shows a target that says it is a desktop for that VNC server |
| A2 | unit/e2e | `--vnc --web --public`; `--rdp --web`; `--vnc --web --serve <dir>`; `--vnc --web --local-https` | each refused as a usage error (exit code 2) |
| A3 | e2e | `add <a port where something that isn't VNC answers> --vnc --web`; a port nothing listens on; a port that accepts and says nothing | `local_unreachable` each time, within about 15 seconds; no tunnel is left behind |
| A4 | e2e | `add … --vnc --web --private --name vault` | `visibility` `private`, `up_only` true; from outside there is no page at its address; through `magicpipes up --no-admin` the page opens and a desktop carries bytes |
| A5 | e2e | `--protected` over the private one | refused; it stays private |
| A6 | e2e | a public website named `site` exists; `add <vnc port> --vnc --web --name site` | not public afterwards, or refused; never a desktop page at a public address |
| A7 | e2e | stop the agent, start it again | the tunnel comes back, still protected; a desktop opens without another `add` |
| A8 | e2e | Apps (`GET /api/v1/apps` as someone it is shared with) | listed among desktops (category `desktop`); what it opens is its own address |
| A9 | e2e | a tunnel made by plain `--vnc` (no `--web`) on the same server | unchanged: `kind` `vnc`, `public_url` the server's `/desktop/<name>` page, which still loads its script and noVNC's files from the management host (`/assets/vnc/<version>/page.mjs`, `…/novnc/core/rfb.js`) with status 200, and still carries a desktop |

### B. Who gets a desktop

| ID | Level | Do | Expect |
|---|---|---|---|
| B1 | e2e | not signed in: `GET /`, a WebSocket to `/ws` | sent to sign in; no desktop; the VNC server sees no connection |
| B2 | e2e | signed in, holding none of the tunnel's tags | refused by the server; the VNC server sees no connection |
| B3 | e2e | signed in, shared with | the page loads; the WebSocket's first message is the greeting; the VNC server saw one connection |
| B4 | e2e | a WebSocket from a page of another origin, with a valid cookie | refused (403); the VNC server sees no connection |
| B5 | unit | the agent's page handler gets a `/ws` request with no identity headers, one of the two, or two values for one | no desktop each time (403) |
| B6 | e2e | the person's tag is removed while a desktop is open | it ends within a few seconds; they cannot open another |

### C. The desktop

| ID | Level | Do | Expect |
|---|---|---|---|
| C1 | e2e | send a few hundred kilobytes each way, the page's side in messages of up to 64 KiB (the largest taken; noVNC's are 10 KiB) | arrive whole and in order, also with a VNC server that answers in step (reads nothing while it has something to send) |
| C2 | e2e | the browser closes the socket | the agent closes its connection to the VNC server (the stand-in sees end of stream) |
| C3 | e2e | the VNC server closes | the WebSocket closes |
| C4 | e2e | the VNC server is gone when a desktop is opened; and one that accepts but never greets | the WebSocket closes with code 4502, the second within about 15 seconds |
| C5 | e2e | open 9 desktops as one person | 8 carry bytes; the 9th closes with 4429; after closing one, another opens. Terminal sessions (`--ssh --web`) of the same person on the same agent count toward the same 8 |
| C6 | e2e | `remove pi` while a desktop is open | it ends; the VNC server sees end of stream |
| C7 | unit | text messages, pings and empty binary messages from the browser | text is ignored, nothing is written to the VNC server for it, and the desktop stays open |

### D. The page and its files

| ID | Level | Do | Expect |
|---|---|---|---|
| D1 | e2e | `GET /` as someone it is shared with | 200, HTML, a Content-Security-Policy that allows scripts only from the page's own origin (no inline script in the page), not cacheable as a shared response |
| D2 | e2e | every path noVNC's `core/rfb.js` imports, followed recursively (relative `import … from "./x.js"` lines), starting from the page's script | each is 200 with a JavaScript content type: nothing the page needs is a 404 |
| D3 | e2e | paths that are not files of the page: `/assets/vnc/novnc/../../page.mjs`, `/assets/vnc/novnc/LICENSE.txt`, `/assets/vnc/`, `/etc/passwd`, a `POST` to `/` | 404 (405 for the POST); nothing outside the listed scripts is served |
| D4 | unit | the list of noVNC files compiled in | equals the `.js` files in `crates/magicpipes-core/assets/vnc/novnc/` exactly |
| D5 | e2e | `Accept-Encoding: gzip` on a script | a gzip response that decompresses to the same bytes as the plain one |

### E. Stored and wire formats

| ID | Level | Do | Expect |
|---|---|---|---|
| E1 | unit | `tunnels.json` with such a tunnel | loads as written; says it is a desktop for `vnc://host:port`; a re-add to the same machine is the same destination; the same port as a plain web app or as an SSH terminal page is not |
| E2 | unit | a new CLI sends the request to an agent still running from 0.5.0 | `agent_outdated`; the VNC port is not published as a plain web app |

## Not covered here, and why

- noVNC against a real VNC server, in a real browser (keyboard, clipboard, scaling): checked by
  hand; these cases check who is admitted and that bytes are carried.
- How the page looks (light and dark, 1180, 1024 and 320 px wide) is checked by eye.
- The agent's size and memory with noVNC compiled in are measured separately.

## How to run

```bash
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Report for each case: passed, failed (with the output), or not run (with the reason).
