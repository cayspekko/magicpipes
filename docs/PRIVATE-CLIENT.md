# The private client: reaching private apps by name

**Status: revised 2026-12-15 around one design ("One design", "Three levels of access"), and all
eleven decisions are made. Nothing more is built until the owner says to start a phase. The trial
(15-0) is done and phase 15a is built, reviewed and checked on macOS and Linux, in six commits on
the branch `private-client`, not on `main` ("Phase 15a: built and checked"); "Where 15a departs from
it" says what of 15a stays and what changes.** Written 2026-12-14 from the owner's architecture
conversation of 2026-12-12 and a reading of the code at `cc0a390`. "The trial (15-0)" has what was
tried and what it changed; "Not yet proven" lists what is still an assumption.

## What it is

Today a person reaches a private TCP or UDP tunnel, or a desktop with a native client, by running
`magicpipes connect db --local 5432` and pointing their program at `127.0.0.1:5432`: one command,
one terminal and one port to remember per app.

The private client replaces that with one command for everything:

```text
$ magicpipes up
Connected to https://example.com as you. 4 apps:

  db.t.example.com:5432          TCP    Postgres
  nas.t.example.com:22           SSH
  office-pc.t.example.com:3389   RDP    offline
  dns.t.example.com:53           UDP

Press Ctrl+C to disconnect.

$ psql -h db.t.example.com            # in another terminal: no port to remember
$ ssh doug@nas.t.example.com
```

While it runs, each app the person may open has a name that resolves on this computer only, at the
app's usual port. It is not a VPN: no network is joined and no subnet is routed. A name leads to one
tunnel, the server checks the person for every connection as it does today, and the agent still
dials only what its own user configured.

It lives in the existing `magicpipes` binary. The desktop and phone apps the conversation describes
come later and are not designed here; this is the part they will sit on.

## One design

Added 2026-12-15. The owner tried 15a and asked: "is the design unify or bolted on? [...] where did
we deviate (bolt on) and how can we bring this to back to a clean well architected central design?"
Asked "Revise the plan around one design for you to review, before anything more is built?", the
owner answered "Yes, revise the plan". This section is that design; the sections after it are
changed to follow it, and what they say about mechanisms (addresses, ports, names, the helper)
stands as tried and built.

MagicPipes does two things on a person's computer, and they are two halves of one product:

| | Publishing this machine's apps | Reaching apps you may open |
|---|---|---|
| As whom | the enrolled machine (its agent token) | the signed-in person (a connect pass) |
| Start | `magicpipes add` | `magicpipes up` |
| Stop | `magicpipes remove` | `magicpipes down` |
| See | `magicpipes list` | `magicpipes list` |
| Kept in `~/.magicpipes` | `tunnels.json` | `connect.json`, `addresses.json` |
| Carries traffic | `agent/forward.rs` | the listener loop `connect` and `up` share |
| For both | `magicpipes status`, `agent start`, `stop` and `logs`, `--upgrade`: one background process | |

Four rules keep it one design. Each has a decision for the owner (7 to 9 below, all made).

1. **One list, the server's.** What a person may open, each app's title, kind and usual port, and
   the domain the names are under, come from the server's Apps list (`control.apps`), the same one
   the Apps page and `GET /api/v1/apps` show. The client never asks a person for something the
   server knows. A name on the command line only narrows the list.
2. **One background process, the agent.** It has the lifecycle already: one lock, started when a
   command needs it, its log, its IPC socket with the peer's uid checked, stopping, and handing over
   to a new binary on `--upgrade` without a gap. Reaching apps becomes a second role of that
   process, asked for over IPC as `add` and `remove` are. No second lock, state of its own beside
   it, or way of stopping. The desktop app, later, talks to this one socket.
3. **One way to reach an app.** `up` gives every app an address, and pages and messages give that
   address. `magicpipes connect` goes (decision 9): what it did, `up <name> --no-admin` does.
4. **One place in the pages.** The Apps page is where a person sees what they may open, so it is
   where a port app's address and the one command are.

### Where 15a departs from it

15a was built against the released server, which tells a pass holder a tunnel's kind and nothing
more, and before the two rules about the process and the pages were written down. Three seams:

| What 15a does | What it becomes | Phase |
|---|---|---|
| The person types what the server knows: `up db:5432 --domain t.example.com`. A made-up name fails only after signing in. | `magicpipes up`. The `:PORT` form goes before it ships; `--domain` stays only as a script's answer to the approval ("Security"). | 15c |
| `up` is a process of its own: `up.lock`, `down` stopping it by a signal to its pid, a state no other command shows. Phase 15c as first planned would have added `--detach` and a service to it: a second daemon beside the agent. | A role of the agent: `Up` and `Down` over IPC, a part of `list` and `status`. `up.lock` goes. | 15b |
| The server's pages, the sign-in approval page and `add`'s own output say `magicpipes connect <name>`; `list` and `status` know nothing of `up`. | One wording: the address, and `magicpipes up`. | 15c |

What stays as built is most of it: the address book, the hosts block, the redirect rules, the
helper and its conversation, the operating-system calls in `platform.rs`, the listener loop in
`connect.rs`, `admin_unavailable`, and their tests. What moves is the 618 lines of `up/mod.rs` that
tie them together, from a command into the agent. Nothing of 15a has been released or pushed, so
nothing has to be kept for compatibility.

## Three levels of access

Added 2026-12-15. The owner's words: "when I mean client only I mean access control 1) public (no
login required) 2) protected but behind a login (can add ssl and login to any hosted app) 3)
private (can only be reached via client) this should fit in our existing access control model
yeah?"

It fits. *Who* gets in doesn't change: one rule (a person who shares a tag with the tunnel whose
access is on) and one `authorize`. The level is *how* they get in, and the third is one more answer
to that. The code has two levels today (`Visibility`: `public`, `private`), and its `private`
already means two things:

| Kind | 1. **Public**: anyone with the address | 2. **Protected**: a browser, after signing in | 3. **Private**: only through the client |
|---|---|---|---|
| Website, shared folder, web terminal | `public` | `private` today | **new** |
| Desktop (RDP, VNC) | never | `private` today, in the browser | `private` today, with a native program; turning the browser off is **new** |
| SSH | never | the SSH gateway, by key | with 15c |
| TCP or UDP port | `public`, with an allow-list | not possible: a raw port can't show a sign-in page | `private` today: it has no public port |

So level 3 exists for ports and is new for websites. What it takes:

- **A third value of `Visibility`**, on the wire, in the database and in the pages. Additive, with
  the rules a private tunnel has today carried over: it never falls back to a more open level (the
  agent removes a tunnel the server didn't keep at the level asked for), a level that can't be
  read is refused, and a refusal looks like "not found". A server too old for it is reported as
  `server_outdated` before anything is registered.
- **A website through the client** (phase 15d). The address and the certificate stay the app's.
  While up, the name leads to the app's loopback address at port 443, and the agent carries the
  browser's connection, still encrypted, to the server inside a connection made with the pass, as
  it does for a port. The server hands that connection to the same HTTPS code a public one goes
  through, already knowing the person, so there is no sign-in page. From anywhere else the name
  answers "not found", signed in or not.
- **Words** (decision 11, made): public, protected, private. Today's `private` is level 2 for a
  website and level 3 for a port, so from 15d:

  | | Until 15d | From 15d |
  |---|---|---|
  | A private website, desktop or SSH tunnel that exists | "private" | "protected"; it works as before |
  | A private port that exists | "private" | "private"; it works as before |
  | `add 8080 --private` | behind a sign-in | **only through the client** |
  | `add 8080 --protected` | no such option | behind a sign-in |
  | `add 5432 --tcp --private` | only through the client | the same |
  | `add 5432 --tcp --protected` | no such option | refused, with the reason: a port can't ask for a sign-in |
  | `"visibility"` in `--json` and the API, for a website behind a sign-in | `"private"` | `"protected"` |

  No tunnel that exists changes how it is reached. One option and one value that scripts use
  change their meaning, on purpose; the README and ARCHITECTURE.md say so, and `add` says which
  level it made, as it does now.

  What keeps a level from being read two ways (for 15d's design to hold to): the words people
  read and type change, and what agents and servers send each other does not. A peer of any
  version reads a stored or sent level as it always has; the new level is a new value that an
  older peer doesn't know and is told about as `server_outdated` or `agent_outdated`. What is
  left is a person, not a program: on a machine still running an older `magicpipes`,
  `add 8080 --private` makes a protected website for someone who has learned the new words. The
  server's pages show every tunnel's level in the new words whatever made it, and the server can
  already ask its machines to upgrade.

Not designed yet, and for 15d's own design: the server's data path changes, so it is measured
("Performance rules"); what an older server makes of the new value after a roll-back (today an
unknown value is read as `private`, which for a website is level 2: behind a sign-in, but more
open than asked); and the rules a private website has for requests from other sites.

## What is already there

Most of it. `magicpipes connect` (`crates/magicpipes-cli/src/connect.rs`, `data/connect.rs` on the
server, "`magicpipes connect`" in ARCHITECTURE.md) already does the hard half:

| Needed | Today |
|---|---|
| Signing in as a person, on a computer that was never enrolled | The connect pass: approved in a browser on any device, kept in `connect.json` (0600); or traded for an API token |
| A connection to one tunnel, as that person | `GET /api/v1/connect/<name>` upgraded to `magicpipes-connect/1`: raw bytes for TCP, the agent's framing for UDP |
| The server checks the person for every connection | `authorize(user, Connect, tunnel)` against the published table, no database; refusals are "not found" |
| Ending access at once | Every publish re-checks open connections: a tag taken away, signing out everywhere, a disabled user, the tunnel going; a connection also ends with its pass (SEC-032) |
| Limits | 64 connections and UDP flows per person, shared `[ports] max_connections`, agent streams through `open_data` |
| An audit trail | `connect.approve`, `connect.deny`, `tunnel.connect` |
| The list of what a person may open | `control.apps`: the Apps page for a browser session, `GET /api/v1/apps` for an API token |

So the server's data path, the agent and the wire protocol between them need **no change**. What is
missing is on the person's computer, plus one small list on the server:

1. All apps at once, not one per command.
2. A name and the usual port for each, so programs need no `--local` port.
3. The list of apps for someone holding a connect pass (`/api/v1/apps` doesn't take one).
4. SSH tunnels, which `connect` can't reach today: they are only in the SSH gateway's table.
5. Running in the background, with `down` and `status`.

## How it works

```text
psql -h db.t.example.com
  │  1. the name resolves on this computer to the app's own loopback address, 127.77.0.12
  ▼
127.77.0.12:5432   a listener held by `magicpipes up`, running as the person
  │  2. one HTTPS connection to the management host per local connection,
  │     upgraded with the person's connect pass   (exactly what `connect` does now)
  ▼
magicpipesd        checks the pass and authorize(user, Connect, tunnel), opens ServerOpen::Data
  ▼
agent              dials the target its own user configured
```

### An address per app, on loopback

Each app gets one address from `127.77.0.0/16` and keeps it between runs (a small file in
`~/.magicpipes`), so `known_hosts` entries and saved connections keep working. The client listens on
that address at the app's port. Nothing leaves the machine before the client has it, and no other
computer on the network can use the person's access.

This needs no virtual network adapter, no driver and no TCP/IP stack in the client: the operating
system delivers ordinary connections to ordinary listeners. The conversation's other design (a TUN
adapter, synthetic addresses in `198.18.0.0/15`, `tun2proxy` or `smoltcp` turning packets back into
connections) is what phones require, because there the system hands an app packets and nothing else.
On a desktop it would add a packet parser fed by every program on the machine and a per-platform
driver, for the same result. The loopback design is chosen for the desktop CLI and the TUN design
is left for the phone apps; both end in the same `open(name)` call, so the code below that line is
shared.

What loopback can't do: containers and virtual machines on the same computer don't share its
loopback, so they can't use the names. And `::1` is the only IPv6 loopback address, so names are
IPv4 only.

### The port

The usual one, so that defaults work: 22 for SSH, 3389 for RDP, 5900 for VNC, and for a TCP or UDP
tunnel the port its agent forwards to (5432 for `add 5432 --tcp`). The server tells the client the
port number in the app list. That is new information for people who may connect to the tunnel: the
port, never the host. A tunnel to a Unix socket has no port of its own; the client gives it a stable
one above 1024 and `magicpipes list` shows it.

### The name

A marked block in the system's hosts file, rewritten when the list of apps changes and removed on
`down`:

```text
# magicpipes: begin (https://example.com) - managed by `magicpipes up`, removed by `magicpipes down`
127.77.0.12  db.t.example.com
127.77.0.13  nas.t.example.com
# magicpipes: end
```

It is the one mechanism that works the same on macOS, Linux and Windows, needs no DNS server in the
client, and can only ever affect the exact names listed. Its limits: programs that ask a DNS server
directly (`dig`, `nslookup`) don't see it, and it is a file other software also edits, so the block
is replaced atomically and everything outside the markers is left byte for byte.

A resolver of our own with a per-name rule in the system's DNS settings (`/etc/resolver` on macOS,
systemd-resolved on Linux, NRPT on Windows) is the alternative. It is more code, differs on every
system, and on Windows must hold port 53. The phone apps will need it, so it is a later phase
(15g), built on the wire-format half of the server's existing responder (`certs/dns.rs`, moved to
`magicpipes-core`) and no new crate. Decision 3 below.

### Administrator rights, in one small helper

Three things need them, and nothing else does:

| | macOS | Linux | Windows |
|---|---|---|---|
| Using `127.77.0.12` at all | yes (`ifconfig lo0 alias`) | no | no (believed) |
| Listening on a port below 1024 | yes | yes | no |
| Writing the hosts file | yes | yes | yes |

The macOS and Linux columns were tried ("The trial (15-0)"); the Windows column is from
documentation and is in "Not yet proven". The trial changed one thing here: on Linux a program that
listens on a port on every address, such as the machine's own sshd, holds that port on the app
addresses too, so there the helper installs redirect rules instead of opening low ports.

The client itself never runs as an administrator. It signs in, talks to the server, holds the pass
and carries the traffic as the person. `magicpipes up` starts a **helper**: the same binary in a
hidden mode, through `sudo` (the password prompt is sudo's own), with one end of a socket pair as
its only way to be told anything. The helper:

- adds and removes loopback addresses, **only inside `127.77.0.0/16`**;
- on macOS, opens listening sockets on those addresses and hands them to the client over the
  socket pair (`SCM_RIGHTS`; the client can't open low ports itself); on Linux, keeps one nftables
  table of its own that leads each app's port to the listener the client holds above port 1024;
- rewrites the marked block in the hosts file, **only with names under the domain the person
  approved** (below), each checked as a hostname;
- undoes all of it when told to, and also when the socket closes, so a crashed client leaves
  nothing behind. Whatever a killed helper leaves, the next `up` or `down` clears: the block is
  marked, and the addresses are a fixed range.

It never opens a network connection, never reads the pass and never sees anything the server sent
except names and port numbers the client has already validated, which it validates again. On
Windows it is started through the system's elevation prompt and only writes the hosts file (15f).

Asking for a password on every `up` is the first version. The lasting form is an installed system
service that holds the same narrow helper, which the desktop app needs anyway (15e).

**Who starts it, and who talks to it** (revised 2026-12-15). The command starts the helper, because
the password prompt needs its terminal. The agent is the one that talks to it, because the agent
holds the listeners. So the command passes its end of the socket pair to the agent over the IPC
socket (`SCM_RIGHTS` again), and the agent checks it is a socket and that a helper answers before
using it. A helper started this way lives as long as the terminal it was started from, so `up`
stays in that terminal; the installed service is what lets it carry on without one.

**Without administrator rights** (`magicpipes up --no-admin`, containers, CI, the tests): every app
on its own port above 1024, on its loopback address where the system allows that and on `127.0.0.1`
otherwise, and no names. The list says where each one is.

## Commands

Four verbs, two for each half (decision 9): `add` and `remove`, `up` and `down`. `list` and `status`
show both halves. No `apps` command is added and `connect` goes.

```text
magicpipes up [NAME…]     reach your apps: sign in if needed, then an address for every app you may
                          open, or only those named. Stays until Ctrl+C; --detach leaves it running.
magicpipes down           stop reaching them: the names, addresses and listeners go.
magicpipes list           what this machine publishes, as today, and what you may open: where each
                          one is while up, and that `magicpipes up` reaches them when not.
magicpipes status         one answer for both halves: this machine's connection and tunnels, and
                          whether you are up, as whom and until when.
```

What `magicpipes up` does, in order:

1. It makes sure the agent is running, as `add` does. On a computer that was never enrolled the
   agent starts with nothing to publish, and leaves again after `down`.
2. It signs in if there is no pass that still holds: the page to approve, in its own terminal and
   browser, as `connect` does today. The pass is kept in `connect.json` as now.
3. It gets administrator rights: nothing to do where the helper is an installed service (15e);
   otherwise it starts the helper through `sudo` and hands it to the agent ("Administrator rights").
   With `--no-admin` there is none.
4. It asks the agent to go up. The agent fetches the list, sets up addresses, names and listeners,
   answers with the list, and keeps it current.
5. It stays, showing what changes, until Ctrl+C, which asks the agent to go down. If the command
   dies, the agent sees its IPC connection close and goes down too. `--detach` returns after step 4
   and leaves the agent up; it needs administrator rights that outlive a terminal, so it works with
   the installed service or `--no-admin`, and otherwise says which of the two to use.

`up` takes `connect`'s options (`--server`, `--ca-cert`, `--no-browser`, `--api-token`,
`--api-token-file`, `--json`, `--quiet`) plus `--detach`, `--no-admin`, `--no-names` and `--domain`
(a script's answer to the domain approval). `--json` prints one line with every app's name, kind,
address, port and state, then keeps running; `list --json` gains the same entries under a key of
their own, beside `tunnels`.

Over IPC these are two new requests, `Up` and `Down`, and a part added to the answers of `List`
and `Status`. A running agent older than the command doesn't know them; the command says so
(`agent_outdated`) with the way to restart it, and does nothing else. They are also the whole
interface the desktop app will need.

**`magicpipes connect` goes**, in the release that brings `up` (15c), once `up` does all it did:

| `connect` was for | With `up` |
|---|---|
| One app, without administrator rights | `magicpipes up db --no-admin`: the app on a port of its own, which stays the same between runs and is in the `--json` line |
| A script or a container | the same, with `--api-token-file` and `--detach` |
| Windows | `up --no-admin` works there from 15c: plain listeners need nothing Windows-specific. Names and usual ports on Windows are 15f |
| A server too old to list apps | nothing: `up` needs a server that can. Released 0.3.0 clients keep working against new servers, since the server's side of `connect` is what `up` uses |

Typing `magicpipes connect` afterwards prints one line saying to use `magicpipes up <name>`, for a
release, then it is gone. `"public_url": "magicpipes connect db"` in `add --json` and `list --json`
names a command that no longer exists, so its value changes to the app's address. It is a change to
a stable field, made on purpose and said in the README and ARCHITECTURE.md.

New fields and error codes are added to the README and `skills/magicpipes/SKILL.md`; nothing
existing is renamed or given another meaning.

## What changes on the server

One list that answers one more kind of caller, one widened lookup, and the wording of a few pages.
No migration, no agent change, nothing new between agent and server.

1. **The Apps list answers a pass.** `GET /api/v1/apps` takes a connect pass as well as a session
   or an API token. The pass is checked as a connection's is (its signature and host, its end,
   signing out everywhere since, the person still active), and the answer is the same
   `control.apps` the Apps page shows: no second list and no second shape. It gains, for everyone
   who reads it:

   ```json
   { "domain": "t.example.com",
     "apps": [ { "name": "db", "title": "Postgres", "kind": "tcp",
                 "port": 5432, "reach": true, "…": "as today" } ] }
   ```

   `port` is the usual one: 22, 3389 or 5900 by kind, and for a TCP or UDP tunnel the port of its
   target, which the list already reads to choose the database icon (`target_port`); absent for a
   Unix socket. `reach` says the client can carry it: TCP, UDP, RDP and VNC, and SSH with item 3.
   A web app has `reach: false` and keeps its `url`. The client uses at most 256 entries, reads the
   answer with a size limit, and asks again every 30 seconds and when a connection is refused as
   "not found".

   The first plan built a separate list from the published table, to be sure it matched what a
   connection is given. One list is simpler to keep true; the match is a test instead ("Phases").
   The list is read on the control threads, as the Apps page reads it, and never on the data path.
2. **SSH tunnels through `connect`.** `connect_find` also looks in the SSH table. The check is the
   same `authorize(user, Connect, tunnel)` the SSH gateway makes; the difference is that a pass
   proves who the person is where the gateway takes an SSH key. Either way the person then logs in
   to sshd itself, and the server still sees only ciphertext. Decision 5 below.
3. **One wording.** Where a page or a message tells a person how to reach a port app, it gives the
   address and the one command:

   | Where | Today | Becomes |
   |---|---|---|
   | Apps page, a TCP or UDP app | the command `magicpipes connect db` to copy | `db.t.example.com:5432` to copy, and under it "while `magicpipes up` runs on your computer" |
   | A tunnel's page, RDP and VNC | "Remote Desktop clients: `magicpipes connect office-pc`" | the address, with `magicpipes up` |
   | The page that approves a sign-in (`/cli`) | names `magicpipes connect` | names MagicPipes on that computer, whichever command asked |
   | `add --tcp --private`, as text | `magicpipes connect db` | the address and `magicpipes up` |
   | `add --json`, `list --json` | `"public_url": "magicpipes connect db"` | the address ("Commands") |

   These are pages, so "UI rules" in CLAUDE.md apply in full, and the approval page is part of
   sign-in, so the browser sign-in test runs too.

**Older servers.** The released 0.3.0 doesn't answer a pass on the Apps list. Against it `magicpipes
up` says the server is too old to list your apps (`server_outdated`). A protocol version says a
server can; how the client reads a server's version outside an agent's session is settled in the
phase ("Not yet proven").

## Security

Written as the audit would read it. The client treats the server as hostile; the helper treats the
client as hostile.

- **A server can't take over other names.** The list comes from the server, so a hostile or
  compromised one could try to make `accounts.example.org` resolve to a loopback address. The
  client accepts a name only if it is a valid tunnel label directly under the server's domain; the
  first `up` shows that domain and asks ("Names under t.example.com will lead to this server's apps
  on this computer. Continue?", or `--domain` for scripts), and the answer is kept per server. A
  server that later states another domain is refused until the person approves again. The helper
  is given the approved domain when it starts and checks every name itself.
- **A server can't choose an address.** Addresses come from the client's own range. The port is
  the server's to state, but only on the address that belongs to that one app, never on
  `127.0.0.1`.
- **Only the helper is privileged**, and its whole vocabulary is the four actions above with fixed
  paths and a fixed range. In the installed-service form it takes commands from local users, so the
  domains it will write are fixed by an administrator when it is installed.
- **Nothing falls back to public.** The client only maps names of tunnels in the connect list. A
  tunnel that leaves the list loses its listener and its name at the next refresh; the server has
  already ended its connections.
- **Access ends as it does today**, on the server, for every reason it does today. The client adds
  nothing to trust here: a pass is the only credential it holds.
- **A pass reads one more thing.** Until now a pass could only open connections. It can now also
  read the person's own Apps list: the titles, descriptions, addresses and owners' email addresses
  of what they may open, which their browser session already shows them. Someone who steals a pass
  learns that list as well as being able to connect. Accepted with decision 8.
- **One process holds two credentials.** The agent already holds the machine's token; while up it
  also holds the person's pass. Both belong to the same account on the computer and both files are
  0600, so no boundary moves. The two roles share the TLS client and nothing else: reaching apps
  has its own limit of 64 open connections, and its failing ends `up`, never the machine's tunnels.
- **IPC carries two more requests**, over the socket that is already 0600 with the peer's uid
  checked. A helper's socket handed over it is checked to be a socket, and the helper is asked who
  it is, before anything is sent to it.
- **The pass is still the session.** It lasts `session_max_age_secs` when approved in a browser.
  When it ends, listeners stay and connections are refused with one line saying to sign in again;
  a foreground `up` offers the sign-in page. No longer-lived credential is added.
- **Text from the server** (titles, names, errors) goes to the terminal only through `shown()`
  (SEC-041).
- **Bounds:** 256 apps; 64 open connections and UDP flows, as now, shared by all apps; the list
  answer's size; the hosts block's size; one refresh at a time, no more often than every 10 s.
- **The binary sudo runs** is the one the person ran. If that file is writable by the person, any
  program running as them could replace it before the next password prompt. That is true of any
  `sudo` of a file in a home directory; the installed service copies the helper somewhere only
  administrators can write.

Three limits to state in the README rather than fix:

- **A port an app doesn't use.** On macOS it answers with this computer's own programs that
  listen on every address ("The trial (15-0)").

- **Other accounts on the same computer.** A loopback listener is reachable by every local user,
  who would connect as the person who ran `up`. `magicpipes connect` and `ssh -L` are the same. The
  client is for a personal computer, not a shared server.
- **When disconnected, a name means what it meant before.** `db.t.example.com` then resolves on
  the internet to the server, like every name under its domain, so a program reaches whatever the
  server's own host has on that port, usually nothing. Chosen with decision 1.

## Performance

The connection path is `connect`'s, unchanged: one TLS connection per local connection,
`copy_bidirectional_with_sizes` with `COPY_BUFFER`, `set_nodelay`. ARCHITECTURE.md has its measured
cost (new connections 6,750 a second against 23,000 for a public port on static Linux; throughput
about equal) and why a connection each was chosen over one shared session.

- `scripts/bench --suite connect` before and after, alternating builds, to show `up` costs what
  `connect` does.
- New to measure: the client's memory with 0, 50 and 250 apps listed and idle, and after load.
- **The agent stays small** ("Performance rules"). With `up` never asked for, the agent must hold
  what it holds today: nothing for this role is allocated before the first `Up`. Measured on static
  Linux and macOS, alternating builds: idle; up with 0, 50 and 250 apps; after load through them;
  and after `down`, when it must be back where it started.
- Reached apps' traffic shares the agent's threads with the machine's published tunnels. Measured:
  small-request latency on a published tunnel during a download through `up`, and the reverse.
- Phase 15h asks the question the conversation raises, with numbers: whether an always-on client
  should hold one multiplexed session (yamux, later QUIC) instead of a connection each. It trades
  the TLS handshake per connection for one shared queue. Nothing is changed without the
  measurement.

## Decisions for the owner

Each with what I'd choose and why. **All eleven are decided: the first six on 2026-12-14, and 7 to
11, added with the revision, on 2026-12-15.** The first in the owner's words below. For decisions 2
to 6 the owner was asked "Take my recommendation on the other five decisions and start with the
throwaway trial?" and answered "Yes, start the trial", so each stands as recommended.

1. **Which names?**
   **(a) The address the app already has**, `db.t.example.com`. One name everywhere: the Apps
   page, `connect`, the conversation's own example. Private web apps through the client, later, need
   this name anyway for their certificates. The cost: with the client off, the name resolves on the
   internet to your server (the wildcard record), so a program tries your server's own port 5432 or
   22 instead of failing to find the name. Usually that port is closed.
   **(b) A private-only ending**, such as `db.t.example.com.internal`. It never resolves without
   the client, so nothing can go to the wrong place. The cost: a second name for every app.
   *Recommended: (a)*, with the off-state said plainly in the README.
   **Decided 2026-12-14: (a).** The owner's words: "Same address as today". So the README says
   what a name does with the client off, the domain approval in "Security" is what keeps a server
   from taking other names, and nothing in the client depends on a private-only ending.
2. **Command names.** `magicpipes up`, `down` and `apps`, or grouped as `magicpipes access up` and
   so on. *Recommended: `up`, `down`, `apps`*; they are what people type every day. (`apps` was
   dropped again with decision 9.)
3. **Names by hosts file first, a resolver later** (15g), or a resolver from the start.
   *Recommended: hosts file first.* It is the same on all three systems and a tenth of the code.
4. **A password on every `up` first, an installed service after** (15e), or the service first.
   *Recommended: password first.* It ships sooner and leaves nothing installed.
5. **SSH tunnels through the client**, admitted by the pass instead of an SSH key registered with
   the gateway. *Recommended: yes.* The access rule is the same one, and sshd still asks for its own
   login.
6. **macOS and Linux first, Windows after.** Windows needs your test machine and you to type its
   credentials. *Recommended: yes.*
7. **One background process, or two?**
   **(a) The agent does both**: it publishes this machine's apps and reaches the ones you may open.
   One thing to start, stop, upgrade and ask for status, and one socket for the desktop app.
   The cost: the agent has to stay small, so its memory is measured before and after, and its code
   for reaching apps must not be able to take the machine's tunnels down with it.
   **(b) `up` stays a process of its own**, as 15a built it, and gets its own background mode.
   Nothing to move now. The cost: two background programs with two ways of starting, stopping and
   upgrading, and `--upgrade` would leave a running `up` on the old binary.
   *Recommended: (a).*
   **Decided 2026-12-15: (a).** The owner's words: "what I was thinking is the 'agent' running in
   the background can act as either the tunnel provider and the client vpn connection, so theeres
   the daemon and the control the daemon runs as long as it provides tunnels, but can also be used
   as a vpn client to reach other tunnels". That is how publishing has always worked (the commands
   ask the agent over IPC). `connect` is the one command that does its work itself, and 15a's `up`
   followed it; 15b brings `up` to the agent. "VPN" is the owner's shorthand: it stays a client
   that reaches named apps and joins no network ("What it is").
8. **One list?** `magicpipes up` with nothing typed, the server's Apps list saying what you
   may open, at which port and under which domain. For that a pass, which today can only open
   connections, may also read your own Apps list. The typed form (`db:5432 --domain …`) is removed
   before it is ever released. *Recommended: yes.*
   **Decided 2026-12-15: yes.** Asked "Decision 8: should plain magicpipes up get its list of apps
   from the server?", with the cost stated (a stolen pass would also show the person's Apps list),
   the owner answered "Yes, one list".
9. **What happens to `connect`.**
   **(a) Keep it, second**: it keeps working as it does, for one app in a script, and pages lead
   with the address and `up`. **(b) Retire it**: one command fewer, and scripts that use it change.
   *Recommended: (a).*
   **Decided 2026-12-15: (b).** The owner's words: "I just want up down add remove. Lets get rid of
   redundant commands." So `connect` goes once `up` does all it did ("Commands"). Read from the
   same words, and the owner's to correct: no `apps` command is added either; `list` and `status`,
   which are there already, show both halves.
10. **Where 15a's six commits wait.** On their branch until `up` has its final shape (after
    15c), so `main` never documents a command that is about to change; pushed as a branch, not to
    `main`, so the work is not only on one computer. *Recommended: that.* Pushing is the owner's
    word either way.
    **Decided 2026-12-15: that.** Asked "Decision 10: push the six commits as a branch for
    safekeeping, not to main?", the owner answered "Yes, push the branch". Pushed the same day as
    `private-client` on GitHub, at `809c5a0`; `main` is unchanged at `cc0a390`. CI runs for `main`
    and for pull requests only, so nothing ran, and the Windows lint check is still unseen.
11. **The words for the three levels** ("Three levels of access"). The released product
    calls level 2 `private` for a website (`add 8080 --private`: sign in) and level 3 `private` for
    a port.
    **(a) Keep `private` as it is and name the new level for what it does**: public, private,
    client only (`--client-only`). Nothing existing changes its meaning, on any version.
    **(b) The owner's words**: public, protected, private. Clearer, and a port's `private` already
    means it. The cost: `--private` on a website changes from "sign in" to "client only"; existing
    private websites keep working and are shown as protected, so scripts that read
    `"visibility": "private"` see another word; and on a machine not yet upgraded, `--private`
    still gives the sign-in level to someone who expects client only.
    *Recommended: (a)*, for that last point: a word about access shouldn't mean two levels
    depending on the version that reads it.
    **Decided 2026-12-15: (b).** Asked "Decision 11: keep "private" meaning sign-in and call the
    new level "client only"?", with both costs stated, the owner answered "Use my three words".
    "Three levels of access" has what changes and what keeps a level from being read two ways.

## Phases

Each ships on its own, with tests, like the roadmap's others. Product, test and CI changes go to a
fixer and are reviewed, as during the audit.

| # | What | Server | Tests |
|---|---|---|---|
| 15-0 | **Trial, thrown away.** On macOS and in the Linux VM: the helper started through sudo, a low port opened and handed over, loopback addresses added and removed, the hosts block written and cleared, a crash leaving nothing. | none | **done 2026-12-14** ("The trial (15-0)") |
| 15a | **`magicpipes up <names…>` and `down`** on macOS and Linux, against today's servers. `connect.rs` split so one listener loop serves both commands; the `access` module (address book, hosts block, helper protocol); OS calls in `platform.rs` only. From the trial: redirect rules on Linux, with the rule that refuses an app address's other ports; the client raises its open-file limit; addresses added as apps appear. Foreground only. | none | unit: address book, hosts block (other content untouched, markers, sizes), every helper request's validation. e2e with `--no-admin`: two apps at once, TCP and UDP, one taken away while the other carries on. An ignored e2e test with sudo, run in the VM (CI doesn't run it yet): names resolve, a low port works, everything is gone after `down` and after a kill. Smoke test: `up --no-admin`. **Done 2026-12-14**, not pushed ("Phase 15a: built and checked") |
| 15b | **One process.** Reaching apps becomes a role of the agent: IPC `Up` and `Down`, and the part of `List` and `Status`; the command signs in, starts the helper and hands it over; `up.lock` and stopping by pid go; the agent starts on a computer that was never enrolled and leaves when it has nothing to do; a take-over carries the listeners and the helper to the new agent; `--detach` with `--no-admin`. Names are still typed, so this phase is not released on its own. A short trial first, as 15-0 was: the helper's socket handed from a command to another process, and what happens to it when the terminal closes. | none | e2e: `up` and `down` through the agent; the command killed, and the agent goes down; `agent stop` while up leaves nothing; a computer never enrolled; an agent older than the command answers `agent_outdated`. Without a clock: a connection through `up` outlasts a take-over; reaching apps failing leaves a published tunnel serving. The ignored test with sudo, in the VM, again. Measured: "Performance". |
| 15c | **One list, one wording.** Server: the Apps list answers a pass, with `port`, `reach` and `domain`; SSH tunnels through `connect`; the pages and messages in "What changes on the server". Client: `up` with nothing typed, the list kept current while up, both halves in `list`, the domain approval; `up --no-admin` on Windows; `:PORT` and `--domain` as a source removed; `connect` retired ("Commands"). | yes, small | e2e: what a pass reads is exactly what a connection is given (yours, shared by tag; another's absent; a web app listed with `reach: false`); an app shared while up appears and one taken away goes; an SSH tunnel is reached with `ssh` through its name; an older server gives `server_outdated`. trust: a server naming another domain, a name outside it, a bad port, an oversized list and terminal controls in a title are all refused. The pages at 1180, 1024 and 320 px, light and dark; the browser sign-in test. |
| 15d | **Level 3 for websites** ("Three levels of access"): the third value of `Visibility`, a website reached only through the client, and the words public, protected and private everywhere (decision 11): options, pages, `--json`, the README. Its own design first, for the owner to review. | yes: wire, a migration, the data path | with the design; `scripts/bench` on macOS and static Linux |
| 15e | **The helper as an installed service**, so no password each time, and `--detach` with names. | none | e2e for detach, down and status; the service by hand per system, then in CI where the runner allows |
| 15f | **Names and usual ports on Windows.** | none | on the owner's Windows machine; smoke test |
| 15g | **A resolver** with per-name rules, where the hosts file isn't enough; the phones need it. | none | unit for the wire format; per system by hand |
| 15h | **Measure** a connection each against one session; decide with the numbers. | maybe | `scripts/bench` |

**Why the process before the list.** The list is what makes `up` a product, and the process is what
everything after is built in. Moving 618 lines now is cheaper than moving them after the list, the
refresh and the wording are built on top; and each later phase is then written once, where it stays. The
cost is one more phase before anything can be released: 15b and 15c go out together.

**Why level 3 for websites comes after.** It changes the server's data path and what is stored and
sent, where 15b and 15c change neither; and it needs `up` to exist first. Until 15d the levels are
as today: a private port is reached only through the client, a private website in a browser.

**15a as built, against today's servers.** Until 15c:

- names are given, and a TCP or UDP app's port with them: `magicpipes up db:5432 office-pc`.
  Without one, the client picks a stable port above 1024 and shows it;
- the domain is only what the person typed, as `--domain` or in a full name
  (`db.t.example.com:5432`), which is also its approval. Nothing the server says can add a name;
- when the sign-in ends, `up` cleans up and ends with that error, as `connect` does.

This form is for building and checking 15b only, and is removed in 15c (decision 8).

Documentation with each phase: README (the commands, the two limits above), ARCHITECTURE.md (a
section beside "`magicpipes connect`"), ROADMAP.md (phase 15 and its status), `skills/magicpipes/SKILL.md`.

## Not in this plan

Each is its own design, and none blocks the phases above.

- **The desktop and phone apps**, and the TUN path the phones need.
- **QUIC** between the client or agent and the server.
- **Direct upstreams and reverse-proxy parity**, the other half of the conversation.

## The trial (15-0)

Throwaway scripts, not in the repository: a helper run through `sudo` and a client run as an
ordinary user that tells it what to do and checks the result. Run 2026-12-14.

### Linux: done

Ubuntu 24.04 in the Lima VM (kernel 6.8, sudo 1.9.15p5 with `use_pty`, as Ubuntu ships it), run
both without a terminal and inside one, with low ports closed to ordinary users
(`net.ipv4.ip_unprivileged_port_start = 1024`, the kernel's default; the VM's own setting is 0 and
was put back).

| Question | Result |
|---|---|
| Does sudo leave a socket pair on the helper's standard input? | Yes, with and without a terminal. The helper answered as root and handed sockets over it. The fallback (the helper connects back to a socket of the person's, who checks the peer is root) works too. |
| Is every `127.77.x` address usable without configuration? | Yes: 250 listeners on 250 addresses, opened by an ordinary user, in 12 ms. |
| Does a low port opened by the helper work in the unprivileged client? | Yes: 443 (TCP) and 53 (UDP), reached by name. An ordinary user opening them is refused. |
| The hosts block | Written in 1 to 3 ms; a running program, a new one and `getent` saw the names at once; removed in 1 ms, and the names stopped resolving within 4 ms. Everything outside the block, the file's owner and its permissions were unchanged, and after `down` the file was byte for byte what it was. |
| A client killed with `kill -9` | The helper removed the names on its own, 20 ms later. |
| A helper that is killed | It leaves its block behind; the next helper removed it before doing anything else. |
| Refusals | All nine: addresses outside the range, a listener on `127.0.0.1` or on every address, names outside the domain, two labels under it, with a line break, or led to an address outside the range, and an unknown request. |

**A problem it found, and what answers it.** A program on the computer that listens on a port *on
every address* holds that port on every `127.77.x` address too. The VM runs sshd on `0.0.0.0:22`, so
the helper could not open `127.77.0.12:22` ("Address already in use", whatever socket options either
side set), and a connection to *any* app address on port 22 reached the machine's own sshd. On a
Linux machine that runs sshd, `ssh nas.t.example.com` would have reached that machine itself.

A redirect rule answers it. In an nftables table of our own, `ip daddr 127.77.0.12 tcp dport 22 dnat
to 127.77.0.12:15022` led the connection to a listener an ordinary user held on port 15022, for UDP
as well; other addresses and ports were untouched, and deleting the table removed it whole. So on
Linux the design changes:

- The helper **installs redirect rules** in one table (deleted whole on `down`, and by the next
  helper if one was killed) instead of opening low ports. The client opens every listener itself,
  above port 1024.
- A rule in the same table refuses every *other* port on an app's address, so a name can never
  lead to one of the computer's own services. The trial didn't try it; 15a built it and it was
  seen working ("Phase 15a: built and checked").
- Without nftables (some containers): ports opened by the helper, as first planned. An app whose
  port is taken gets another, the list says so, and its name is left out rather than lead somewhere
  else.

### macOS: done

macOS 26.4.1 on Apple silicon, sudo 1.9.17p2, run by the owner in a terminal with their own
password. 48 checks passed and none failed.

| Question | Result |
|---|---|
| Does sudo leave a socket pair on the helper's standard input? | Yes, in a real terminal. The fallback works too. |
| Loopback addresses | An ordinary user can't listen on `127.77.0.12` at any port until the helper has added it; after that, above port 1024, they can. Adding one takes about 8 ms: 250 took 2.1 s, and removing them 1.9 s. |
| Low ports opened by the helper | 22, 443 (TCP) and 53 (UDP) were handed over and served by the ordinary user, reached by name. |
| **The port-22 problem** | **macOS doesn't have it.** This Mac's own sshd holds port 22 on every address (Remote Login is on), and the helper still opened `127.77.0.12:22` and got the connection. The same with a test program holding a port on every address, whatever socket options it set: the app's own listener got the connection. |
| The hosts block | Written in 1 ms; a running program saw the names 6 to 8 ms later, and a new one and `dscacheutil` at once; after removal they stopped resolving within 1 ms. The file was byte for byte what it was (the same SHA-256 before and after), with its owner, permissions and extended attribute. |
| A client killed with `kill -9` | The helper removed the name and the address on its own, 30 ms later. |
| A client that crashes | Unplanned: the first run died of an error two thirds through, holding 254 addresses and the block. The helper removed all of it; checked afterwards from outside. |
| A helper that is killed | It leaves its block and address; the next helper removed both first. |
| Refusals | All nine, as on Linux. |

Three things it showed that the first plan didn't have:

- **The client must raise its own open-file limit.** A terminal on macOS starts programs with
  room for 256 open files, and a listener per app plus its connections needs more; that is what
  stopped the first run. The CLI doesn't raise it today. A program may raise it for itself (256 to
  4096 here).
- **Addresses are added as apps appear**, not 256 up front: 8 ms each adds up.
- **A port an app doesn't use still answers with this computer's own programs.** A name leads to
  a local address, so `ssh db.t.example.com`, where `db` is a database, reaches the Mac's own sshd if
  Remote Login is on, as `ssh localhost` would. Nothing leaves the computer and no one else's
  machine answers, but it isn't the app. On Linux the redirect table can refuse those ports (15a).
  On macOS that needs a packet filter rule, which changes a system-wide setting; it is left as a
  stated limit until someone needs it closed.

## Phase 15a: built and checked

Built 2026-12-14. The owner was asked "Build phase 15a next (magicpipes up for named apps, on macOS
and Linux)?" and answered "Yes, build 15a". A fixer wrote it; the auditor read every changed line,
sent it back once, and ran what is below. Six local commits on `cc0a390`, **not pushed**: `b34ddda`,
`07c38f6`, `d6fb34b`, `0fa71fa`, and after the review `acf8005`, `809c5a0`. What it is and how it
works is in README.md and ARCHITECTURE.md ("`magicpipes up`").

### What the review found

| | Finding | How it was found | Now |
|---|---|---|---|
| 1 | **The redirect table never loaded on Linux.** Its chain was named `redirect`, a word nftables keeps for itself, so every table was a syntax error. `up` fell back to high ports without names, said so, and left nothing behind. | Running the built helper as root in the VM. Nothing on a Mac, and no test that runs without root, could show it. | The chain is `to_apps`. Seen loading and working. |
| 2 | A hosts block whose end line was gone ran to the end of the file, so the next `up` or `down` would have deleted, as root, lines someone had added below it. | Reading | It takes only its first line and the lines of its own directly after it. Tested. |
| 3 | A helper stopped by a signal could add a name between undoing everything and ending. | Reading | The lock is held until it ends. |
| 4 | After a request to the helper timed out, the late answer would have been read as the next request's. | Reading | A connection that failed once is not used again. Tested. |
| 5 | The privileged test's check of the refusal rule would have passed without the rule. | Reading | It starts its own program on every address and sees it refused at the app's address. |
| 6 | Wording: "logged in", and a stale claim in the skill about how long a token's connections last. | Reading | Corrected. |

### What was run

**macOS** (this Mac, at `809c5a0`): the lint and dependency checks pass, and the whole suite passes:
core 55, server 354 (3 ignored), CLI 94 (was 71), end to end 92 (9 ignored; was 91 and 8), flood 1,
trust 126 (11 ignored), bench 1 and 2. Everything here is without administrator rights: `sudo` was
never run on this Mac for the product.

**Linux** (the VM: Ubuntu 24.04, nftables 1.0.9, sshd on every address at port 22, low ports closed
to ordinary users for the run), at the same commit:

| What | Result |
|---|---|
| CLI unit tests | 94 pass |
| `up` and `connect` end to end, without administrator rights | pass; apps are at their own `127.77.x` addresses |
| The privileged end-to-end test (`up_gives_apps_names_and_usual_ports_with_administrator_rights`): names in the hosts file, ports 22 and 53, the table's two chains, another program's port refused at the app's address, nothing left after `down` and after `kill -9` | passes, 3 runs of 3. Before finding 1 was fixed it failed, as it should |
| The auditor's probe of the built helper as root, with the redirect table (59 checks) | all pass |
| The same probe with `nft` hidden, so the helper opens ports and passes them over as on macOS (46 checks) | all pass |

What the probe saw, since no test in the repository keeps it:

- **Started wrongly, it ends**: without a socket on its standard input (78), not as root (77), with
  a domain that looks like an address (64).
- **Every refusal held on the real thing**: addresses outside the range, a listener on `127.0.0.1`
  or on every address, a redirect to a port below 1024, a name outside the domain, two labels
  under it, with a line break in it, `localhost`, an unknown request or field, an array, bytes
  that aren't text. None changed the hosts file or the table.
- **The table does what the trial hoped, including the rule the trial left untried.** Port 22 of
  an app's address reached the client's listener and not sshd; so did a UDP app's port 53. Port 22
  of an address no app has, another program's port on an app's address, and every other port in
  the range were refused at once. `127.0.0.1` was untouched. 16 MiB through a redirect arrived with
  the table replaced midway. 256 redirects loaded in 15 ms.
- **For a program on the same computer, a refused UDP datagram is the `send` failing** with
  "Operation not permitted", not an error arriving later. The docs say so.
- **A port passed from root** (TCP 443, UDP 69) was served by an ordinary user. Beside sshd on
  every address, port 22 could not be opened that way ("Address in use"), which is why Linux has
  the table.
- **The hosts file** kept everything it had, first and byte for byte; kept its owner and mode; was
  resolved by `getent`; and was byte for byte what it had been after `undo`, after the client's
  end closed (15 ms), after SIGTERM to the helper (16 ms) and after a 200 KiB line (the helper
  ended with 65). 256 names took 3 ms; 257 were refused.
- **A helper killed with SIGKILL** left its block and table, and the next helper cleared both
  before anything else.

The VM was left as it was found: its hosts file has the same SHA-256, no table, its setting for
low ports back at 0, and it is stopped.

### What it costs

`connect` and `up` share one listener loop now, so the change was measured with `scripts/bench`
(`connect` suite: the code before, `cc0a390`, and after, in turns, three rounds).

| `connect`, through the tunnel | Linux (static, in the VM) | macOS |
|---|---|---|
| Small requests, 16 at once (req/s) | 61,574 ±4% to 63,790 ±2% | 36,954 ±2% to 36,535 ±4% |
| New connections, 16 at once (req/s) | 6,103 ±2% to 6,269 ±2% | 3,678 ±4% to 3,900 ±2% |
| One download (MB/s) | 1,362 ±2% to 1,402 ±3% | 1,382 ±9% to 1,642 ±11% |
| Four downloads (MB/s) | 1,771 ±2% to 1,803 ±1% | 1,827 ±0% to 1,801 ±1% |
| A 1 GiB upload (ms) | 955 ±22% to 880 ±11% | 548 ±2% to 533 ±3% |
| The `connect` process after load (MB) | 6.30 to 6.80 | 10.4 to 10.4 |

Speed is unchanged: every pair of ranges overlaps but one, four downloads on macOS, 1% slower
there and 2% faster on Linux. The Mac was busy with other things throughout (a load of 8 to 15), so
its numbers are rougher than usual. The `connect` process holds 0.5 MB more on Linux.

The program is 0.58 MB larger on Linux (13.6 to 14.2 MB), nearly all of it code. That shows in the
**agent**, which is the same program: in the `memory` suite it held 0.35 to 0.45 MB more at every
point (idle 7.05 to 7.40 MB; 30 s after load 7.85 to 8.15 MB), about 5%. In an agent that isn't
connected, measured apart, 0.07 MB of a 0.08 MB difference was the program file mapped in, which
the system shares and can give back, and 0.01 to 0.04 MB was memory of its own; the split wasn't
measured for a connected one. It is the price of one binary, which the owner asked for. If it
matters, the place to look is how much of the larger program a running agent touches.

## Not yet proven

For the revision of 2026-12-15, none of it tried:

- A helper started by one process and used by another: the socket handed over IPC, and what `sudo`
  does to the helper when the terminal it was started from closes. The plan assumes it ends, which
  is the safe direction, and so keeps `up` in that terminal.
- A take-over with `up` active: the agent's take-over carries its lock and its IPC listener today,
  not listeners for apps or a helper.
- The agent's memory with the role added, used and put down again. The rule is about 6 MB on Linux.
- That one list read two ways agrees: the Apps list comes from the registry, a connection is
  admitted from the published table. They are made from the same records by the same rule, and
  15c's test is what shows it for every kind.
- How a command that holds only a pass learns that a server can list apps, without an agent's
  session to read the protocol version from.
- An agent on a computer that was never enrolled. Today it stops at once.
- Level 3 for a website, all of it: no line of it is designed past "Three levels of access".
  That includes what a machine's "private by default" setting, kept with its enrollment, means
  afterwards, and what "private" means for a desktop or an SSH tunnel.

From before, still open:

- Windows: that `127.77.x` addresses and low ports need no elevation, and how quickly a hosts file
  change is seen.
- That 64 connections per person is enough once every app shares them; a database pool or two may
  not leave room. The limit is the server's `connect::MAX_PER_PERSON`.
- macOS with administrator rights, in the product: the trial proved the way of working there with
  a stand-in for the helper; the built helper has run as root only on Linux. It needs the owner's
  password, so it is the owner's to run.
- `sudo` asking for a password, and Ctrl+C in a terminal while `up` runs through it: the VM's
  `sudo` asks for none, and the checks stopped `up` with signals and `magicpipes down`.
- A UDP app at its usual port on macOS where another program holds that port on every address
  (TCP was tried in the trial; the built helper sets no option for UDP, so the app would get its
  own port and no name).
- Linux systems that label files (SELinux): a replaced hosts file takes the folder's label.
- The Windows lint check, which runs in CI after a push.
