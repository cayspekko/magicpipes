# The private client: reaching private apps by name

**Status, 2026-12-18: phases 15a to 15d are built, checked and on `main` since 2026-12-18 (pull
requests 2 and 1, merged in that order at the owner's word; `main` is `e216aa3`, the same files as
`bf40c0e`, and CI passed on both). Each step has its record below, from "Phase 15a: built and
checked" to "Phase 15d-3: built and checked"; a record's "not pushed" is what was true the day it
was written. A private website opens through `magicpipes up`. They are in release 0.4.0, published
2026-12-21 ("Merged, and 0.4.0 prepared"). Not run by anyone: `up` with a password on macOS for a private website, and
anything by hand on a Windows machine (the Windows part of 15c passes the smoke test on a Windows
runner). All fifteen decisions are made. 15f, names and usual ports on Windows, was built on
2026-12-23 and is in 0.5.0 ("Phase 15f: built and checked").** Written 2026-12-14 from the owner's architecture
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

What this section left for 15d's own design (the data path and its measurement, a roll-back, and
the rules for requests from other sites) is in "Phase 15d: the design", written 2026-12-17. The
roll-back is not designed, by decision 13.

## Phase 15d: the design, for the owner to review

Written 2026-12-17 from the code at `d4deea8`. The owner read it the same day, answered its
questions (decisions 12 to 14) and said "Start 15d-1". **All three steps are built (the records
"Phase 15d-1: built and checked" to "Phase 15d-3: built and checked").** It adds two things to
what `up` did before it: private websites ("Three levels of access"), and private names for every
kind of private app (decision 12).

### In plain words

- **A private website** is one you can only open while `magicpipes up` is running on your
  computer. You type its address in any browser and it opens, with no sign-in page, because `up`
  has signed you in already. From any other computer the address answers exactly as an address
  with nothing behind it.
- **A private name** is a hostname, or a whole domain, that an administrator registers and marks
  private. Its names exist only on computers running `up`: public DNS knows none of them. Any app
  `up` reaches (databases, SSH, desktops, UDP, private websites) can be given one:
  `db.home.example` instead of `db.t.example.com`. It is the same list, and the same limit, as
  the hostnames the server has for public websites today: up to 500, each a name or a domain.
- **The words** become public, protected and private, as decided (decision 11).

### Private names: a registered hostname or domain, marked private

Revised 2026-12-17, the day it was written. The first draft had one new server setting,
`private_domain`. Asked whether one private domain per server was enough, the owner answered: "it
should match our public domain to, just mark it private, how many public domains can we support?"
So a private name is not a new kind of thing. It is one of the hostnames the server already keeps,
with a mark.

**What the server supports for public names today** (the answer to the owner's question):

- **One base domain**, in `magicpipesd.toml`, for everyone: a tunnel is `<name>.<base domain>`.
- **Hostnames**, a list an administrator keeps (the Hostnames page, `POST /api/v1/hostnames`): up
  to 500 registrations. Each is an exact name (`shop.example.com`, a bare domain too) or a
  wildcard (`*.exhub.internal`), which is a whole domain: its names are one label under it. Each
  belongs to one person's machines or one service agent, and a tunnel asks for a name with
  `add --hostname`. Websites only.

**What 15d adds: a registration can be marked private**, when it is made, by the administrator.
Everything else about it is as for a public one: the same list, the same limit of 500 shared with
the public ones, exact names and wildcards, one owner, `--hostname`.

- **Nothing on a private registration is ever answered on a public listener**, at the TLS
  handshake or after it. The server serves those names only inside a connection made with a
  connect pass. Its DNS doesn't have to point at the server, and shouldn't exist.
- **Every tunnel on it is private**: reached only through `magicpipes up`. A website there is at
  the new level whatever was typed, and `--public` or `--protected` with such a hostname is
  refused with the reason.
- **It takes every kind `up` reaches**, not only websites:
  `add 5432 --tcp --hostname db.home.example`, and the same with `--udp`, `--ssh`, `--rdp` and
  `--vnc`. For these kinds `--hostname` is allowed only under a private registration: a public
  port is reached at the server's own address and port, so a hostname of its own would mean
  nothing.
- **Certificates.** Ports need none, so a private registration asks for nothing and orders
  nothing by itself. A private website's certificate can't come from an HTTP check, since nothing
  public can reach the name. The server already has the ways that work, and a website is refused
  on a private name, with the reason, unless one covers it (step 15d-2):
  - `[tls.dns01]`: Let's Encrypt, one wildcard certificate for the domain, proven through a DNS
    record for `_acme-challenge` only. Browsers trust it with nothing installed. The domain must be
    one the owner holds; its names need no public record. **Recommended.**
  - `[[tls.authorities]]`: the server's own certificate authority, for a made-up ending such as
    `home.internal`. Each computer has to trust that authority once (the server already offers it
    at `/ca/<domain>.crt`), or the browser warns. `up` says so when it applies; it does not
    install anything.
  - A certificate the owner provides that covers the names (`[[tls.certificates]]`, the Settings
    page, or `tls.mode = "files"`).

  The first two are lines in `magicpipesd.toml`, so a new private domain for websites takes one
  line there and a restart, then the registration. That is as it is for a public wildcard today.
- **A tunnel's name is still one per server.** `connect` finds a tunnel by its name, as now; the
  hostname is where a person finds it. As built: the name is `--name`, else the hostname's first
  label when no tunnel has it, else a made-up one, which is the rule websites on a hostname already
  had. So `db.home.example` and `db.lab.example` can both exist; the second is named something
  else and found at its hostname.
- **Storage:** one column, `hostnames.private`, `0` by default, in a new entry at the end of
  `MIGRATIONS` (the level's column is another entry, with step 15d-2).

**A private app added without `--hostname`** is named under the base domain, as today
(`db.t.example.com`): public DNS resolves that name to the server, which has nothing for it
without `up`. The draft and decision 12 first said more ("every private app gets its name in the
private domain"); the owner decided this the same day (decision 14, below).

**How `up` learns the names.** The Apps list gives each app's full hostname to a client that says
protocol 16. `up` keeps, per server, the domains the person approved, where today it keeps one:

- the question is the one asked today, once per domain: "Names under home.example will lead to
  this server. Approve?" (for an exact name, that name); `--domain` can be given several times;
- a domain not approved is left out, and said, and the rest come up;
- at most 16 domains per server are kept, and every name is still checked to be exactly one
  label under an approved domain, by `up` and again by the helper, so a server can't add names
  anywhere else on the computer. A private name registered as a bare domain (`example.com`, whose
  parent is `com`) is therefore left out by `up`, and said;
- while `up` runs, a new domain can't be asked about: its apps are left out with the command that
  approves it, and come up at the next `up`;
- an older `up` (15c) is told the base domain and the apps under it, as now.

What "resolved through the tunnel" means here: the names come from the server's list, which `up`
fetches signed in, and `up` writes them into this computer's hosts file while it runs. No DNS
question about them leaves the computer. A resolver of our own that answers DNS questions is
still phase 15g; with whole domains to answer for, it has a rule per domain to hold.

**Decided: where a private app goes when no hostname is given** (decision 14).
(a) *Under the base domain, as today*, and a private name is asked for with `--hostname`, exactly
as a public one is. Nothing new to learn, nothing moves by itself.
(b) *Automatically under a private domain*: if the person adding it has exactly one private
wildcard, the app is named there. Less typing; but an app's address then depends on what an
administrator registered, and with two private domains it has to be typed anyway.
*Recommended: (a)*, and (b) later if typing the hostname turns out to be a nuisance.
**The owner chose (a), 2026-12-17.**

### A private website

**Registering.** `magicpipes add 8080 --private` (also with `--serve` and `--shell`). The agent
sends a new level, `client_only`, which a protocol-17 server knows. An older server is reported as
`server_outdated` before anything is registered, and a server that didn't keep the level has its
tunnel removed by the agent, as for `private` today. With `--hostname` it must be under a private
registration assigned to the machine; without, its address is its name under the base domain.
`add` can't check the address from outside, so it asks the server to check the path to the app
(the `Check` request ports already use), then says: "wiki is private: open
https://wiki.home.example while magicpipes up is running".

**Reaching it.** For the person nothing new: `up` lists it with the others. Underneath:

```text
browser ── https://wiki.home.example ──▶ 127.77.0.14:443        the hosts block, as for a port
agent on this computer ── GET /api/v1/connect/wiki, with the pass ──▶ management host
   the browser's own TLS travels inside that connection, untouched
server: checks the pass and the person (as for a port), then answers the browser's TLS itself
   with wiki's certificate and serves its requests with the same code as any website,
   already knowing who is asking
agent serving wiki ── http://127.0.0.1:8080                     unchanged: an ordinary website tunnel
```

- **The reaching agent** only copies bytes, as for a port. It never sees inside the browser's TLS
  and holds no certificate.
- **Port 80.** The reaching agent also answers `http://wiki.home.example` itself, with a redirect
  to `https://`, so a name typed without `https://` works. Nothing is sent to the server for it.
- **The serving agent** changes only in knowing the level's name. It forwards requests exactly as
  for a protected website, with the same `x-magicpipes-user` headers saying who is asking.
- **It needs the name.** A website is its name (the certificate and the `Host` header), so it
  can't be opened at `127.0.0.1:40123`. With `up --no-admin` (and on Windows before 15f), `up`
  lists a private website as "needs names" and doesn't offer it.

**From anywhere else.** A request for a private website that didn't come through `up` gets the
answer an address with no tunnel gets, before any other check, sign-in paths included, signed in
or not. On a private name there is nothing to ask: the name doesn't resolve.

### On the server

- **The level.** `Visibility` gains `ClientOnly`, sent as `client_only`, for websites only: a port,
  SSH tunnel or desktop asking for it is refused, since `private` already means it for a port.
  `PROTOCOL_VERSION` 17 says a peer knows it (16 is step 15d-1's: a hostname for a port, SSH
  or desktop tunnel, and hostnames in the Apps list).
- **Storage.** One new column, `tunnels.client_only`, `0` by default, in a new entry at the end
  of `MIGRATIONS`; `visibility` stays `private` for such a row. No table is rebuilt (the column
  `visibility` has a rule allowing two values, which SQLite can't change in place). Roll-back is
  not designed (decision 13): a server from before this phase would serve a private website as a
  protected one, to the same people.
- **The route.** `Route` gains `client_only`. A private website is in `by_host` under its
  hostname, and in `by_connect` under its name, which is how `connect` finds it for a pass.
- **The public listener.** In `proxy`, straight after the route is found: a `client_only` route
  on a connection that didn't come through `up` is `tunnel_not_found`. One test of one flag per
  request; nothing else changes for public traffic. Where certificates are per name, the
  resolver gives none for such a name on a public listener, so the handshake looks like any
  unknown name's; under one wildcard certificate every name's handshake looks alike already.
- **Through `up`.** `connect` today hands the upgraded connection to `connect_run`, which copies
  bytes to the agent. For a website it hands it to the listener's own code instead, on the
  traffic threads as now: the TLS handshake with the certificate resolver, refused unless the
  name asked for is this tunnel's hostname, then `serve_conn` with the proxy. The connection
  carries who the person is (`ConnInfo` gains it), and `proxy` admits from that in place of the
  cookie: the same `authorize`, the same `Admitted`, no sign-in page. Each request is checked
  against the current table as a protected one is, so a tag taken away or signing out everywhere
  ends it at the next request, and open WebSockets and downloads end on the publish, as now.
- **Limits.** The connection counts in the person's 64 (`MAX_PER_PERSON`), with their ports. Its
  requests open data streams through `open_data` under the reaching computer's address, as a
  public client's do. Header and idle timeouts are the public listener's.
- **The Apps list.** A client that says protocol 16 in its request gets every app's full
  hostname; one that says 17, private websites too, with `reach: true` and port 443. An older `up` gets them as it gets
  websites today (`reach: false`): 15c's refuses a whole list that says a website can be reached,
  so it must not be told so.
- **The server's own checks** (`[monitoring] synthetics`) already go through the tunnel's
  machine to its app, not through a public address (`control/checks.rs`), so they cover a private
  website unchanged. `magicpipes check`, which tries a tunnel's public address from the person's
  computer, skips a private website and says why.

### Requests from other sites

A protected website knows the person by a cookie, and the browser withholds that cookie from
other sites' requests (`SameSite=Lax`). A private website knows the person by the connection, so
*every* request the browser sends over it is theirs, whichever page caused it. The rule therefore
has to do what the cookie did, at the server:

- **Refused, as for a protected website today** (the edge rule, SEC-013): changes (anything but
  `GET`, `HEAD`, `OPTIONS`, `TRACE`) and WebSocket handshakes from a page of another origin.
- **Refused in addition, for a private website:** any request from a page of another origin that
  isn't the person navigating there (a link clicked or an address typed). That is what
  `SameSite=Lax` did for the cookie: another site can link to the wiki but can't load its pages,
  images or data in the background as the person.
- `add --allow-cross-site` opens both, per tunnel, as it does today.
- A program that isn't a browser sends neither header the rule reads and is let through, as
  today. Any program on the computer running `up` can open a private website as the person; that
  is already true of a private port and is in the README.

### Words

As in "Three levels of access", with what reading the code settled:

- `--protected` is new: behind a sign-in. `--private` on a website becomes only through the
  client. On a port `--private` means what it meant and `--protected` is refused with the reason.
- **Saying nothing keeps today's level.** A website added with only `--tag`, or with nothing where
  the person's default is not public, is protected, as now. Only `--private` typed makes a
  website private.
- **A line in a container's tunnel list changes with the upgrade.** `8081 --name admin --private`
  in `MAGICPIPES_TUNNELS` is a typed word, so after the agent's upgrade that website is private.
  It gets more closed, never more open, and the agent's log says which level each tunnel got.
  `~/.magicpipes/tunnels.json` is not typed words: what it holds keeps its meaning.
- Pages, `list`, `status` and `--json` say public, protected, private. A desktop or SSH tunnel is
  shown as protected (a browser can open it after a sign-in) and `up` reaches it too.

### What it costs, and how that is measured

- **Public traffic:** one flag tested per request. Expected: nothing measurable. Measured with
  the existing suites, before and after, on macOS and static Linux, in turns.
- **Private names:** nothing on the request path; the route table already holds every hostname.
- **A private website:** each browser connection is a connection to the management host, an
  upgrade, and then the browser's TLS inside the first TLS. The server encrypts twice. Expected:
  slower to connect than a protected website and somewhat slower in bulk; how much is what the
  measurement is for. `scripts/bench`'s `up` suite gains a website: small requests, new
  connections, one and four downloads, against the same site as protected and against a private
  port.
- **The reaching agent:** a listener on 443 and 80 per private website. Memory with 50 and 250
  apps is measured as in 15b and 15c.

### How it would be built

Three steps, each reviewed and checked like the phases before it, each leaving the product
working:

| Step | What | Server | Checks |
|---|---|---|---|
| 15d-1 | **Built 2026-12-17; pushed as the branch `private-names`.** **Private names** for what `up` reaches today: the mark on a registration, `--hostname` for ports, SSH and desktops under one, hostnames in the Apps list, several approved domains in `up`, nothing on a private registration answered publicly (a website there is refused until 15d-2); the Hostnames page | yes: wire, a migration, pages | unit for the registration; e2e: `up` with names under two private domains, a public request for such a name; the page looked at |
| 15d-2 | **Built 2026-12-18; pushed to the branch `private-names`.** **Private websites on the server:** the level, the column, the route, "not found" on the public listener, serving through `connect`, the rule for other sites, the Apps list by protocol | yes: wire, a migration, the data path | unit and e2e; the browser sign-in test still passes; `scripts/bench` on both systems |
| 15d-3 | **Built 2026-12-18; on `main` since the same day.** **Private websites in the client, and the words:** `up` on 443 and 80, `add --private` and `--protected`, the pages, `--json`, README, ARCHITECTURE.md, the skill | pages | e2e with a real browser through `up` (a new ignored test beside the sign-in one); the pages looked at; smoke test |

### Not in this phase

- Private websites on Windows and with `--no-admin` (they need names: 15f, built since for
  Windows).
- A resolver that answers DNS questions (15g); names more than one label under a wildcard, as
  for public ones.
- A protected website reached through `up` without its sign-in page.
- Turning the browser off for a desktop (the other new cell in "Three levels of access").
- Installing the server's certificate authority on a computer for the person.

### To prove while building

- That Chrome, Firefox and Safari take a name from the hosts file when their own secure DNS is
  on. If one doesn't: on a private name the site simply doesn't open there (nothing leaks). *Not
  tried in 15d-3.*
- That a browser's HTTP/2 and WebSockets work through the inner connection as on the public
  listener. *15d-3: WebSockets do, in Chrome. HTTP/2 is not offered inside the connection, and
  Chrome opens five to seven connections for a page.*
- What the double encryption costs. *Measured in 15d-3 ("What it costs" there).*
- Under the base domain, with per-name Let's Encrypt certificates, a private website's
  name is published in the public certificate logs when its certificate is ordered. The README
  has to say so; a private name is the answer to it.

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
| Using `127.77.0.12` at all | yes (`ifconfig lo0 alias`) | no | no |
| Listening on a port below 1024 | yes | yes | no |
| Writing the hosts file | yes | yes | yes |

The macOS and Linux columns were tried ("The trial (15-0)"), and the Windows column on Windows 11
on 2026-12-23 ("Phase 15f: built and checked"). The trial changed one thing here: on Linux a program that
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
Windows it is started through the system's elevation prompt and only writes the hosts file: the
agent opens the addresses and ports itself, and the helper connects to a pipe the agent made,
since no socket can be handed there (15f).

Asking for a password on every `up` is the first version. The lasting form is an installed system
service that holds the same narrow helper, which the desktop app needs anyway (15e). Since 2026-12-22 the
roadmap plans one `magicpipes agent install` command for it, for a person's agent at login and for
a system agent that serves sites ([ROADMAP.md](ROADMAP.md), "System install"). The agent stays
unprivileged in all three: only this helper has administrator rights.

**Who starts it, and who talks to it** (revised 2026-12-15). The command starts the helper, because
the password prompt needs its terminal. The agent is the one that talks to it, because the agent
holds the listeners. So the command passes its end of the socket pair to the agent over the IPC
socket (`SCM_RIGHTS` again), and the agent checks it is a socket and that a helper answers before
using it. How long `up` lasts is the agent's to decide, not the terminal's ("The trial for 15b"):
it goes down when the command that asked goes away, when `down` asks, and when the agent stops.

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
| Windows | `up --no-admin` works there from 15c: plain listeners need nothing Windows-specific. Names and usual ports on Windows are 15f, built since; `up --no-names` there needs no administrator rights |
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
   | Apps page, a TCP or UDP app | the command `magicpipes connect db` to copy | `db.t.example.com:5432` to copy, the port always in view; one line above the tiles says "Addresses work while `magicpipes up` runs on your computer." |
   | A tunnel's page, RDP and VNC | "Remote Desktop clients: `magicpipes connect office-pc`" | the address, with `magicpipes up` |
   | A tunnel's page, private TCP and UDP | nothing | "TCP clients" or "UDP clients": the address, with `magicpipes up` |
   | The page that approves a sign-in (`/cli`) | names `magicpipes connect` | names MagicPipes on that computer, whichever command asked |
   | `add --tcp --private`, as text | `magicpipes connect db` | the address and `magicpipes up` |
   | `add --json`, `list --json` | `"public_url": "magicpipes connect db"` | the address ("Commands") |

   The first plan put "while `magicpipes up` runs on your computer" under every such tile. With 30
   apps that is the same sentence 27 times, so 15c says it once ("Phase 15c: built and checked").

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
  who would connect as the person who ran `up`. `magicpipes connect` and `ssh -L` are the same. And
  two accounts running `up` at once take each other's names and addresses away, since a helper
  clears for the whole computer ("The trial for 15b"). The client is for a personal computer, not
  a shared server.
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
  **Measured in 15b, and missed by a little on Linux**: an agent that never uses `up` holds 0.2 MB
  more (the larger program), and after `down` 0.37 MB stays ("Phase 15b: built and checked").
- Reached apps' traffic shares the agent's threads with the machine's published tunnels. Measured:
  small-request latency on a published tunnel during a download through `up`, and the reverse.
  **Measured in 15b**: they wait on each other as two tunnels of one agent do, where 15a's own
  process didn't.
- Phase 15h asks the question the conversation raises, with numbers: whether an always-on client
  should hold one multiplexed session (yamux, later QUIC) instead of a connection each. It trades
  the TLS handshake per connection for one shared queue. Nothing is changed without the
  measurement.

## Decisions for the owner

Each with what I'd choose and why. **All fifteen are decided: the first six on 2026-12-14, 7 to
11, added with the revision, on 2026-12-15, 12 to 14, about phase 15d, on 2026-12-17, and 15,
found while building 15d-3, on 2026-12-18.** The first in the owner's words below. For decisions 2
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
   **Reopened 2026-12-17 for private apps: decision 12.**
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
12. **A private domain** (added 2026-12-17; it reopens decision 1 for private apps). The owner
    asked: "part about private site design is arbitrary dns that can't be resolved by public dns
    and must be resolved through the tunnel, is that part of work included?" It was not: decision
    1 kept every app at its public address. The auditor's account of why it was missed, given to
    the owner the same day: the architecture conversation this plan was written from says the
    client offers "private DNS", and the plan built the mechanism (a name resolving on the
    computer) without taking it as a requirement about which names; decision 1 offered a private
    *ending* added to the public name, described as "a second name for every app", and never a
    private domain where an app has one name only; and when the owner wrote on 2026-12-15 that the
    client "can use a private domain space", the plan was not reopened.
    *Recommended:* one optional private domain per server, and with it set, every private app has
    its name there and only there.
    **Decided 2026-12-17.** Asked "Should every private app get its name in the private domain,
    not just websites?", the owner answered "Yes, every private app". Designed in "Phase 15d: the
    design". Decision 1 stands for an app that has no private name.
    **Revised the same day.** The design's first draft made it one new setting. Asked "Is one
    private domain per server, with app names directly under it, enough for now?", the owner
    answered: "it should match our public domain to, just mark it private, how many public domains
    can we support?" Read as: a private domain is the same thing as the hostnames and domains the
    server registers today, with a mark, and as many of them. Designed so ("Private names"). That
    left one part of the answer above open again, whether a private app with no hostname given
    goes under a private domain by itself: decision 14.
13. **Roll-back and migration for 15d** (2026-12-17). Not asked; the owner said: "lets not worry
    about roll-back or spend too much time with prod migration cause this isn't really released
    so it's easy to change, we just have 1 or 2 servers running anyway." Read as: no design for
    going back to an older server, and one plain step forward for the database. The step is still
    a new entry at the end of `MIGRATIONS`, since both servers hold databases that must move
    forward.
14. **A private app with no hostname given** (2026-12-17; "Private names" has both choices).
    *Recommended: under the base domain, as today.*
    **Decided 2026-12-17.** Asked "Should a private app with no hostname given stay under the base
    domain, as today?", the owner answered "Yes, as today". So decision 12 reads: any private app
    *can* have a private name, asked for with `--hostname`; none gets one by itself.
15. **`--private` on an SSH machine or a desktop without a private hostname** (2026-12-18; found
    while building 15d-3, whose record has both choices under "The owner's decision").
    *Recommended: refuse it, with the two things that work.*
    **Decided 2026-12-18.** Asked "Should --private on an SSH machine or desktop without a private
    hostname be refused?", the owner answered "Refuse it". So `--private` never makes something a
    browser or the SSH gateway can open: for these kinds it takes `--hostname` under a private
    name, and `--protected` is the word for behind a sign-in.
    **Reversed 2026-12-26**, at the owner's word ("lift the refusal: raw SSH only through
    `magicpipes up`"): `--private` on these kinds is taken and makes the machine private, which
    the server now can keep (protocol 18; ARCHITECTURE.md, "Private machines"). What the decision
    protected still holds: `--private` never makes something a browser or the gateway can open.

## Phases

Each ships on its own, with tests, like the roadmap's others. Product, test and CI changes go to a
fixer and are reviewed, as during the audit.

| # | What | Server | Tests |
|---|---|---|---|
| 15-0 | **Trial, thrown away.** On macOS and in the Linux VM: the helper started through sudo, a low port opened and handed over, loopback addresses added and removed, the hosts block written and cleared, a crash leaving nothing. | none | **done 2026-12-14** ("The trial (15-0)") |
| 15a | **`magicpipes up <names…>` and `down`** on macOS and Linux, against today's servers. `connect.rs` split so one listener loop serves both commands; the `access` module (address book, hosts block, helper protocol); OS calls in `platform.rs` only. From the trial: redirect rules on Linux, with the rule that refuses an app address's other ports; the client raises its open-file limit; addresses added as apps appear. Foreground only. | none | unit: address book, hosts block (other content untouched, markers, sizes), every helper request's validation. e2e with `--no-admin`: two apps at once, TCP and UDP, one taken away while the other carries on. An ignored e2e test with sudo, run in the VM (CI doesn't run it yet): names resolve, a low port works, everything is gone after `down` and after a kill. Smoke test: `up --no-admin`. **Done 2026-12-14**, not pushed ("Phase 15a: built and checked") |
| 15b | **One process.** Reaching apps becomes a role of the agent: IPC `Up` and `Down`, and the part of `List` and `Status`; the command signs in, starts the helper and hands it over; `up.lock` and stopping by pid go; the agent starts on a computer that was never enrolled and leaves when it has nothing to do; a take-over carries the listeners and the helper to the new agent; `--detach` with `--no-admin`. Names are still typed, so this phase is not released on its own. A short trial first, as 15-0 was: the helper's socket handed from a command to another process, and what happens to it when the terminal closes. | none | e2e: `up` and `down` through the agent; the command killed, and the agent goes down; `agent stop` while up leaves nothing; a computer never enrolled; an agent older than the command answers `agent_outdated`. Without a clock: a connection through `up` outlasts a take-over; reaching apps failing leaves a published tunnel serving. The ignored test with sudo, in the VM, again. Measured: "Performance". **Done 2026-12-16**, not pushed ("Phase 15b: built and checked") |
| 15c | **One list, one wording.** Server: the Apps list answers a pass, with `port`, `reach` and `domain`; SSH tunnels through `connect`; the pages and messages in "What changes on the server". Client: `up` with nothing typed, the list kept current while up, both halves in `list`, the domain approval; `up --no-admin` on Windows; `:PORT` and `--domain` as a source removed; `connect` retired ("Commands"). | yes, small | e2e: what a pass reads is exactly what a connection is given (yours, shared by tag; another's absent; a web app listed with `reach: false`); an app shared while up appears and one taken away goes; an SSH tunnel is reached with `ssh` through its name; an older server gives `server_outdated`. trust: a server naming another domain, a name outside it, a bad port, an oversized list and terminal controls in a title are all refused. The pages at 1180, 1024 and 320 px, light and dark; the browser sign-in test. **Built 2026-12-16 ("Phase 15c: built and checked"): checked on macOS and Linux; the Windows part is written and has not been compiled or run on Windows.** |
| 15d | **Level 3 for websites** ("Three levels of access"): the third value of `Visibility`, a website reached only through the client, and the words public, protected and private everywhere (decision 11): options, pages, `--json`, the README. With it, private names: a registered hostname or domain marked private, for any private app (decision 12). Designed 2026-12-17 in "Phase 15d: the design", in three steps (15d-1 to 15d-3); **15d-1, private names, built and checked 2026-12-17 and pushed as the branch `private-names`; 15d-2, private websites on the server, and 15d-3, private websites in the client and the words, built and checked 2026-12-18. All three on `main` since 2026-12-18.** | yes: wire, a migration, the data path | with the design; `scripts/bench` on macOS and static Linux |
| 15e | **The helper as an installed service**, so no password each time, and `--detach` with names. | none | e2e for detach, down and status; the service by hand per system, then in CI where the runner allows |
| 15f | **Names and usual ports on Windows.** Built and checked 2026-12-23 on the owner's Windows machine ("Phase 15f: built and checked"); in 0.5.0. | none | on the owner's Windows machine; smoke test |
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

## The trial for 15b: handing the helper over

Started 2026-12-15, after the owner answered "Yes, start 15b". A throwaway script, not in the
repository: a stand-in for the command starts the helper as built in 15a through `sudo`, greets it,
and passes its end of the socket pair to a stand-in for the agent (a background program with no
terminal) over a Unix socket. The agent sets up one app (a redirect or a listener at port 443, and
a name) and watches what becomes of the helper.

### Linux: done

In the VM (Ubuntu 24.04, kernel 6.8, sudo with `use_pty`, no password asked), each case in a
terminal of its own with a stand-in for the shell: 40 checks passed, none failed, and after each
case the hosts file was byte for byte as before with no table and no helper left.

| Case | What happened |
|---|---|
| The command hands over and leaves; the agent asks the helper to undo | the helper kept answering the agent with the command gone; undone in 0.08 s |
| The command leaves; then the terminal closes | **nothing**: the helper and `sudo` went on, the app still answered, and the agent could still take it down |
| The command stays; the terminal closes | the command and `sudo` both got the hang-up; undone in 0.2 to 1.2 s |
| The command stays; Ctrl+C | the same, in 0.2 s |
| The command leaves; the agent is killed | the helper saw its socket close; undone in 0.2 s |
| The command stays; the agent is killed | the same, in 0.2 s: the command had closed its own copy of the socket |

What it settles:

- **Handing over works.** A socket passed between two unrelated programs carries the helper's
  conversation, and the listener or redirect it grants, as if the agent had started it.
- **The plan's assumption about the terminal was wrong.** It said a helper started from a terminal
  ends with that terminal, "the safe direction". It ends only if the command is still the
  terminal's foreground job. Once the command has returned, `sudo` and the helper are nobody's job
  and closing the terminal doesn't reach them. So how long `up` lasts can't be left to the
  terminal: **the agent decides**. It takes everything down when the command's IPC connection
  closes (attached), when it is asked to (`down`), and when it stops; and the helper undoes
  everything when the agent's end of the socket closes, as it already does.
- **`up --detach` after a password could work**, at least here: the helper outlives the command.
  It stays refused in 15b all the same, until the macOS half is run, because whether it survives a
  logout is a property of `sudo` and the system and not of MagicPipes.
- **The command must close its copy of the socket** once it has handed it over, or a killed agent
  goes unnoticed by the helper for as long as the command lives.
- **Ctrl+C reaches the helper as well as the command.** The helper undoes its part on its own at
  the same moment the command asks the agent to go down. The agent must take "the helper is
  already gone" as normal there, not as an error to print.

### macOS: done

The owner ran the same script twice in their own terminal on 2026-12-15 (macOS 26.4, sudo 1.9.17)
and typed their password each time. The script wrote its record to files; nothing was pasted.

| Case | What happened |
|---|---|
| The command hands over and leaves | `sudo` asked in the terminal with the helper's input being a socket; the agent stand-in, with no terminal, got the helper, added `127.77.0.12`, was given the listener for port 443 and wrote the name; the name resolved and the app answered; with the command gone the helper still answered the agent |
| Then the owner closed the terminal window | **nothing**, as on Linux: ten seconds later the helper still answered the agent and the app still answered. The agent then took it down |
| The command stays; Ctrl+C | the command got the signal and the helper was gone 0.01 s later; no helper, address or block 0.2 s after |

So the two systems agree, and the conclusions above hold on both. `up --detach` after a password
would work on both; it stays out of 15b, as a thing to decide and not to slip in.

One thing the runs showed that wasn't being tried. The second run was started while the first was
still up (the script gave no sign of when the first was over). Two helpers were then alive at
once: the second was refused the listener ("Address already in use"), wrote the hosts block over
the first's, and a moment later the first's undo removed the block and the address from under the
second. **A helper clears for the whole computer, not for itself.** One person has one agent and
one `up`, so this can't happen to them; two accounts on one computer running `up` at the same time
would take each other's names and addresses away. It goes with the limit already stated for other
accounts on the same computer ("Security"), and is to be said in the README.

Afterwards the Mac was as before: the hosts file byte for byte the original, no address, no
listener, no helper. One stand-in of the script's was still running and was stopped; two empty
folders of its sockets are left in the system's temporary folder.

## macOS with administrator rights, as built in 15a: seen 2026-12-15

The owner ran `magicpipes up uptest:5432 --domain t.test` in their own terminal at 14:07, against a
throwaway server on the same Mac, and typed their password. Looked at from outside two hours
later, still running, without touching it: the helper as root under `sudo` (which gave it a
terminal of its own: two `sudo` processes), `127.77.0.10` on `lo0`, the hosts file root's and
world-readable with the block and `uptest.t.test` in it, the listener at `127.77.0.10:5432` held
by `up` as the owner and not by root, the name resolving, and a line sent through coming back
from the app behind the tunnel.

The owner then stopped it with Ctrl+C in that terminal. Looked at afterwards: no `up`, `sudo` or
helper process; the hosts file byte for byte what it was before the first trial on this Mac (the
same SHA-256, 253 bytes, root's, the same mode) and no temporary file beside it; no `127.77`
address on `lo0`; nothing listening at port 5432; the name no longer resolving; and the address
book keeping `uptest` at `127.77.0.10` for next time. Not seen: the password prompt itself, which
was the owner's to read, and how long the clean-up took.

## Phase 15b: built and checked

Built 2026-12-15 and 16, after the owner answered "Yes, start 15b" and the trial above. A fixer wrote
it; the auditor read every changed line, sent it back once with eleven findings, read the fixes,
and ran what is below. Nine local commits on `63e481c`, **not pushed**: `6105ade`, `c76afc0`,
`b06116c`, `ff437dc`, `e24e780`, and after the review `2954387`, `7611f61`, `96eb5d2`, `cd552ae`.
26 files, 2,856 lines added and 552 removed; the role itself is `up/reach.rs` (1,074 lines with its
tests). What it is and how it works is in README.md and ARCHITECTURE.md ("`magicpipes up`").

### What was built

- **The agent reaches the apps; the command only asks.** `magicpipes up` signs in if it has to,
  starts the agent if none runs, and sends it one request. The agent asks the server for the apps,
  opens their listeners, and serves them with the same loops as before. `up.lock`, the process of
  its own and stopping it by pid are gone. `list` and `status` show what is up, from the agent.
- **The password is asked last, and by the command.** The agent first finds out what it can reach,
  so a name that doesn't exist or a sign-in that has ended fails before anyone is asked for a
  password. Then it asks the command for the helper; the command starts it through `sudo` in its
  own terminal and hands its socket over. The agent checks that what it was handed is a local
  socket with a helper answering on it before it uses it.
- **The agent decides how long `up` lasts**, as the trial said it must: until the command that
  stays attached goes (Ctrl+C, the terminal closing, a kill), until `down`, or until the agent
  stops. With `--detach`, until `down`; and that only with `--no-admin`, which the agent refuses
  otherwise on its own account and not only the command.
- **The agent never signs in.** It uses the pass the command's sign-in saved (`connect.json`, as
  `connect` does), or an API token the command read from its file and gave it in the request. The
  token is held in memory only, is left out of anything logged, and at a take-over goes to the new
  agent on the socket the two share, never in a file, an argument or the environment.
- **`down` holds the place while it clears.** It asks the agent to go down and to start no `up`
  until it is done, then clears what a killed agent may have left. If it can't be sure nothing is
  up (the agent didn't go down in time, another `down` is at it, an agent is just starting) it
  answers `busy` and clears nothing.
- **A computer that was never enrolled** gets an agent that only reaches apps: it publishes
  nothing, says so in `status`, and leaves three seconds after it has nothing up and no command
  connected. `login` while up hands over to an agent with the new identity.
- **A take-over carries `up`**: the listeners, the helper's socket, and what it was reaching. A new
  agent says it can carry it (`ready up`); an agent that is up and hears an older program's plain
  `ready` stops that program and stays, so a rollback to a version before this one is refused with
  "run `magicpipes down` first" instead of leaving `up` dead. The attached command is told and
  attaches to the new agent.
- **An older agent** is asked for its status and nothing more: the command sees its version there
  and ends with `agent_outdated` (exit 5).

### What the review found

Eleven findings, all by reading; all fixed, with a test where one can be written without a clock.

| | Finding | Now |
|---|---|---|
| 1 | A take-over into a program from before 15b (a rollback) would have handed it listeners and a helper it knows nothing of: `up` dead, the helper left holding names. | The `ready up` exchange above. Tested, and tried by hand (below). |
| 2 | Descriptors handed for `up` stayed open in a new agent that didn't restore it, so the helper never saw its socket close. | Taken into the new agent's start and closed on every path that doesn't use them. |
| 3 | A `down` arriving as `up` finished setting up could be missed: the apps stayed up after `down` said they were gone. | One cancellation covers setting up and running. **No test hits the exact moment**; the reasoning is in the code. |
| 4 | `down` answered "stopped" after waiting in vain, and a second `down` could clear the system's part from under an `up` the first was still waiting for. | `busy`, and nothing cleared. Tested with a stopped clock. |
| 5 | With redirect rules on Linux, the note that a table may be left (which makes the next `down` ask for a password) stayed set after a clean end. | Cleared whenever the helper is let go cleanly. |
| 6 | Only the command refused `--detach` with administrator rights; a request written by hand got it from the agent. | The agent refuses it. Tested. |
| 7 | After Ctrl+C, a command that never heard back from the agent ended as if all was well after 60 s. | It says the agent didn't confirm, and to run `magicpipes down`. |
| 8 | `status` on a computer that isn't enrolled said "Connection: not_logged_in". | "none (this computer isn't enrolled; it only reaches apps)"; the JSON keeps the code. Tested. |
| 9 | The README didn't say that two accounts on one computer take each other's names away. | Said, there and in ARCHITECTURE.md. |
| 10 | Not written down: UDP flows aren't carried across a take-over; what happens if a take-over meets a helper call under way; the raised open-file limit is inherited by what the agent starts. | Written in ARCHITECTURE.md. |
| 11 | A branch that couldn't be reached would have served an app with no listener. | An internal error that closes that app. |

### What was run

**macOS** (this Mac, at `cd552ae`): the lint and dependency checks pass, the whole suite passes
(739: core 55, server 354 with 3 ignored, CLI 103, end to end 97 with 9 ignored, flood 1, trust
126 with 11 ignored, bench 1 and 2), and the release smoke test passes. All of it without
administrator rights: `sudo` was never run on this Mac for the product, so **15b with a password on
macOS has not been run by anyone** (the trial's stand-ins and 15a's `up` were; see above).

By hand on this Mac, at the same commit, in test folders against the throwaway server:

| What | Result |
|---|---|
| A newer command against the 15a agent still running | `up`: `agent_outdated`, exit 5. `down`, `list`, `status`: as before |
| A computer never enrolled: `up --detach --no-admin`, then `status`, `list`, `add`, a second `up`, a line through the app, `down` | up and listed; `add` refused as not enrolled; the second `up` refused as already running; the line came back; after `down` the agent was gone three seconds later. `agent.log` held five lines and no token |
| A take-over to the same program while up | carried: the same app at the same port, answering |
| The agent's program replaced by the 15a build, then a take-over asked | refused: "can't carry magicpipes up on, which is running; run `magicpipes down` first". `up` went on in the same agent; no second agent left |
| `down`, then the same take-over | went through |

**Linux** (the VM, at the same commit): core 55, CLI 103, end to end 97 (9 ignored), flood 1 and
trust 126 (11 ignored) pass. The first run of the trust suite failed one test, a sign-in test whose
server's port "never opened": the Mac under the VM had gone to sleep in the middle of it. Run again
it passed, all 126. The privileged test passes
(`up_gives_apps_names_and_usual_ports_with_administrator_rights`: names, ports 22 and 53, `down`,
the command killed, the agent killed), once at `e24e780` and once at `cd552ae`.

The auditor's own runs there, with a real terminal and root rights, since no test in the
repository has a terminal:

| `up uptest:5432 --domain t.test`, then | The command | Left behind |
|---|---|---|
| Ctrl+C | ended in 0.29 s, exit 0, printed nothing but the `^C` | nothing: the hosts file byte for byte as before, no table, no helper; the agent still publishing its tunnel |
| the terminal closed | ended in 0.23 s, exit 0 | nothing |
| the agent killed (`kill -9`) | "the agent stopped, so the apps are disconnected", exit 5, at once | nothing a second later (the helper cleared on its own); the note for `down` was kept, and `down` then cleared it |
| `down` from another terminal | ended in 0.07 s, exit 0, printed nothing | nothing |
| the agent taken over, twice | stayed attached, printed nothing | the **same helper process** served all three agents; the name and port 5432 answered after each; then Ctrl+C left nothing |

While up, in every case: the block in the hosts file, the table, `status` showing one app,
attached, with administrator rights, and a line through `uptest.t.test:5432` coming back.

**What a take-over does to a connection already open** was timed apart: one kept busy (a line
every half second) and one left idle both ended 30 s after the take-over, the time the old agent
gives what is under way; a new connection worked at once. That is the same as for a published
tunnel and is what ARCHITECTURE.md says, but it is worth saying plainly here: **upgrading the agent
ends a database session through `up` half a minute later**, whatever the upgrade's message says
about not dropping a connection.

**Corrected 2026-12-16, in 15c.** "A take-over … while up: carried" above was true only of what
was tried: `up --detach`, and an attached `up` with a connection open through it. An attached `up`
with nothing open was lost by a take-over, four times of four with this phase's release build in
the VM: the old agent left before the command had been told where its `up` went, and the new agent
took it down ten seconds later ("Phase 15c", finding 17). 15b as pushed has this; it was never
released. Fixed in `17d7504`.

The VM's hosts file has the same SHA-256 as before, and no table is left. The trust suite leaves
eight of its agents running each time (its hostile homes are deleted before their pid is read; so
it was before 15b); they were stopped by pid.

### What it costs

Measured 2026-12-16 with `scripts/bench`: the new `up` suite, and `connect` and `memory`; release
builds of 15a (the code of `809c5a0`) and 15b (`cd552ae`) in turns, three rounds, in the VM (static
Linux) and on this Mac. The `up` suite has one machine publish a private TCP app and a second
machine of the same person reach it with `up --no-admin`, while that second machine also publishes
a website (`web2`), so that both of an agent's jobs can be loaded at once. "What reaches" is the
second machine's agent, plus the `up` process where that is its own (15a).

| Memory of what reaches (MB) | Linux, 15a | Linux, 15b | macOS, 15a | macOS, 15b |
|---|---|---|---|---|
| Before `up` (the agent, publishing one website) | 7.20 | 7.40 | 8.63 | 8.67 |
| Reaching one app, idle | 13.7 | 7.57 | 15.4 | 9.17 |
| After the load below | 14.2 | 7.97 | 20.8 | 14.0 |
| After `down` | (process gone) | 7.93 | (process gone) | 14.1 |
| 10 s after `down` | | 7.77 | | 12.9 ±14% |
| Reaching 50 apps | 14.2 | 8.07 | 18.0 | 13.3 ±13% |
| Reaching 250 apps | 15.0 | 9.10 | 19.5 | 14.8 ±11% |

| Through `up` | Linux, 15a to 15b | macOS, 15a to 15b |
|---|---|---|
| Small requests, 16 at once (req/s) | 70,683 ±3% to 69,227 ±5% | 37,590 ±2% to 37,884 ±1% |
| New connections, 16 at once (req/s) | 6,146 ±11% to 7,295 ±3% | 3,896 ±1% to 4,174 ±1% |
| One download (MB/s) | 1,437 ±1% to 1,398 ±5% | 1,539 ±2% to 1,542 ±8% |
| Four downloads (MB/s) | 1,927 ±5% to 1,916 ±3% | 1,863 ±0% to 2,139 ±5% |
| A 1 GiB upload (ms) | 886 ±6% to 911 ±6% | 605 ±3% to 571 ±10% |
| **Sharing the agent** | | |
| A small request to `web2`, nothing else going on (ms, median) | 0.15 ±3% to 0.14 ±0% | 0.10 to 0.10 |
| The same while two downloads run through `up` | 0.16 ±19% to 0.22 ±11% | **0.38 ±5% to 1.32 ±32%** |
| Those downloads (MB/s) | 1,367 ±8% to 1,445 ±7% | 1,854 ±1% to 2,051 ±1% |
| A small request through `up` while two downloads run from `web2` (ms, median) | **0.19 ±11% to 0.31 ±10%** | 2.05 ±21% to 3.51 ±56% |
| Those downloads (MB/s) | 1,505 ±3% to 1,554 ±6% | 2,826 ±1% to 2,776 ±4% |

**What got better.** Reaching apps holds about 6 MB less on both systems, because the second
process is gone: on Linux an agent reaching one app holds 0.17 MB more than one that reaches none,
and 250 apps cost 1.7 MB. New connections through `up` are 19% faster on Linux and 7% on macOS, and
four downloads 15% faster on macOS.

**What got worse.**

- **The two jobs of one agent now wait on each other.** In 15a `up` had threads of its own; now a
  download through `up` and a request to a website the same computer publishes share the agent's.
  On macOS a small request to the website took a median 1.3 ms instead of 0.38 ms while two
  downloads ran through `up` at 2 GB/s; on Linux a small request through `up` took 0.31 ms instead
  of 0.19 ms beside downloads from the website. The other two pairs overlap. This is what two
  tunnels of one agent already do to each other: the same Mac and build, a small request beside two
  downloads on the *same published tunnel*, gave medians of 0.34, 0.70 and 0.85 ms in three runs
  (`traffic` suite, `small_during_downloads`). So `up` now behaves as one more tunnel of the agent
  would, where in 15a it stood apart. It is the price of decision 7. If it comes to matter, the
  reaching role could be given threads of its own inside the agent; that was not built, since
  nothing but a loopback at 2 GB/s has shown the cost.
- **Every agent holds about 0.2 MB more, used or not**: idle, publishing one website, 7.33 to 7.57
  MB on Linux (7.37 and 7.57 with the builds run in the other order); 30 s after the static-file
  load 8.03 to 8.30 (8.00 and 8.53). The program is 0.67 MB larger on Linux (14.19 to 14.86 MB) and
  0.61 MB on macOS. With 15a's share that is about half a megabyte in two phases, on an agent the
  rules want at about 6 MB: it was 7.05 MB before 15a. On macOS the difference is inside the noise
  (9.93 and 9.97 MB).
- **After `down` the agent is not quite back where it started.** On Linux 7.40 MB before, 7.77 MB
  ten seconds after: 0.37 MB stays. On macOS 8.67 MB before and 12.9 MB after, which is that
  system's allocator keeping what it was given, as it does for an agent after any load (9.97 MB
  idle, 17.9 MB after downloads, in the `memory` suite).

**What didn't change.** Small requests, single downloads and uploads through `up` overlap on both
systems. `connect`, which shares the loops: every pair overlaps on macOS; on Linux its downloads
were 8 to 10% faster and its upload 9% faster, nothing slower; its process held 6.80 to 6.60 MB on
Linux and 10.2 to 10.7 MB on macOS. The published path (`memory` suite's loads) showed nothing
beyond the 0.2 MB above.

One thing that looked like a cost and wasn't: in the `memory` suite on Linux the *server* held 15
to 21% more after downloads beside the 15b agent, though 15b changes no line of the server. With
the builds run in the other order the difference changed sides (55.5 MB beside 15b, 63.9 beside
15a): whichever build runs second in a round shows more. It is the order, not the build.

How good the numbers are: the Mac was in use during its runs (a load of 12 to 13), so its ranges
are wide; the VM was quiet. The fixer's own single one-second run had shown 8 ms for the first
bold figure; three rounds of three seconds show 1.3 ms.

Two things about the tools, found on the way and not fixed: `build.sh` writes new programs over
the old ones in place, and macOS then refuses to start them (they were copied afresh for these
runs); and while the VM runs, its port forwarding can hold the benchmark's port on the Mac for a
moment after a run there ends.

### In CI

Pushed 2026-12-16 to the branch `private-client` at the owner's word, and opened as a draft pull
request (number 1) so that CI would run: a push to that branch alone starts none. The first run, on
`d8bebd5`: the Windows lint check passed, as did the dependency check, the images and seven of nine
test jobs. Two failed, each in one test that had never failed in CI before:

| Job | Test | What it was | Now |
|---|---|---|---|
| End to end, macOS | `https_apps`: "Address already in use" | The tests' harness handed out ports from 20,000 to 31,999 and `up` picks its own from the same range. On macOS without administrator rights `up` listens on `127.0.0.1` there, so one test's `up` can take a port another test is about to open. This branch brought the overlap. Not reproduced: it fits the failure and is not proven to be it. | The harness hands out 10,000 to 19,999, and both places say they must stay apart (`2a9d2b3`). |
| Trust, Linux | `nothing_outside_a_served_folder_or_hidden_in_it_reaches_a_visitor`: its control, that a name flipped between a file and a link out of the folder is served as a file at times, saw none in 200 requests | Not caused by anything here that could be found: the branch changes no line of file serving, the data path or the server. Measured on macOS before changing it: 58 to 86 of 200 served and the rest refused, nothing else. The name is a file for a few system calls in each flip, and the agent must resolve and open it inside that. | The flipper holds the file 200 µs every other flip, and the test asks until it has seen both a file and a refusal (at most 2,000 times). The control is stricter: both must be seen. Every answer is still checked for the file outside (`bc50a8e`). |

Both were run again before pushing: on macOS the whole suite (739) and the changed test ten times;
in the VM the five suites, the privileged test three times and the changed test twenty times. All
pass. Whether CI's own machines agree is for its next run to say. One more thing seen on the way and
left alone: `an_agents_connections_carry_on_when_one_is_cut` failed once on this Mac under a load
of 20 (it waits to see the server at three connections, a state that lasts about a second), then
passed in the whole suite and five times alone.

### Known gaps

- With a password on macOS: not run (above). On macOS the helper opens the ports and passes them
  over, where Linux redirects; that path was run only by 15a and the trials.
- No test for the exact moment of finding 3.
- A take-over while the old agent is in the middle of a helper call: reasoned in ARCHITECTURE.md,
  not tried.
- UDP flows aren't carried across a take-over; the next datagram starts a new one.
- An `up` from the 15a build is a process the new `down` doesn't know. 15a was never released.
- The Windows lint check runs in CI, after a push; nothing here has been pushed.

## Phase 15c: built and checked

Built 2026-12-16, after the owner asked whether the pages for private tunnels had been done and,
told that they were this phase, answered "okay keep going through the phase". A fixer wrote it; the
auditor read every changed line, sent it back once with fourteen findings, read the fixes, and ran
what is below. Twenty local commits on `bc50a8e`, **not pushed**: `dcb8d52`, `780c4d1`, `ad631e3`,
`b678ada`, `9f3b074`; after the review `5d62f8a`, `071f1f9`, `6f2a81f`, `cc90d14`, `dc392e4`,
`6a59908`; after the auditor's own runs `3c03174`, `17d7504`, `acf1410`, `5d243d8`; and the Windows
part, `b541986`, `91dfdeb`, `3e272ef`, `a5f5f40`, `06c189c`. **The Windows part has never been
compiled for Windows or run there** ("Known gaps"). What it is and how it works is in README.md
and ARCHITECTURE.md.

### What was built

- **One list.** `GET /api/v1/apps`, the list the Apps page shows, now also answers the pass a
  sign-in gives, as the person it stands for. Each app has its `port` (22, 3389, 5900, or the port
  of the app behind a TCP or UDP tunnel) and `reach` (whether `up` can reach it); the answer names
  the server's domain and whom it is for (`as`). Every answer says the server's protocol version,
  which is how a command that holds only a pass learns that a server can list apps.
- **`magicpipes up` takes its apps from that list.** With nothing typed it reaches every app the
  person may open; names only narrow it. A port after a name (`db:5432`) is refused: the server
  says each app's port. The agent reads the list again every 30 seconds, and at once (at most
  every 10 seconds) when a connection is refused as not found: an app shared later appears, one
  taken away goes, each with a line in the terminal.
- **The domain is approved by the person, once per server.** The first `up` that wants names asks
  "Names under t.example.com will lead to this server's apps on this computer. Continue? [y/N]";
  `--domain` is a script's answer; without a terminal and without it, `up` ends with
  `domain_not_approved` before anything is asked for or written. The approved domain is kept, and
  a server that later says another is asked about again, or not followed while up.
- **The list is checked whole.** At most 1 MiB is read; a name that isn't one label under the
  domain, a name twice, a port that isn't one, a website offered as a port, the server's own name
  as an app, or more than 256 apps refuses the whole list; a kind this version doesn't know is
  left out and counted. While up, a list that can't be followed leaves the apps as they are and is
  said once.
- **SSH machines through `up`.** A pass now also reaches an SSH tunnel, admitted by the same check
  the SSH gateway makes; the person still logs in to sshd itself.
- **Both halves in `list` and `status`**: what this computer publishes and what it reaches, as
  whom, and until when the sign-in lasts. Not up, `list` shows what `up` would reach.
- **`connect` is retired** (decision 9): the command stays hidden and answers "magicpipes connect
  is gone: use magicpipes up db" (`unsupported`, exit 6).
- **One wording on the pages** ("What changes on the server", item 3, as corrected there).
- **`up --no-admin` and `down` on Windows, as the same code.** The command, the agent's reaching
  role, the list, the IPC events, `list` and `status` have no system-specific line in them any
  more. Only what needs administrator rights or a take-over is left to Unix: the helper, the hosts
  block, the redirects, sockets passed between processes, and carrying `up` to a new agent. On
  Windows plain `up` is refused with one line that names `--no-admin` (`unsupported`, exit 6),
  rather than going without names; a restart or upgrade of the agent, which has no take-over
  there, ends `up`, and the attached command says so (exit 5). A build switch
  (`MAGICPIPES_CHECK_UP_WITHOUT_UNIX=1`) compiles `up` in its Windows shape on macOS and Linux, so
  that shape can be linted and tested where there is no Windows compiler.
- **An attached command says `down` before it closes.** A Windows pipe can't close one side alone,
  so closing was no longer enough to ask the agent to go down. The agent reads whole lines from an
  attached command, keeping at most 64 bytes of one: `down` takes it down, any other line reads
  the list again, and the side closing still takes it down.
- **`agent stop` says when it ended an `up`** ("magicpipes up stopped with it: run it again to
  reach your apps.", and `up_stopped` with `--json`): tunnels come back with `agent start`, an
  `up` doesn't.

### What the review found

Fourteen findings: nine by reading, five by looking at the pages and running the commands. All
fixed; the fixes were read and tried again.

| | Finding | Now |
|---|---|---|
| 1 | **A refused API token was presented again and again.** `up` stays up, and every local connection and every reading of the list presented the dead credential; each refusal counts against the address, so a few would lock the person's next sign-in out of the server. | A refused pass is dropped and one new one traded for the token; refused again, or the token itself refused, it is never presented again by that agent. Tested with a server that counts, and tried by hand (below). |
| 2 | `list`, which scripts run in loops, presented a kept sign-in the server had already refused on every run, and waited up to 5 s for the server. | A refused pass is taken out of `connect.json`; the wait is 2 s. Tested. |
| 3 | A refusal quoted what the server sent: a port of 100 KiB went into the error, the terminal and the agent's log. | Refusals quote at most 64 characters of a name and nothing of a port; a server's own message is cut at 300. Tested. |
| 4 | No test for the domain approval, the control the names rest on, nor for a list turning bad while up. | Both tested. `--domain` as the approval is tested as a function only, since the command goes on to ask for a password; it was run in the VM (below). |
| 5 | `status` didn't say as whom, which the plan's "Commands" asks for. | The list says whom it is for; `status`, `list` and `up` say it. |
| 6 | "Signed in until" was read from the kept sign-in even when a token was in use. | It is the pass in use, from the agent. |
| 7 | `status` said "Up: no; magicpipes up reaches the apps you may open" on every computer, used or not. | Says nothing about `up` while nothing is up. |
| 8 | An app named like the server's own host would have pointed the server's name at this computer. | Refused with the list. Tested. |
| 9 | Not written down: what happens to open connections when an app leaves the list. | Written: the agent doesn't cut them; the server closes what it no longer admits. |
| 10 | On the Apps page a tile cut the address before its port: `svc-01.t.example.com:39091` needs 196 px and the box is 127. The port is the part nobody can guess. | The host gives way and the port stays, at every width; the whole address is the tooltip and what the button copies. Measured (below). |
| 11 | "while `magicpipes up` runs on your computer" stood under every tile, 27 times on a page of 30 apps. It was the plan's own wording. | One line above the tiles, only when an address is shown. The plan's table is corrected. |
| 12 | A private TCP or UDP tunnel's own page showed its address with no word on how to use it. | A "TCP clients" or "UDP clients" row, as desktops have. |
| 13 | The approval page had "MagicPipes" above the heading, under a header that says MagicPipes; and "reaches tunnels as you", where everything else says apps. | No eyebrow; "reaches your apps as you". |
| 14 | Without names, `up` and `list` didn't say which app a line was: 25 of 30 lines read `127.0.0.1:25967  TCP`. | Every line starts with the app's name. Tested. |

Read in the fixes and left as they are: the doc comment of one test stands above another
(`main.rs`, tests only); and removing a refused pass from `connect.json` reads and writes the file
in two steps, so a sign-in kept by another command in the few milliseconds between would be lost
and asked for again.

### What the auditor's own runs found

Two more, after the fixes above, both by running what no test in the repository ran.

| | Finding | Now |
|---|---|---|
| 15 | The test with administrator rights (`up_gives_apps_names_and_usual_ports_with_administrator_rights`, run only where `sudo` asks no password) still connected at 15b's typed ports and failed at its first name. Nobody had run it in its 15c form. | It follows the server's ports, and an SSH tunnel keeps a port below 1024 in it (`3c03174`). Run in the VM (below). |
| 17 | **A take-over of the agent lost an attached `up` whenever no connection was open through it**: with administrator rights 4 times of 4, without 2 of 3. The command ended with "the agent stopped, so the apps are disconnected" and the new agent went down ten seconds later. An agent upgrade is a take-over. **15b has it too** (4 of 4 with `cd552ae`): its record above says a take-over carries `up`, and that was tried only with a connection open, which keeps the old agent alive long enough to say where `up` went. | The old agent doesn't leave before the command has been told (at most 10 s); once handed on, its `up` can only end as moved, so it never lets go of a helper that is the new agent's; and a command whose agent goes without a word asks for 2 s whether a new one holds its `up` (`17d7504`). A test takes the agent over six times in a row with nothing open; it fails on the code before. Run in the VM (below). |

(16, 18 and 19 were smaller: a comment in the wrong place, an assertion in that test that asked
`status` a few milliseconds too early, and `status` not saying as whom for a moment after a
take-over.)

And one by reading the Windows part:

| | Finding | Now |
|---|---|---|
| 20 | **On Windows an API token given to `up` goes to whatever answers as the agent.** The command hands the token to the agent, which trades it for passes. On macOS and Linux the command checks who owns the agent's socket. On Windows it trusts whoever answers on the pipe's name, which another user of the same computer can take before the agent starts (SEC-051, open; EXC-11). Until this phase no request to the agent carried a secret, and `connect` kept the token in its own process, so this is new. A browser sign-in sends no secret: the pass stays in `connect.json` (the fixer checked the request's fields, and so did the auditor). Whoever answers as the agent also chooses the addresses the command prints, so could lead the person's clients to a listener of their own; that part is SEC-051 as it was. | **Not fixed; for the owner.** The README's Windows warning, its `up` section and ARCHITECTURE.md say it (`06c189c`), and SEC-051 in the ledger notes that it reaches further. The fix is SEC-051's: a pipe only its owner may open, and a check of who serves it. That is Windows code to write with a Windows machine at hand. |

### What was run

**macOS** (this Mac). At `6a59908`: the lint and dependency checks pass, the whole suite passes
(core 55, server 355 with 3 ignored, CLI 109, end to end 98 with 9 ignored, flood 1, trust 131
with 11 ignored, bench 1 and 2), the release smoke test passes, and so does the sign-in test that
drives a real browser. At `5d243d8`, the last commit: the lint and dependency checks pass; of the
suite, everything but two end-to-end tests of upgrades (97 of 99), which failed while a Linux
build was using the machine: each waits for a freshly copied program to start, and it didn't in
time. Run alone three times with the two take-over tests, all four passed each time. All without
administrator rights: **`up` with a password on macOS has still been run by nobody in its 15b or
15c form.**

By hand on this Mac, against a throwaway server with 31 apps of two people:

| What | Result |
|---|---|
| `up` with six names, an API token, `--no-admin --detach`; then `list` and `status` | "Connected to …, as ann@example.com. 6 apps:", every line starting with its app's name, the longest (40 characters) and a Unix-socket app among them; `status` says as whom and until when |
| The token deleted on the server while up | Connections go on: the pass it was traded for lasts up to 8 hours, as the README says. Deleting a token doesn't stop someone now |
| The account disabled while up, then 14 local connections over 80 s | Each refused at once; `status`: "Sign-in: ended"; one line in the agent's log |
| The account enabled again, a new token, `down`, `up` | Up at once, from the same address: the refusals hadn't locked it out (finding 1) |
| `down` on a computer never enrolled | The agent was gone three seconds later |

**The pages**, saved from that server and looked at in a browser at 1180, 1024 and 320 px, light
and dark, scripts on: the Apps page with 31 tiles never scrolls sideways (1165 of 1165 px, 1009
of 1009, 320 of 320); all 27 addresses show their port at every width (the box is 127, 161 and
77 px wide); the one line above the tiles is 5.41:1 on the dark page and its code 10.13:1. A
private TCP tunnel's page has its "TCP clients" row; with the longest name allowed it wraps at
320 px and nothing scrolls sideways. The approval page has no eyebrow and fits at 320 px with a
35-character computer name. One thing left as it is: at 320 px a tile's address reads `d… :39091`,
the port and almost nothing of the name; the button copies all of it.

**Linux** (the VM, at `5d243d8`): core 55, CLI 109, end to end 99 (9 ignored), flood 1 and trust
131 (11 ignored) pass. The test with administrator rights passes four times of four (names, the
server's ports, an SSH tunnel at port 22 where the VM's own sshd listens on every address, `down`,
the command killed, the agent killed); before `3c03174` it failed at once, and before `acf1410`
twice of three. The new take-over test passes ten times of ten.

The auditor's own runs there, with a real terminal and root rights:

| What | Result | Left behind |
|---|---|---|
| The first `up`, the question answered `n` | "Names under t.test weren't approved for this computer…", exit 3 | nothing; nothing kept |
| Answered `y`, nothing typed | up as the person, the app at `uptest.t.test:38091` and answering | the domain kept |
| A tunnel shared while up, then removed | its name in the hosts file and answering 30 s later, "late is here now: late.t.test:38091."; gone 30 s after its removal, "late went: …" | |
| Ctrl+C | exit 0 in 0.05 s | nothing: the hosts file byte for byte as before, no table, no helper |
| `up` again | not asked again; `down` from another terminal ends it, exit 0 | nothing |
| `--domain other.test` | "the server says its apps' names are under t.test, not other.test; nothing was changed", exit 3 | nothing |
| A computer never enrolled, `--domain t.test`, then the terminal closed | up without a question; exit 0 in 0.05 s | nothing; its agent gone |
| No terminal, nothing approved, no `--domain` | `domain_not_approved`, exit 3 | nothing |
| **One take-over, nothing open**, six times with administrator rights and six without | before the fix lost 4 of 4 and 2 of 3; after it kept 12 of 12: the command stays attached and says nothing | |
| Two take-overs with a connection open, three seconds apart | the same helper process served all three agents; `status` kept as whom and until when; a new connection by name worked after each. The connection opened before the first take-over ended at the second: the probe's agent also publishes the app, and the server keeps two runs of an agent at most, so a third ends what the first was finishing (its log says so). That is the server's rule for upgrades, not `up`'s | |
| A tunnel shared after those take-overs, `up` having named one app | not taken on: the names typed were carried | |
| The agent killed (`kill -9`), three times | "the agent stopped, so the apps are disconnected", exit 5, 0.03 s later | nothing 1.5 s later; `down` then cleared the note it keeps for that |

The VM's hosts file has the same SHA-256 as before, and no table is left. The trust suite still
leaves eight of its agents each time; they were stopped.

**After the Windows part** (which moved about 460 lines between files and changed how an attached
command asks to go down, on every system), everything above was run again:

| What | Result |
|---|---|
| macOS, at the last commit (`06c189c`): lint, the whole suite, the dependency check, the smoke test, the browser sign-in test | all pass: core 55, server 355 (3 ignored), CLI 111, end to end 99 (9 ignored), flood 1, trust 131 (11 ignored), bench 1 and 2 |
| The lint with `up` in its Windows shape, on macOS | passes |
| The end-to-end test that now also checks `agent stop` saying `up_stopped`, 15 times on macOS | 15 of 15. In the fixer's runs it failed once for a reason it didn't capture, and once against a program built before the change |
| Linux, at the last commit: the five suites and the test with administrator rights | all pass: core 55, CLI 111, end to end 99 (9 ignored), flood 1, trust 131 (11 ignored); hosts file and tables as before |
| Linux, at `3e272ef` (before the `agent stop` line): the same, the test with administrator rights three more times, the take-over test ten times, and the auditor's probes | all pass; 4 of 4; 10 of 10; `up` kept through a take-over 12 of 12; the agent killed: said in 0.03 s, exit 5, nothing left, three times |
| **`down` as a line, the connection left open** (what a Windows command does), sent by hand to the agent on Linux | the agent answered `stopped` at once and was down |
| `refresh`; then 5,000 bytes followed by `down` on the same line | still up both times: a long line is no `down`, and no more than 64 bytes of it are kept |
| `down` arriving in two pieces | down |
| The connection closed with nothing said (a killed command) | down within 1.5 s |

The fixer also ran, in the Windows shape on macOS: the unit tests (101 pass), the `--no-admin`
end-to-end tests (3 pass; 4 others fail only where that shape is meant to differ: no helper, no
take-over), and the smoke test (passes). The auditor checked in the libraries' sources the two
facts the design rests on: a Windows pipe whose other end is gone reads as end of file
(mio 1.2.4), and closing one side of one only flushes (tokio 1.54.1).

### What it costs

Measured 2026-12-16 with `scripts/bench`, release builds of 15b (`cd552ae`) and of this phase's
last commit (`5d243d8`) in turns, three rounds a run, in the VM (static Linux) and on this Mac. The
phase touches the server's traffic path in one function (which tunnel a pass may open, per new
connection), and on the client what happens when a connection is opened (which pass it uses, what a
refusal does), not how an open connection's bytes move. So little was expected to move.

| Through `up` (the `up` suite) | Linux, 15b to 15c | macOS, 15b to 15c |
|---|---|---|
| Small requests, 16 at once (req/s) | 67,818 ±4% to 68,985 ±4% | 37,086 ±1% to 37,225 ±1% |
| New connections, 16 at once (req/s) | 7,360 ±5% to 7,405 ±2% | 4,424 ±2% to 4,516 ±1% |
| One download (MB/s) | 1,349 ±5% to 1,341 ±3% | 1,335 ±5% to 1,459 ±8% |
| Four downloads (MB/s) | 1,801 ±6% to 1,814 ±3% | 2,068 ±4% to 2,102 ±1% |
| A 1 GiB upload (ms) | 974 ±18% to 1,215 ±34% | 687 ±14% to 642 ±12% |
| A small request to `web2` while two downloads run through `up` (ms, median) | 0.28 ±21% to 0.28 ±14% | 0.70 ±75% to 0.70 ±69% |
| A small request through `up` while two downloads run from `web2` (ms, median) | 0.30 ±7% to 0.31 ±8% | 0.23 ±22% to 3.82 ±110%; in the other order 5.81 ±75% to 0.36 ±67% |

| Memory of the agent that reaches (MB) | Linux, 15b to 15c | macOS, 15b to 15c |
|---|---|---|
| Before `up` | 7.40 to 7.43 | 8.73 to 8.83 |
| Reaching one app, idle | 7.50 to 7.70 | 9.23 to 9.47 |
| After the load | 7.93 to 8.17 | 13.8 to 13.9 |
| 10 s after `down` | 7.73 to 7.97 | 13.9 to 13.9 |
| Reaching 50 apps | 8.03 to 8.27 | 14.2 to 14.7 |
| Reaching 250 apps | 9.03 to 8.87 | 15.6 to 15.6 |

**Speed is unchanged.** Every pair of ranges overlaps on Linux. On macOS the last line of the
first table is the exception, and it is the measurement, not the build: in each round the median is
either about 0.2 ms or about 9 ms, in both builds (15b: 0.17, 0.27, 0.24, 8.26, 0.22, 8.95; 15c:
0.81, 1.43, 9.23, 0.64, 0.15, 0.30), and a second run in the other order pointed the other way. It
is the cost of one agent doing both jobs that 15b's record describes, and it is no better for this
phase. The bytes of an open connection move through the same code as before.

**What got worse.**

- **An agent that is reaching apps holds about 0.2 MB more** on both systems (Linux 7.50 to
  7.70 MB idle, 7.73 to 7.97 MB after `down`; macOS 9.23 to 9.47 MB): the list it now keeps and
  refreshes, whom it's for, and the pass's end. An agent that only publishes holds 0.03 to 0.1 MB
  more (`memory` suite on Linux, three runs: idle 7.50 to 7.60, 7.50 to 7.60, 7.57 to 7.60 MB),
  which is the larger program. It still goes back down after load (12.8 MB under small requests,
  8.1 MB ten seconds later). CLAUDE.md's "about 6 MB on Linux" was 7.4 MB after 15b and is 7.6 MB
  now, for an agent connected with one tunnel.
- **The program is 0.35 MB larger on Linux** (14,864,840 to 15,217,832 bytes with the Windows
  part) and 0.28 MB on macOS. The server program is 9 KB smaller.
- **The Windows part costs an agent on Linux another 0.2 MB, all of it the program file.** The
  tables above are of `5d243d8`. The last commit (`06c189c`) was measured against it afterwards
  (`up` suite, three rounds, both systems): speed unchanged on both (every pair overlaps but four
  downloads on macOS, 2,092 ±1% to 2,053 ±2% MB/s); memory unchanged on macOS (8.83 to 8.80 MB
  before `up`); on Linux 0.2 MB more at every point (before `up` 7.33 to 7.53 MB, reaching one
  app 7.60 to 7.80 MB, 10 s after `down` 7.83 to 8.03 MB). Looked at apart, an idle connected
  agent of each build three times (`/proc/<pid>/smaps_rollup`): its own memory is the same in all
  three builds (0.73 to 0.78 MB), and the rest is the program file mapped in, which the system can
  drop and read again: 6.64 to 6.73 MB in 15b, 6.75 MB before the Windows part, 6.96 MB after it.
  The file grew by 0.03 MB; what changed is which parts of it a running agent touches, since some
  460 lines moved between files. So of the roughly 7.7 MB an agent on Linux now shows, 0.75 MB is
  memory of its own, as in 15b. If the figure matters, the place to look is the order of the code
  in the program, not what the agent keeps.
- **Not explained: the server after serving static files, on Linux.** In three runs of the `memory`
  suite the server of this phase held more after the static-file load than 15b's: 54.2 to 61.1 MB,
  54.9 to 60.6 MB and 53.3 to 57.5 MB, and 30 s later 51.0 to 60.7, 50.8 to 57.0 and 51.7 to
  54.1 MB. Single rounds run from 47 to 69 MB in both builds, so the ranges overlap in all but one
  line, but the mean was higher each time. A fourth run with the programs mixed showed nothing (the
  old server with the new agent 56.3 MB, the new server with the old agent 55.1 MB), macOS showed
  nothing (42.0 to 43.2 MB, overlapping), and nothing on that path changed in the server or in the
  agent's file serving (the diff was read for it). Every other server line overlaps. Recorded as
  seen; if it matters, the place to start is that suite's static-file step with more rounds.

**`connect` against what replaces it.** The `connect` suite now runs `up --no-admin` where a build
has no `connect`, through the same agent that publishes the app (on Linux, 15b's `connect` to 15c's
`up`): small requests 70,440 ±5% to 70,218 ±2% req/s; new connections 7,003 ±2% to 7,584 ±3%, 8%
faster; four downloads 1,866 ±2% to 1,763 ±3% MB/s; a 1 GiB upload 1,043 ±39% to 718 ±5% ms; **one
download 1,457 ±5% to 1,019 ±0% MB/s, 30% slower.** `connect` was a process of its own; here both
ends of the download are in one agent and share its threads, which is 15b's "the two jobs of one
agent wait on each other" in its plainest form. With `up` in an agent of its own, as when one
computer reaches another's app, a download ran at 1,341 MB/s in the same VM (first table). The
`connect` process held 6.6 MB beside the agent; the agent that reaches holds 8.1 MB in all.

### Known gaps

- **Windows: written, never compiled or run there.** This Mac has no Windows compiler, and getting
  one is a download nobody approved. What was checked instead: every line read; the shared code
  through the whole suite on macOS and Linux; the Windows shape of `up` linted on macOS and its
  `--no-admin` tests and smoke test run there by the fixer; the `down` line sent by hand with the
  connection left open. What nothing here could check: the 18 or so lines only a Windows compiler
  sees (two in `platform.rs` that do nothing there, and the pipe's read and write halves), every
  place where the shared code meets a pipe instead of a socket, and how it behaves when run. The
  first real check is CI's Windows lint, after a push. The second is the release workflow's dry
  run ("Run workflow" on the branch: nothing is published), which builds for Windows and runs the
  smoke test there, now with `up --no-admin`, attached and detached, and `down` in it; that is the
  first time the code runs on Windows. The third is the owner's Windows machine. **Until the first
  two pass, this branch must not be released**: 0.3.0 reaches private apps from Windows with
  `connect`, and here `connect` is gone.

  **2026-12-17:** pushed at the owner's word ("Push it") as `7075306`. CI passed on it, the
  Windows lint included (`Clippy (windows-2022)`), so the Windows part now compiles and lints on
  Windows. It still has not run there: the dry run and the owner's machine are as above.

  **Later the same day:** the release workflow's dry run, started at the owner's word on
  `d4deea8` (run 50164233456, nothing published), passed at its third attempt, and with it the
  smoke test on a Windows runner (`x86_64-pc-windows-msvc`). Read in its log: `up --no-admin`
  attached and with `--detach`, a TCP and a UDP app, an SSH tunnel, a desktop and a VNC app
  reached through it, `down` answering `"stopped":true`, plain `up` refused with `unsupported`,
  and `connect` refused with the command to use. So the first two checks have passed and the
  code has now run on Windows, on GitHub's machine. Not done: a run by hand on a Windows
  machine. The first attempt failed on macOS in the flood test, 152 of 224 requests where it
  asks for 169, with the kernel short of buffers (lead LR-73; the test and the code it runs are
  unchanged by this branch, and the same commit passed it in CI minutes before); the second was
  never given a macOS machine by GitHub.
- **Finding 20** is open, and is the owner's to decide.
- With a password on macOS: `up` in its 15b or 15c form has been run by nobody. The owner ran 15a's.
- The first-time question and `--domain`: unit tests of the decision, and the auditor's runs in a
  real terminal in the VM (above). No test in the suite types an answer.
- The approval page, the Apps page and a private TCP tunnel's page were looked at; a private UDP
  tunnel's page was read as code only.
- At 320 px an Apps tile shows the port and almost nothing of the name.
- Removing a refused pass from `connect.json` reads, changes and writes the file in two steps. Two
  commands doing it in the same moment could undo one another's change; the worst that follows is
  one more trade of a token for a pass.
- A server whose domain the person approved could name an app like the host of the server the
  computer is enrolled with, if that host is under the same domain. Connections to that name on
  this computer would then go to the app. It takes the person's approval of that domain, and it is
  a server they already trust with their apps.
- Two take-overs within 30 s end what the first was still finishing (the server keeps two runs of
  an agent). UDP flows aren't carried across a take-over. Both as before this phase.
- No unit test forces the exact moment the fix for finding 17 guards against (the agent's shutdown
  arriving after its `up` was handed on); the test takes over six times and failed on the old code.
- An agent upgrade from 15b's build to this one while `up` is attached was not tried: 15b was never
  released, and the carried note's new fields are optional.
- The Windows lint check runs in CI, after a push; nothing of this phase has been pushed.

## Phase 15d-1: built and checked

Built 2026-12-17, after the owner read the design, answered its questions ("Yes, every private
app"; "it should match our public domain to, just mark it private"; "Yes, as today") and said
"Start 15d-1". A fixer wrote it; the auditor read every changed line, sent it back twice with four
findings, read the fixes, and ran what is below. Nine local commits on `d4deea8`, **not pushed**,
and not meant for the branch `private-client`, whose pull request shows 15a to 15c: `6b912e3`,
`506e9d5`, `bd7e082`, `a804cf7`; after the first review `6f8e4eb`, `7420a5d`, `570273d`, `4ebc872`;
after the second `d83c471`. What it is and how it works is in README.md ("Your own hostnames") and
ARCHITECTURE.md ("Private registrations").

### What was built

- **A registration can be marked private**, when it is made and never afterwards: a checkbox on
  the Hostnames page, `"private": true` in `POST /api/v1/hostnames`. One column, `hostnames.private`
  (entry 22 of `MIGRATIONS`); a mark that can't be read counts as private. It needs no certificate
  and orders none, under any domain, and shares the limit of 500 with the public ones.
- **It takes ports, SSH and desktops:** `add 5432 --tcp --hostname db.home.example`, and the same
  with `--udp`, `--ssh`, `--rdp` and `--vnc`, under a private registration assigned to the machine
  or its owner (anything else is "not found", as for a website). Such a tunnel is always private:
  `--public`, `--remote-port`, `--allow-cidr` and `--allow-any` are refused. A website there is
  `unsupported` until 15d-2; a port on a public registration is refused.
- **Nothing but `up` reaches it.** No route by hostname, no certificate, and for an SSH machine or
  a desktop no SSH gateway, browser terminal or browser desktop: each answers as for a name nobody
  has. One function decides it (`State::up_only`, failing closed), `publish` applies it, and the
  data plane only reads it. The address shown everywhere is the hostname and the usual port
  (`box.home.example:22`, `pc.home.example:3389`).
- **`up` learns the names from the Apps list:** each app's `host`, to a client that says protocol
  16 (`PROTOCOL_VERSION` is now 16). An older `up` is told `reach: false` for apps it couldn't
  name; an agent asks a server too old for a port's hostname before sending one
  (`server_outdated`).
- **`up` keeps several approved domains** per server, at most 16: the question asked once per
  domain, `--domain` given several times, a domain not approved left out with the command that
  approves it, and none approved while `up` runs. The helper is given the domains as arguments and
  writes only a name that is exactly one DNS label directly under one of them, at most 253
  characters. `addresses.json` keeps `domains`, and `domain` for the version before.
- **One naming rule for every kind:** `--name`, else the hostname's first label when no tunnel
  has it, else a made-up name.

### Where it departs from what the design said

- A new tunnel on a private name is private without `--private` being typed.
- Registering an exact name is refused when a tunnel already at that name doesn't fit it (a port
  under a private wildcard, then the same name registered as public).
- The CLI says its protocol version on every request, so the Apps list can answer by it.
- One run of `up` asks about at most 16 domains (finding 2).
- A label under an approved domain is any DNS label, not a tunnel name (finding 4). This loosens
  the helper's rule in one way: it used to refuse `www.t.example.com` because `www` can't be a
  tunnel's name, and now writes it. It still writes only one label directly under a domain the
  person approved, for an address in `127.77.0.0/16`.

### What the review found

Four findings, two by reading and two by trying a server. All fixed; the fixes were read and
tried again.

| | Finding | Now |
|---|---|---|
| 1 | **An SSH machine or a desktop on a private name still opened without `up`.** `publish` put them where the SSH gateway, the browser terminal and the browser desktop look. Seen on a throwaway server: `/desktop/office` answered 200 for `office.home.example`, the Apps page linked the terminal and both desktops, and `add --ssh` answered `ssh -J`. Only people who may use the tunnel got in, but from any computer, which is what a private name says can't happen. | They answer as for a name nobody has: on the same server and data, 404 for all three pages. The end-to-end test compares each answer with an unknown name's, pages and sockets, and through a real OpenSSH client the gateway says "no such machine" and lists nothing. |
| 2 | **What a server could make `up` ask and say wasn't bounded.** A list may name 256 apps under 256 domains: 256 questions, and messages joining every domain. | At most 16 questions a run, the rest left out and said in one line; messages name three domains and count the rest. Tested with 256. |
| 3 | **A private name's first label had to be free on the whole server**, because the tunnel was named by it: no `db.lab.example` beside `db.home.example`, none for Ann while Bob had a tunnel `db`. | The naming rule websites on a hostname already had, for every kind. `up` finds an app by its hostname or its tunnel's name, and refuses a list with two apps at one hostname. Tested with one first label under two domains, end to end. |
| 4 | **`up` left out `www.home.example`**, `api.`, `mail.` and any label over 40 characters, which the server accepts, and said they were "at a whole domain". | A DNS label, in one function the list check and the helper share. Tested; `www.home.example` is reached through `up` end to end. |

Read and found sound: the mark fails closed in the store and in `up_only`; "not found" still comes
before any rule that would tell a machine about a name that isn't its own; a tunnel can't be
widened to public by registering it again without the hostname; an older client isn't offered
what it can't name; nothing orders a certificate for a private registration (tested with an
authority that would issue one at once); every text from the server reaches a terminal through
`shown()`, and a host that could make a hosts line refuses the whole list; older `addresses.json`
files, an older command and an older agent's carried state still read.

### What was run

All at `d83c471`, the last commit.

**macOS** (this Mac): the lint and dependency checks pass; the whole suite passes (core 55, server
360 with 3 ignored, CLI 117, end to end 100 with 9 ignored, flood 1, trust 131 with 11 ignored,
bench 1 and 2); the release smoke test passes, with a TCP app and an SSH machine at private names
reached through `up --no-admin`; the Windows shape of `up` lints clean. The sign-in test that
drives a real browser was not run: nothing in sign-in, cookies, redirects or CSPs changed.
Without administrator rights throughout, so **names under two domains have not been written to a
hosts file on macOS by anyone**.

**Static Linux** (the VM): core 55, server 360, CLI 117, end to end 100, flood 1, trust 131, and
the test with administrator rights. That one runs `up --domain t.test --domain home.example` and
finds a TCP app at `pg.home.example` and an SSH machine at `box.home.example`, port 22, through
the system's resolver, with each of its three endings; afterwards the hosts file is byte for byte
what it was, and no table, helper or address is left.

**By hand, on a throwaway server on this Mac.** Before the first fixes, signed in as the owner of
the machine: `/desktop/office` and `/desktop/studio` 200, the terminal and both desktops linked
from Apps. After them, on the same data: `/desktop/office`, `/desktop/studio` and
`/terminal/shell` 404, as `/desktop/nobody`; the addresses `shell.home.example:22`,
`office.home.example:3389`, `studio.home.example:5900`; a TCP tunnel at `www.home.example` named
`upbeat-toucan`.

**The pages**, in a browser, light and dark, at 1180, 1024 and 320 px. Hostnames with no
registration, one, and seventeen, one of them a wildcard 205 characters long with a tunnel under
it: the table is as wide as its box at 1180 (1030) and 1024 (959), scrolls inside its box at 320,
and the page never scrolls sideways. A failed registration keeps what was typed and the tick, with
the reason at the top and the field marked; a private one says "Private hostname registered. Its
names lead to tunnels only through magicpipes up." The checkbox is reached with Tab, shows its
focus and takes Space. Apps, Tunnels and a tunnel's page after the fixes, with sixteen tunnels on
private names: no browser link for an SSH machine or a desktop, the address under "SSH clients",
no sideways scroll. The Tunnels table is 3 px wider than its box at 1024 (977 in 974) and scrolls
inside it; the page saved in 15c measures the same, so that is not new.

**Windows:** nothing was run there. It compiles: pushed 2026-12-17 as the branch `private-names`
with a draft pull request onto `private-client`, CI passed on `12da90b`, all nine jobs, the Windows
lint among them (run 50219940601). That is a compile and a lint, not a run; the release workflow's
dry run, which runs the smoke test on a Windows runner, has not been started for this step.

### What it costs

Measured 2026-12-17 with `scripts/bench`, the `up` suite: release builds of 15c (`d4deea8`) and
of this step's last commit (`d83c471`) in turns, three rounds a run, in the VM (static Linux) and
on this Mac. The step changes no code that moves an open connection's bytes: on the server, which
table a private name's SSH machine is found in, and one flag a browser desktop reads when it is
opened; in the agent, a few strings per app. So nothing was expected to move.

| Through `up` | Linux, 15c to 15d-1 | macOS, 15c to 15d-1 | macOS, other order |
|---|---|---|---|
| Small requests, 16 at once (req/s) | 60,787 ±2% to 62,419 ±4% | 36,656 ±1% to 36,410 ±1% | 36,522 ±0% to 36,028 ±1% |
| New connections, 16 at once (req/s) | 6,414 ±2% to 6,623 ±1% | 2,985 ±13% to 3,476 ±12% | 3,224 ±3% to 3,098 ±3% |
| One download (MB/s) | 1,269 ±5% to 1,269 ±2% | 1,265 ±10% to 1,284 ±2% | 1,331 ±1% to 1,405 ±6% |
| Four downloads (MB/s) | 1,727 ±4% to 1,674 ±3% | **2,051 ±3% to 1,876 ±2%** | 1,979 ±2% to 1,941 ±9% |
| A 1 GiB upload (ms) | 1,000 ±23% to 1,081 ±12% | **574.5 ±7% to 639.0 ±1%** | 662.0 ±5% to 563.4 ±9% |
| A small request to `web2` while two downloads run through `up` (ms, median) | 0.33 ±18% to 0.28 ±18% | 0.66 ±87% to 1.07 ±17% | 1.70 ±39% to 1.06 ±76% |
| A small request through `up` while two downloads run from `web2` (ms, median) | 0.34 ±3% to 0.34 ±9% | 0.27 ±68% to 0.32 ±50% | 0.51 ±93% to 0.38 ±72% |

| Memory of the agent that reaches (MB) | Linux, 15c to 15d-1 | macOS, 15c to 15d-1 | macOS, other order |
|---|---|---|---|
| Before `up` | 7.57 to 7.60 | 8.80 to 8.93 | 8.90 to 8.93 |
| Reaching one app, idle | 7.80 to 7.80 | 9.43 to 9.47 | 9.50 to 9.47 |
| After the load | 8.23 to 8.30 | 14.8 to 14.0 | 13.6 to 13.8 |
| 10 s after `down` | 8.03 to 8.07 | 14.8 to 14.1 | 12.9 to 13.6 |
| Reaching 50 apps | 8.30 to 8.37 | 15.3 to 14.8 | 13.6 to 14.4 |
| Reaching 250 apps | 8.83 to 8.93 | 15.7 to 15.7 | 14.4 to 14.7 |

**Speed is unchanged.** On Linux every pair of ranges overlaps. On macOS the first run had two
lines worse outside their ranges (in bold): four downloads at once 9% slower, and the upload 11%
slower. Run again with the two builds in the other order, the four downloads overlap, and the
upload is 17% slower for the *older* build: it goes with whichever build runs second, not with
the code. That is the same effect of order on this Mac that 15c's measurement recorded.

**Memory:** the agent holds 0.03 to 0.1 MB more on Linux (each app now carries its hostname, and
the domains approved are kept), 8.93 MB against 8.83 with 250 apps. On macOS the differences are
inside what the two runs disagree about.

Not measured: the SSH gateway and browser desktops (the `ssh` suite), where the change is one
lookup less or one flag read when a session opens; and a shaped link, since nothing about a
session changed.

### Known gaps

- **Words.** The Tunnels page still says private tunnels "ask people to sign in first", which
  isn't true of one on a private name. The words are 15d-3.
- **Without `--hostname`, nothing changed.** An SSH machine or a desktop under the base domain
  still opens in a browser for the people it is shared with. Which level that is, and how to
  choose the other, comes with the levels (15d-2 and 15d-3).
- **An approved domain is never forgotten** by a command: it stays in `addresses.json` until
  taken out by hand, and at 16 a new one is refused. The README says so.
- **An older release on the migrated database** reads a private registration as a public one:
  it may try to order an exact name's certificate (which fails and backs off), and its SSH
  gateway and browser pages would answer for an SSH machine or a desktop on a private name, to
  the people it is shared with. No roll-back is designed (decision 13).
  *Corrected 2026-12-18: an older server refuses to open a migrated database at all, so this
  can only happen in the moment of an upgrade without downtime while the old process still runs
  ("Merged, and 0.4.0 prepared").*
- **A private name registered as a whole domain** (`example.com`) is left out by `up`, and said,
  as designed.
- **Nothing checks public DNS.** A private name that someone also publishes in public DNS
  resolves there for computers without `up`; the server answers them as for an unknown name.
- The count of names below a domain, which decides how far an application's cookie may reach,
  includes private registrations. That errs on the careful side.
- The end-to-end harness's own build of `magicpipesd` once left the fixer running an old server;
  it rebuilt by hand. Not looked into.
- Not run by anyone: `up` with a password on macOS (so names under several domains there), and
  anything on Windows.

## Phase 15d-2: built and checked

Built 2026-12-18, after the owner said "Start 15d-2". A fixer wrote it; the auditor read every
changed line, sent it back with the findings below, read the fixes, and ran what is below. Local
commits on `12da90b`, **not pushed**: `f7d99bd`, `bd97473`, `c288ed9`, `f350e3a`; after the review
`b66a502`, `dfd05e1`, `cc73c3b`; after the pages were looked at `78f6dfd`, `9cf2daf`, `143d1d2`,
`28ed9ad`. What it is and how it works is in README.md ("Private websites")
and ARCHITECTURE.md ("Private websites").

This step is the server's half. **Nothing opens a private website yet:** the client that listens
on 443 and 80 is 15d-3, and until then `magicpipes up` leaves private websites out and says how
many. What can be seen today is that such a website exists, has its certificate, and answers
nobody on the public side.

### What was built

- **A third level for websites**, `client_only` on the wire (`PROTOCOL_VERSION` is now 17) and one
  column, `tunnels.client_only` (entry 23 of `MIGRATIONS`); a mark that can't be read counts as
  set. Stored, such a tunnel is still `private`: everything that asks "who may use it" is
  unchanged, and the level only decides *from where*.
- **Every website on a private name is one**, without anything typed:
  `add 8080 --hostname wiki.home.example` under a private registration. `--public` there is
  refused, and so is the level for a port, for a website on a public hostname, and from an agent
  older than protocol 17 (`agent_outdated`). An agent may also ask for it under the base domain;
  the command for that (`add --private` with its new meaning) is 15d-3.
- **It needs a certificate the server can present without a public check:** a `[tls.dns01]`
  wildcard over it, a `[[tls.authorities]]` domain, a certificate someone brought, or the files
  mode. Without one, `add` is refused with the reason. A private name is never sent to a public
  CA, whoever asks for its certificate and whenever (finding 1).
- **The public side answers as for a name nobody has**, before any other check: the HTTPS
  listener (no certificate of its own is shown for it), port 80, the sign-in page, and the
  browser terminal and desktop paths. One flag on the route decides it (`Route.up_only`, from
  `State::up_only`, the function 15d-1 added), tested once per request.
- **It is served through `connect`:** the upgrade on the management host that carries a private
  port today, with the person's connect pass. Inside it the server expects a TLS handshake naming
  exactly that website, presents the website's certificate, and serves HTTP with the same code as
  the public listener. Each request is admitted again from the pass and the tunnel (expiry,
  "sign out everywhere", the tags), so a change of access ends it at the next request, and an open
  connection ends on the publish that takes access away. The client's address is the one
  `connect` saw; nothing sent inside is believed about it.
- **Bounded like everything through `connect`:** it holds one of the person's 64 places and one of
  the server's connection permits for as long as it is open, with the public listener's timeouts.
- **Requests from other sites:** besides the rule every tunnel has, a private website takes
  requests that another origin started only when they are top-level navigations, by the
  browser's own Fetch Metadata headers.
- **The Apps list offers it to `up`** from protocol 17, at port 443. An older `up` is told it
  can't reach it.
- **In the client, only words:** `add` says "wiki is private: open https://wiki.home.example while
  magicpipes up is running", `add --json` gains `"up_only": true`, and `up` says how many private
  websites it left out. `tunnels.json` is unchanged (it keeps `private`).
- **On a tunnel's page**, a row "Browsers" with the address and "while magicpipes up runs on your
  computer"; no sign-in or sharing link.

### Where it departs from what the design said

- **One flag, not two.** The design spoke of a level beside the private-name mark. Built, a
  website on a private name and a website asked to be `client_only` are the same thing to the data
  plane: `up_only`. There is no website on a private name that is anything else.
- **HTTP/1.1 only inside the connection.** The design left open whether a browser's HTTP/2 works
  through it; this step offers only HTTP/1.1 there, with WebSockets. Whether HTTP/2 is worth
  adding is for 15d-3 to measure with a real browser.
- **The development CA vouches only for the server's own names.** A throwaway server with
  `mode = "dev-ca"` refuses a private website unless the private domain has a
  `[[tls.authorities]]` entry, which is what the tests use.
- **The 65th connection of one person is `busy`**, as for a private port, not queued.
- **`"up_only": true` in `add --json`** is a new field of the stable output. Whether the three
  words replace it is 15d-3's to decide; until then it stays.

### What the review found

Five findings: four by reading, one by looking at a page. None was a way in from outside: each
needed the machine's owner or an administrator to act first. All fixed; the fixes were read and
tested.

| | Finding | Now |
|---|---|---|
| 1 | **A private name could still be sent to a public CA.** The rule "a certificate without a public check" was tested only when the website was made. Later, the server asks for every website's certificate again (at startup, on every change, at renewal): once the certificate someone brought was removed, or a `[tls.dns01]` domain or an authority left the configuration, it would have ordered the name from Let's Encrypt. The order can't pass, is tried again after every wait, takes from the order budget every tunnel shares, and tells the CA a name the design says nobody outside knows. | The certificate manager itself never starts an order for a name on a private registration, whoever asks: `publish` gives it the names, and such a name with nothing to present gets a failed status that says what an administrator can set up. It doesn't count against the daily allowance either. Tested with an ACME address nothing answers: no order, no order slot taken; the same name registered as public is ordered. |
| 2 | **Connections opened on the public side outlived the website turning private.** The check that ends a long response or a WebSocket when access changes didn't look at the flag, so what signed-in people had open went on from anywhere after the website became reached only through `up`. | That check knows which side a connection came in on and ends it when the website is no longer reached from that side, in both directions. Tested with no clock. |
| 3 | **Registering an exact name over a website under a wildcard still followed 15d-1's rule:** a public registration over a private website was allowed (and asked for a public certificate for it), and a private one was refused with words that were no longer true. | Refused when the tunnel and the registration disagree about being reached only through `up`, with words that say which. Tested both ways. |
| 4 | **Changing a private website by name was refused.** `add 8080 --name wiki --tag team:b`, without `--hostname`, was judged as if the website weren't on a private name: "remove it first", though nobody asked to open it up. | An existing tunnel is judged where it is. The same fix closed the reverse: by name, a website on a *public* hostname of its own could have been made `client_only`, which the rules refuse. Tested. |
| 5 | **The check from outside treated a private website as broken.** Its page invited `magicpipes probe`, which requests every website's address from outside; for this one that can only fail, and two failures open an alert. | The server keeps no result from outside for a tunnel reached only through `up` (so an older probe can't open the alert), drops one kept from before, and shows no "From outside" row; the tunnel list says `"up_only": true` and the probe leaves such a tunnel out. Tested on the control plane, the page's row and the probe's list. |

Read and found sound: on the public listener the flag is tested before the network check, the
reserved paths and the gate, so nothing about the website shows there; port 80 answers alike for
every name; a hidden certificate falls back to what an unknown name gets, and is hidden before
the route is published; inside `connect` the name is checked on the ClientHello, before any
certificate is chosen; each request is admitted from the tunnel id, the flag, the pass's expiry,
"sign out everywhere" and the tags; the place is held until the last upgraded connection ends;
the audit line for a connection is written once in a while per person and tunnel, not per
connection; an agent reconnecting keeps the level; an older agent is told `agent_outdated`
rather than given a level it would misread; the migration adds one column with a default.

### What was run

All at `28ed9ad`, the last commit, unless a line says otherwise.

**macOS** (this Mac): the lint and dependency checks pass; the whole suite passes (core 55, server
370 with 3 ignored, CLI 117, end to end 100 with 9 ignored, flood 1, trust 132 with 11 ignored,
bench 1 and 2); the release smoke test passes; the Windows shape of `up` lints clean. The sign-in
test that drives a real Chrome passes (the gate and the proxy changed, so it had to).
Two runs of the suite before the one that passed did not: see "Known gaps" for both.

**Static Linux** (the VM): core 55, server 370, CLI 117, end to end 100, flood 1, trust 132, and
the test with administrator rights; afterwards the hosts file is byte for byte what it was, and
no table, helper or address is left.

**The new tests.** On the control plane: the level and every refusal, the route and the flag, the
certificate hidden on the public side, the Apps list by protocol, no sign-in; a request inside
counted against the computer that reached it; the certificate rule; the five findings. End to end
(`a_private_website_answers_only_through_up`), with a real server, agent and application: on the
public listener and the sign-in page the website's answer is compared with a name nobody has,
without a certificate for it and with one brought for the whole domain, signed in or not; through
`connect` with a pass and a TLS handshake inside, the application answers and is told who and
from which address, whatever is written inside; another site may link to it and load nothing of
it; another host on the connection, another name in the inner handshake, and people without the
tag get what a name nobody has gets; a person's 65th connection is refused while another person
still connects; a WebSocket and a held connection end when the tag is taken or the person signs
out everywhere, and the pass from before is then worth nothing. A migration test opens a database
from before entry 23.

**By hand, on a throwaway server on this Mac** (development CA, an authority for `home.example`,
at `cc73c3b`): `add 8080 --hostname wiki.home.example` answers "wiki is private: open
https://wiki.home.example while magicpipes up is running"; `--public` there is refused with the
reason; changing it by name works. On the public listener, `wiki.home.example` and
`nobody.home.example` both end the handshake with the same alert; on port 80 both get the same
redirect; the sign-in page answers 404 for both, and 303 for a protected website beside them.

**The pages**, in a browser, light and dark, at 1180, 1024 and 320 px, with fourteen tunnels,
twelve of them private websites and one at a name 63 characters long. A private website's page
has the row "Browsers" with its address and "while magicpipes up runs on your computer", and no
sharing link; the long address wraps inside its row at 320 px. Apps shows the address to copy,
not a link (a link would open nothing without `up`). The Tunnels table is as wide as its box at
1180 (1030) and scrolls inside it at 320; the page never scrolls sideways.

**Windows:** nothing was run there, and nothing of this step is pushed, so CI has not compiled
it for Windows either. The Windows shape of `up` lints clean on this Mac, which covers `up` only.

### What it costs

Measured 2026-12-18 with `scripts/bench`: release builds of 15d-1 (`d83c471`, the same code as
`12da90b`) and of this step's last commit (`28ed9ad`) in turns, three rounds a run, in the VM
(static Linux) and on this Mac. What the step adds to traffic that existed before: on the public
listener one flag tested per request, and at a handshake one more read of a lock when a name has
a certificate of its own. The path a private port takes through `up` has no changed line.

**What a private website itself costs is not measured.** Nothing can open one until 15d-3, so the
double encryption, a browser's connections through `up`, and the reaching agent's memory with
websites are that step's to measure, as the design says.

**Public traffic** (the `traffic` suite):

| | macOS, 15d-1 to 15d-2 | Linux, 15d-1 to 15d-2 | Linux, other order |
|---|---|---|---|
| Small requests, 16 at once (req/s) | 49,039 ±1% to 49,298 ±1% | 63,361 ±2% to 65,777 ±3% | 60,988 ±4% to 59,728 ±7% |
| 64 at once | 54,663 ±0% to 54,721 ±0% | 89,100 ±1% to 87,452 ±4% | 82,357 ±6% to 73,868 ±7% |
| 150 at once | 55,223 ±0% to 54,993 ±1% | **93,492 ±6% to 100,760 ±2%** | 92,733 ±5% to 86,383 ±8% |
| 400 at once | 54,325 ±0% to 54,223 ±0% | 102,221 ±2% to 103,510 ±4% | 101,975 ±5% to 92,450 ±11% |
| New connections, 16 at once (req/s) | 14,967 ±1% to 15,041 ±0% | 11,338 ±1% to 10,919 ±5% | 10,671 ±4% to 10,584 ±4% |
| 64 KiB responses (MB/s) | 1,488 ±1% to 1,479 ±1% | **924.8 ±2% to 963.2 ±2%** | 906.5 ±4% to 922.3 ±3% |
| One download (MB/s) | 2,244 ±1% to 2,205 ±1% | 1,508 ±3% to 1,397 ±6% | 1,504 ±3% to 1,464 ±8% |
| Four downloads (MB/s) | 2,709 ±1% to 2,739 ±1% | 2,219 ±9% to 2,278 ±6% | 2,314 ±2% to 2,311 ±5% |
| A 1 GiB upload (ms) | 571.1 ±2% to 575.7 ±1% | 738.6 ±5% to 716.1 ±4% | 760.6 ±4% to 744.6 ±5% |
| A small request while downloads run (ms, median) | 0.93 ±43% to 0.81 ±77% | 0.30 ±7% to 0.30 ±5% | 0.28 ±20% to 0.32 ±6% |
| The management host, 8 at once (req/s) | 99,783 ±0% to 99,737 ±0% | **96,806 ±7% to 91,185 ±1%** | 87,736 ±7% to 88,987 ±2% |
| Server CPU per small request (µs) | 63.1 ±1% to 62.5 ±0% | 15.8 ±2% to 15.2 ±3% | 16.4 ±4% to 16.8 ±7% |
| Server memory after all of it (MB) | 87.9 ±18% to 112.4 ±35% | 38.5 ±3% to 37.4 ±1% | 38.3 ±2% to 38.1 ±2% |
| Agent memory after all of it (MB) | 41.7 ±3% to 41.8 ±2% | 13.0 ±0% to 12.0 ±15% | 13.3 ±1% to 12.9 ±1% |

**Public traffic is unchanged.** On macOS every line is within 2% and inside its ranges. On
Linux the first run had three lines outside their ranges (in bold): two better, and the
management host 6% worse. Run again with the builds in the other order, every line overlaps and
the management host is equal. The Linux numbers are noisier than 15d-1's: this Mac was busy
with something else while the VM ran (a load of 15 to 26, from file-watching services, not from
these tests), which also failed twenty tests of a suite run at that time ("Known gaps"). The
macOS run was made after the VM was stopped. The server's memory on macOS after the load, 88 MB
against 112, is inside ranges of ±18% and ±35% and was not looked into; on Linux it is equal.

**Private ports through `up`** (the `up` suite; no changed line on this path, measured because
the step touches the upgrade it starts with):

| Through `up` | macOS, four builds in turn: 15d-1, new server, new agent, 15d-2 | Linux, three runs: 15d-1 to 15d-2 |
|---|---|---|
| Small requests, 16 at once (req/s) | 39,456 ±0%, 39,436 ±0%, 39,479 ±1%, 39,459 ±0% | **66,246 ±1% to 62,027 ±5%**; 66,708 ±2% to 61,310 ±9%; 66,549 ±0% to 64,714 ±6% |
| New connections, 16 at once (req/s) | 4,798 ±1%, 4,798 ±2%, 4,826 ±1%, 4,900 ±3% | **6,957 ±0% to 6,700 ±2%**; 7,054 ±0% to 6,881 ±3%; **7,071 ±1% to 6,478 ±4%** |
| One download (MB/s) | 1,544 ±0%, 1,530 ±1%, 1,536 ±1%, 1,524 ±1% | 1,347 ±3% to 1,277 ±3%; 1,354 ±2% to 1,372 ±2%; 1,344 ±5% to 1,365 ±2% |
| Four downloads (MB/s) | 2,262 ±2%, 2,265 ±2%, 2,276 ±2%, 2,268 ±2% | 1,804 ±4% to 1,833 ±7%; **1,819 ±1% to 1,714 ±3%**; 1,804 ±7% to 1,849 ±7% |
| A 1 GiB upload (ms) | 594.7 ±9%, 543.4 ±7%, 531.5 ±3%, 563.8 ±7% | 1,020 ±12% to 1,121 ±16%; 1,221 ±49% to 1,041 ±9%; 938.3 ±12% to 891.3 ±12% |
| Memory of the agent that reaches, idle (MB) | 9.43, 9.47, 9.37, 9.47 | 7.80 to 7.80; 7.80 to 7.77; 7.80 to 7.77 |
| The same, reaching 50 apps (MB) | 14.4, 14.2, 14.4, 14.6 | 8.30 to 8.33; 8.27 to 8.23; 8.27 to 8.30 |

**Through `up`, nothing changed either, but it took five runs to say so.** In the three Linux
runs the new build was slower outside the ranges on four lines (in bold): small requests by up
to 6%, new connections by 4% and 8%. Per round, the old build gave 65,500 to 67,700 small
requests a second nine times out of nine, and the new one between 55,400 and 67,700, five rounds
of nine below 63,000. That looked like the code, on a path with no changed line. Two more runs
were made to find which program carried it, with the old and new server and agent mixed, four
builds in turn. On Linux (four rounds, the Mac still busy) all four overlapped on every line and
the old build dipped as well (60,594 and 61,878). On macOS, after the VM was stopped, the four
builds gave 39,436 to 39,479 small requests a second, within 0.1% of each other, and new
connections within 2%. So the dips were the busy machine, not the build. A first macOS run of two
builds, made while a test agent left by a failed run was still running, had shown the new build
2% slower on small requests; the four-build run after it does not.

Not measured: a shaped link (nothing about a session changed), and everything about a private
website itself, as said above.

### Known gaps

- **Nothing opens a private website yet.** Until 15d-3 one can be made, seen on the pages and
  checked by the server through its agent, and that is all.
- **Words.** `add --private` still means what it meant; the level has no option of its own. The
  Tunnels page still says private tunnels "ask people to sign in first". After `add --no-verify`
  on a private name the command still says "Once its DNS points at the server", which a private
  name never does. All three are 15d-3's.
- **The agent keeps `private`, not the level.** For a website on a private name that is enough
  (the name decides). For one under the base domain that a machine asked to be `client_only`,
  15d-3 has to keep what was asked in `tunnels.json`, or a later `add --private` would be read as
  the old level and refused.
- **An older release on the migrated database** doesn't know the column or the rule, and serves
  a private website as an ordinary private one: on the public listener, after sign-in, from
  anywhere, to the people it is shared with; and on a server that orders certificates it would
  ask the public CA for the name. Read in 15d-1's code, not tried. No roll-back is designed
  (decision 13); going back means removing private websites first.
  *Corrected 2026-12-18: an older server refuses to open a migrated database at all; going back
  means the older release with the backup from before ("Merged, and 0.4.0 prepared").*
- **Browsers without Fetch Metadata** (old ones) get only the rule every tunnel has for requests
  from other sites, not the stricter one.
- **A `connect` upgrade for a website that never starts its handshake** holds one of the
  person's 64 places for up to 10 seconds.
- **Two test runs on this Mac failed for reasons outside this step**, and both passed when run
  again:
  - `up_reaches_several_private_apps_at_once` (from 15b) failed once. `up` prints "Press Ctrl+C
    to disconnect." a moment before it starts listening for Ctrl+C, and the test presses it at
    once: the command then ends by the signal instead of cleanly. A person quick enough would
    see the same. Not fixed here; it belongs with 15b's code on the branch `private-client`.
  - Twenty tests of the trust suite failed in one run because test servers took more than 15
    seconds to start: the Mac was busy (see "What it costs"). With the VM stopped the suite
    passed, 132 of 132. The fixer also saw one failure in that suite that it didn't capture.
- **Every run of the trust suite leaves eight test agents running** (the hostile-server tests
  from the audit don't stop theirs). They were stopped by process id after each run; the
  harness should do it.
- **The test with administrator rights on Linux took 0.6 seconds** here against 66 in 15d-1. It
  did run (the system's log shows the helper started as root and the redirect table read);
  why 15d-1's run was slow was not looked into.
- Small things left in the code: two lines of README.md and ARCHITECTURE.md from the last fix are
  longer than the 120 columns the rest keeps, and in `data/mod.rs` the comment of
  `set_website_site` now sits above a test helper.
- The fixer again rebuilt `magicpipesd` by hand before the suite, because the harness's own
  build once ran an old server. Not looked into.
- Not run by anyone: anything on Windows (and nothing of this step has been through CI).

## Phase 15d-3: built and checked

Built 2026-12-18, after the owner said "Start 15d-3". A fixer wrote it; the auditor read every
changed line, sent it back three times with the findings below, read the fixes, and ran what is
below. Local commits on `33fd381`, **not pushed**: `e194a7f`, `0bcd1ad`, `1f7383e`, `801a979`,
`040926a`, `6d0281c`, `8263810`, `e230494`, `48f2a95`, `751912a`, `8f23e47`, `97f9f72`, `1c9ab15`,
`09d1478`; after the review `5a7dbed`, `997efff`, `362dd40`; after it was run by hand `ff819b6`;
after the owner's decision 15 `d008d07`.
What it is and how it works is in README.md ("Public, protected and private", "Private websites")
and ARCHITECTURE.md ("Private websites in `up`", "The words").

This step is the client's half and the words. **A private website now opens:** in a browser at
its own address while `magicpipes up` runs with administrator rights, and for a program told its
name without them.

### What was built

- **`up` reaches private websites** like any other app: an address in `127.77.0.0/16`, a listener
  the agent owns, and each connection carried byte for byte to `connect/<name>` with the pass. The
  browser's TLS goes through untouched and ends at the server; the agent ends no TLS and holds no
  certificate. With administrator rights the website is at its name and port 443.
- **Port 80 is answered on the computer itself** (`up/plain.rs`): at most 8 KiB of the request's
  head within 5 seconds, then one 308 to `https://<the hostname from the server's list><path>`.
  The `Host` the request sent is never read; the path is used only when it starts with `/`, is
  printable ASCII and at most 2,048 bytes, else it is `/`. At most 64 such connections at once for
  one `up`. Nothing of it reaches the server.
- **The helper** takes two redirects per app (443 and 80 on one address): its cap is 512 entries,
  tested at 512 and 513. Every other check is as it was.
- **Without names** (`up --no-admin`, and Windows before 15f) a website still gets a listener, at an address and
  a port of its own, and `up`, `list` and `--json` (`"needs_name": true`) say that a browser can't
  open it there; a program told the name can
  (`curl --connect-to wiki.home.example:443:127.0.0.1:<port> https://wiki.home.example/`).
- **Certificates from the server's own authority:** the Apps list names the authority's domain for
  such a website (an optional field, to clients of protocol 17, no new protocol number), and `up`
  and `list` say once per authority that a browser warns until the computer trusts it, with the
  address of its certificate. Nothing is installed.
- **The words** (decision 11), from one function, `magicpipes_core::level::Level::of`: public,
  protected, private. `add --protected` is new (behind a sign-in); `add --private` on a website
  now means only through `up`, and is answered `server_outdated` by a server too old for it before
  anything is registered; on a port `--private` is unchanged and `--protected` is refused with the
  reason. A `--tag` alone, or nothing, keeps the level a website had. `"visibility"` in
  `add --json`, `list --json` and the API's tunnel, shared and Apps JSON is one of the three
  words; `"up_only"` stays beside it. What agents and servers send each other is unchanged.
- **Never opened wider in place:** `--protected` or `--public` over a private website is refused
  ("remove it first"), by the agent and by the server; `--protected` with a hostname on a private
  registration is refused with the reason, and what was just created for it is removed.
- **The serving agent keeps the level:** `tunnels.json` gains `up_only` beside `visibility:
  private`, which every release reads as it always did. A server that answers a private website's
  registration, or its registration again after a reconnect, with any wider level gets the tunnel
  withdrawn and removed, and `add` says `server_outdated`.
- **Lines of `MAGICPIPES_TUNNELS` and the Kubernetes annotation `magicpipes.io/visibility`** are
  typed words: `--private` (or `private`) there makes a private website after the agent's upgrade,
  `protected` is accepted, and the agent's log says which level each declared tunnel got.
- **Pages:** the Tunnels page's sentence and its access cell (the word beside the lock), a
  tunnel's page (which options change it; for a private website, that opening it wider takes
  removing it), Shared with you, Tags, Users, the enrollment form and the sign-in pages for a
  tunnel.
- **A fix to 15b's code:** `up` now watches for Ctrl+C before it says to press it. The flaky test
  of the last step's record is gone with it.
- **The trust tests stop the agents they start.** A run leaves none (it left eight).
- **Tests:** a private website through `up --no-admin` with an HTTPS client told the name; the
  words end to end; the test with administrator rights extended to a private website at its name
  on 443 and its port 80; a new ignored test with a real Chrome; the smoke test; the `up` suite of
  `scripts/bench`.

### Where it departs from what the design said

- **Without names a website is listed, not left out.** The design said `up` would list it as
  "needs names" and not offer it. Built, it has a listener and says what it needs, which is what
  makes it testable without administrator rights and on Windows.
- **`--private` on an SSH machine or a desktop without a private hostname** was not in the
  design. First built, it made what it always made, which the words now call protected. The owner
  decided it is refused (decision 15, "The owner's decision" below), and it is.
- **The bench compares a private website with a public one**, not a protected one: the load tool
  can't sign in.
- **The Tags page says "shared tunnels"** where it counted "private tunnels", since a tag now
  admits to protected and private ones alike.
- **`status` lists no apps**, so `needs_name` shows in `up`, `list` and `--json` only.

### What the review found

| | Found | Now |
|---|---|---|
| 1 | The fix for Ctrl+C installed its handlers when `up` started but listened only once it was attached, so Ctrl+C, SIGTERM and SIGHUP were ignored while `up` was still starting: while the agent fetched the list, at `sudo`'s password prompt, and through the whole wait of `--detach` | Every wait from the moment the signals are watched also watches them. The agent takes down a detached `up` whose command was gone before it could be told. A test holds the server's list back and sends each signal |
| 2 | Stopped that way, `up` exited 0, so `magicpipes up --detach && psql …` would carry on with nothing connected | It exits as a shell reported it before: 130, 143 or 129, with nothing on stdout. Stopped once the apps are up, still 0 |
| 3 | No test showed that a server can't widen a private website | A hostile server answers `add --private` with protected and with public, and a registration again after a reconnect with protected: refused, withdrawn, removed. Each new arm was taken out to see its test fail |
| 4 | `magicpipes list` misaligned its table: the column was made for "private" | The column fits its widest word |

Read and found sound: the agent only copies bytes for a website; the port-80 answer (no header
of the request's own can reach the answer, and the redirect can only lead to the website's own
host); the list's checks (a website at any port but 443, or with an authority that isn't a
domain, refuses the whole list); the helper's cap; a take-over carrying both listeners; the
server's own refusal to open a private website wider when an agent that forgot the level asks for
`private`; that no line of the server's data path changed.

### What was run

The macOS checks at `d008d07`, the last commit; the browser tests, Linux and the measurements at
`362dd40`. The two commits between them change how `list` prints a column and refuse one
combination of options before anything is sent; neither touches what was measured.

**macOS** (this Mac, the VM stopped): the lint and dependency checks pass; the whole suite passes
at the first run (core 56, server 370 with 3 ignored, CLI 125, end to end 102 with 10 ignored,
flood 1, trust 133 with 11 ignored, bench 1 and 2), as it did at `362dd40` and `ff819b6`; the
release smoke test passes, with a private website opened through `up --no-admin`; the Windows
shape of `up` lints clean. No process was left. By hand, `add 22 --ssh --private --json` prints
the reason and exits 2. The fixer also ran the SSH and desktop tests with a real Chrome at
`d008d07` (its report, not seen here).

**A real browser** (headless Chrome, both ignored tests): the sign-in to a protected website
passes as before. A private website through `up --no-admin`, Chrome told where its name is: the
page loads at `https://wiki.home.example/` with no sign-in, its own fetch is told who is asking,
its WebSocket echoes; from a page of another origin the link opens it, the background fetch gets
403 and the image is blocked. **Chrome opened 7 connections for the one page** (5 in one of the
fixer's runs).

**Static Linux** (the VM): core 56, server 370, CLI 123, end to end 102, flood 1, trust 133, and
the test with administrator rights: a private website at its name and port 443 through the
system's resolver, answered as the person, and `http://<name>/x?y` answered 308 to
`https://<name>/x?y` whatever `Host` was sent. The hosts file is byte for byte as before, only the
VM's own tables are left, no helper and no agent.

**By hand**, on a throwaway server on this Mac: `add --private` under the base domain, a private
port, a refused SSH tunnel and tag, `list`; and the pages (Tunnels, three tunnels' pages, Tags,
Users, Machines) in a browser, light and dark, at 1180, 1024 and 320 px. The Tunnels table is
1,030 px in 1,030 at 1180 and scrolls in its own box at 320; no page scrolls sideways. A public
tunnel was not among them (the enrollment there doesn't allow one), and the Apps page was not
looked at again.

**Not run:** `up` with administrator rights on macOS (it needs the owner's password), so no
browser has opened a private website at port 443 by its name from the hosts file; anything on
Windows; CI (nothing is pushed). The Windows half of the new signal code is compiled by nothing
here: CI's Windows lint will be its first compile.

### What it costs

`scripts/bench`, suite `up`, release builds, 15d-2 (`28ed9ad`) and 15d-3 (`362dd40`) in turns,
three rounds each. The server's data path didn't change in this step, so the public suite was not
run again.

**What existed is unchanged.** Private ports through `up`:

| | macOS, 15d-2 | macOS, 15d-3 | Linux, 15d-2 | Linux, 15d-3 |
|---|---|---|---|---|
| small requests, 16 at once (req/s) | 36,953 ±0% | 36,987 ±0% | 60,614 ±2% | 56,721 ±13% |
| new connections (req/s) | 4,412 ±6% | 4,291 ±6% | 6,352 ±3% | 6,522 ±2% |
| 1 download (MB/s) | 1,544 ±11% | 1,749 ±1% | 1,344 ±3% | 1,406 ±1% |
| 4 downloads (MB/s) | 1,974 ±3% | 1,953 ±4% | 1,869 ±5% | 1,783 ±8% |
| what reaches, idle with `up` (MB) | 9.37 | 9.50 | 7.77 | 7.50 |
| after load (MB) | 14.4 | 14.6 | 8.23 | 7.93 |

Every speed line overlaps. One line on macOS did not in the first run: a public website's median
answer while downloads run through `up`, 1.8 ms before and 5.8 ms after. Run again in the other
order it was 1.4 ms for the new build and 2.9 ms for the old: it follows the place in the run on
a Mac that gets busier as the run goes on, not the build. On Linux it is 0.32 and 0.30 ms.

**A private website, measured for the first time.** The same application three ways, 15d-3:

| | private website through `up` | public website | private port through `up` |
|---|---|---|---|
| macOS: small requests (req/s) | 35,771 | 49,741 | 36,987 |
| macOS: new connections (req/s) | 4,599 | 14,232 | 4,291 |
| macOS: 1 download (MB/s) | 1,185 | 2,124 | 1,749 |
| macOS: 4 downloads (MB/s) | 1,685 | 2,736 | 1,953 |
| Linux: small requests (req/s) | 45,597 | 57,118 | 56,721 |
| Linux: new connections (req/s) | 5,028 | 10,378 | 6,522 |
| Linux: 1 download (MB/s) | 1,025 | 1,461 | 1,406 |
| Linux: 4 downloads (MB/s) | 1,502 | 2,175 | 1,783 |

Against a public website: 20 to 28% fewer small requests, a half to a third of the new
connections a second, downloads 30 to 44% slower. That is the price of the design: each new
connection is a connection to the management host, an upgrade checked against the pass, and a
second TLS handshake inside the first; every byte is encrypted twice and passes the reaching
agent. Against a private port through `up`, which pays for the first two already, a website is
level on new connections and up to a third slower in bulk. Still more than a gigabit a second for
one download on either system.

**The agent's memory after a private website's downloads.** With the website's lines in the run,
what reaches held 17.3 MB with 50 apps on macOS against 15.3 before this step, and 8.6 against 8.3
on Linux. Run without those lines the two builds are the same (15.1 and 15.1; 15.9 and 15.9 with
250 apps): the 2 MB is what downloads through one more app leave behind on macOS, not something
every agent pays. Whether it goes back after idling was not measured.

Not measured: a shaped link; a private website beside a protected one; many private websites at
once (each has two listeners with administrator rights).

### The owner's decision

**`add 22 --ssh --private` (and `--rdp`, `--vnc`) without a private hostname.** Since this step
`--private` means "only through `magicpipes up`". An SSH machine or a desktop under the base
domain can't be that yet: the SSH gateway and the browser reach it too ("Not in this phase":
turning the browser off for a desktop). First built, the command was taken as before and said
"Protected". The choices put to the owner: (a) *leave it:* old scripts keep working, and the word
typed is not the level made; (b) *refuse it, with the two things that work:* `--protected`, or
`--hostname` under a private name, where it really is private. *Recommended: (b).*

**Decided 2026-12-18: "Refuse it"** (decision 15). Built in `d008d07`:

- The command is refused before anything is sent, as `--protected` on a port is: a usage error,
  exit 2, nothing on stdout even with `--json`, and a message that names both ways out.
- With `--hostname` it is taken, and the server decides as since 15d-1: under a private
  registration the tunnel is private; a hostname that isn't private is refused there
  (`invalid_request`), so a typed `--private` never becomes a protected tunnel.
- `--protected`, a `--tag` alone and nothing typed are as before for these kinds, and tunnels
  already made are untouched (an agent registering again sends no level).
- The help, the README, the skill and ARCHITECTURE.md said these kinds are "always private";
  they say protected now, and the first example of `magicpipes --help` shows `--protected` where
  it showed `--private` with the old meaning.
- Tests: the rule for each kind beside the check, a line of `MAGICPIPES_TUNNELS`, and end to end
  (exit 2, the message, nothing registered).

### Known gaps

- **Chrome opens five to seven connections for one page**, each one of the person's 64 places on
  the server and one of the 64 an `up` carries. About nine private websites open in tabs at once
  use them all, with nothing left for a database; the next connection is refused as `busy`. Inside
  the connection the server speaks only HTTP/1.1 (15d-2); HTTP/2 there would make it one
  connection per website. Not built, not measured with HTTP/2.
- **A `MAGICPIPES_TUNNELS` line with `--ssh`, `--rdp` or `--vnc` and `--private` stops the agent
  from starting after its upgrade.** One refused line fails the whole variable, as every refused
  line always has ("MAGICPIPES_TUNNELS, line N: …"), so that machine's other tunnels are down too
  until the line says `--protected`, which an agent from before doesn't know, or drops the word,
  which means the same to both. For an upgrade note.
- **Upgrading an agent changes what its typed `--private` lines make.** A line of
  `MAGICPIPES_TUNNELS` or an Ingress annotation that says private for a website makes it private
  after the upgrade: no browser opens it without `up`. *(Corrected 2026-12-18: this record said
  here that a server with only per-name certificates from a public CA refuses such a
  registration. It refuses that only on a private name, which no setup from before has. Under the
  server's own domain the website is made, and its certificate ordered as for any tunnel.)* `--protected` is unknown to
  an agent from before, so no line says "protected" to both; a `--tag`, or nothing where the
  machine's default isn't public, means protected to both. The README says the first part; an
  upgrade note should say all of it before a release.
- **Secure DNS in browsers is not tried.** No browser has resolved a private website's name from
  the hosts file here: Chrome was told the address, and the Linux run used a test client. Under
  the base domain a browser that ignores the hosts file reaches the server, which answers as for a
  name nobody has; on a private name it reaches nothing.
- **A private website under the base domain that the server lost** (a restored backup) comes back
  at the machine's default when its agent registers it again; the agent then withdraws it rather
  than serve it protected. It has to be added again by hand.
- **A detached `up` stopped in the instant the agent has said it is up** stays up; the command
  then says to look at `magicpipes list`. The agent notices a command that is gone only at its
  next write, as before this step.
- **SIGTERM sent to `magicpipes` alone while `sudo` asks for the password** leaves `sudo` asking;
  the helper then finds its socket closed and leaves. Ctrl+C reaches both.
- **An older `magicpipes` that rewrites `tunnels.json` drops `up_only`.** The server then refuses
  the wider level it asks for, so the website stays private and the command fails with a reason.
- **Two tests failed once each in the fixer's runs and passed when run again**, both for choosing
  a port, letting it go and expecting it still free: `https_apps` (end to end) and
  `probe::tests::a_port_that_refuses_fails_and_says_so`. Neither is this step's code.
- **Words left as they were:** a private port's closing line says "only you can reach it … while
  magicpipes up runs on their computer"; the README names "step 15d" where a release number will
  belong.
- From 15d-2 and still so: browsers without Fetch Metadata get only the rule every tunnel has; no
  command forgets an approved domain. (What 15d-2's record says of an older release on the
  migrated database is corrected there.)
- Not run by anyone: `up` with a password on macOS; anything on Windows.

## Merged, and 0.4.0 prepared

**Merged 2026-12-18.** The owner said "Push 15d-3" (the twenty commits of 15d-3 went to the branch
`private-names`; CI passed on `bf40c0e`, all nine jobs, the Windows lint among them, its first
compile of 15d-3's Windows code), then "Merge both": pull request 2 into `private-client`
(`5d728a0`), then pull request 1 into `main` (`e216aa3`), with merge commits, so every commit a
record names is on `main`. `main` has the same files as `bf40c0e`; CI passed on `main` too.

**0.4.0 prepared 2026-12-18**, at the owner's word "Prepare 0.4.0". A fixer wrote it; the auditor
read it and checked its corrections against the code. Local commits on `e216aa3`, not pushed:

- `c52d4b7`, the number: `Cargo.toml`, the four workspace packages in `Cargo.lock` and nothing
  else there, and the two image tags in KUBERNETES.md.
- `08b072d`, the words: the README, the skill, KUBERNETES.md, ARCHITECTURE.md and `--help` named
  phases ("step 15d", "before 15c"); they name releases now. And a new part of the README, "From
  0.3.0 to 0.4.0": the server first; the database and going back; `--private` and `--protected`;
  `"visibility"`; declared tunnels before their agent's upgrade; `connect` retired; rolling an
  agent back while `up` runs.

**What writing the note corrected in these records.** The auditor's brief repeated three things
from the records above, and the fixer found two of them wrong in the code:

- *An older release on the migrated database.* 0.3.0 (and any build with fewer migrations)
  refuses to open a database with a higher schema number: `migrate` in `store/mod.rs`, as
  released in `v0.3.0`. So it never serves a private website wider than asked on a migrated
  database, and going back is the older release with the backup from before the upgrade, losing
  what changed since. `magicpipesd --upgrade` makes that backup itself. The one moment an older
  process runs on the migrated database is the hand-over of an upgrade without downtime, which is
  what the migrations' own comments are about.
- *A private website where the server orders a certificate per name.* The refusal ("no
  certificate that needs no public check") is for a website on a private name only. Under the
  server's own domain a private website is made, and its certificate ordered from the public CA
  like any tunnel's, so its name is in the public certificate logs: the README's "Names in public
  logs" says that of every tunnel, private ones too. The description of pull request 2 says the
  wrong thing as well; it is merged and was not changed.
- *One refused line stops the agent* is true of `MAGICPIPES_TUNNELS` only. Ingresses are taken
  one at a time, and only make websites.

**Checked** at `08b072d`, on this Mac: the lint and dependency checks pass, the release smoke
test passes, the Windows shape of `up` lints clean, and both programs say 0.4.0. The suite: core
56, server 370, CLI 125, end to end 102, flood 1, bench 1 and 2 pass; the trust suite failed one
test of 133 in the first run (`a_request_reaches_only_the_tunnel_its_tls_name_and_host_agree_on`:
its test server didn't answer within 15 seconds; the Mac's load was 17 to 24 after the full
rebuild a new version number causes, most of it the system's own indexing) and passed 133 of 133
when run again, and that test alone in 3 seconds. The same kind of failure as in 15d-2's record.
Not run again: Linux, the browser tests, the measurements; nothing they exercise changed.

**Pushed 2026-12-21** at the owner's word, as the branch `release-0.4.0` with a draft pull request
into `main` (number 3, Auto-fix on at the owner's word). CI passed on `78cfe89`, all nine jobs.

**A test that failed once in CI, found 2026-12-21.** When pull request 2 was merged into
`private-client`, CI ran on that branch once more (`5d728a0`, the same files as `bf40c0e`), and
its Linux trust job failed: `a_private_website_answers_only_through_up`, "the control: still
wiki". The auditor had merged pull request 1 while that run was pending, because the files were
those of a commit CI had passed; the failure was seen three days later. The same files passed CI
on `bf40c0e`, on `main` and on `78cfe89`.

- *The cause is the test's own HTTP client.* The test sends several requests on one kept-open
  connection and never waited for the client to be ready for the next; hyper's client then
  refuses the request itself ("operation was canceled"; `client/conn/http1.rs` in hyper 1.12.0,
  "connection was not ready"). The server keeps such a connection open after every answer the
  test asks for (421, 404, 403: no `Connection: close`, keep-alive on). Read in both sources by
  the auditor. A browser waits before it reuses a connection and would have seen nothing.
- *Reproduced* by the fixer on this Mac: 2 failures in 424 runs of the one test before the fix,
  one of them on a request after which the same connection answered 200; 0 in 400 after it.
- *Fixed* in `73c3945`, local, tests only: each request waits until its connection may take it,
  an error says its cause, and every assertion of that block prints what it got with the
  server's log. The property is unchanged: no other host is served on a private website's
  connection, and the control is still on the same connection.
- *Checked by the auditor:* the lint passes and the test passed five times of five. The whole
  suite was not run again here: the Mac's load was 50 to 130 from the system's own software. The
  fixer's report has the trust suite at 133 of 133 and the Windows shape linted.

**Released 2026-12-21.** Each step at the owner's word:

- "Push the fix": `73c3945` and this record's note went to `release-0.4.0`; CI passed on
  `3e02d32`, all nine jobs, the Linux trust job among them.
- "Start the dry run": the release workflow's dry run on `3e02d32` passed: the tests on Linux
  and macOS, the four builds each with its smoke test (on Windows the first of 15d), and both
  images. It publishes nothing.
- "go": pull request 3 marked ready and merged; `main` is `5d5339a`, version 0.4.0, the same
  files as `3e02d32`. CI passed on `main`.
- "Publish v0.4.0": the tag `v0.4.0` on `5d5339a` and the release with its notes (new, changed,
  fixed, upgrading; no `[security]` mark, since nothing after 0.3.0 is a security fix), made by
  the auditor with `gh`. The release workflow's first attempt failed without testing anything
  on macOS: GitHub supplied no macOS machine for 15 minutes ("The job was not acquired by Runner
  of type hosted even after multiple attempts"), the job was cancelled and the builds skipped.
  The auditor ran the cancelled job and those waiting on it again; the second attempt passed
  every job, and the release has its 15 files, the signed `release.json` among them.

**The owner's home server runs 0.4.0** since 2026-12-22, 06:02 UTC, at the owner's word ("Upgrade
the server", once the release workflow had passed). The way 0.3.0 went there:

- A look first, changing nothing: every program there on 0.3.0, and no declared tunnel line that
  changes meaning or stops an agent (none says `--private`, `--ssh`, `--rdp` or `--vnc`).
- The running image kept as `magicpipes:pre-0.4.0`; the checkout brought to `main` (`5d5339a`);
  the new image built in 156 seconds under a watchdog (lowest memory and swap left: 2.2 GB).
- The database backed up (`magicpipes-20261222-060140.db`, schema 21, integrity ok), with the
  row count of each table.
- A rehearsal: 0.4.0 started with no network on a copy of the data with the real configuration.
  It migrated to 22 and 23 and stayed up; every table kept its rows but the two history tables,
  which had 60 and 2 fewer: the server deletes history older than it keeps
  (`store/history.rs`). `hostnames.private` and `tunnels.client_only` are there and set on no
  row.
- The switch: the management host was down 5.3 seconds and a site behind it 6.5, measured from
  another computer. All four agents, still on 0.3.0 (protocol 14), were back with their four
  connections within 3 seconds; five sites answered afterwards, a protected one sending a
  browser to sign in. The log has the two migrations and no warning or error but the four
  "outdated agent" alerts the server now opens for its agents. 39 MB a minute after the start.
- Going back needs both the kept image and that backup: 0.3.0 can't open the migrated database.

**Its four agents run 0.4.0** since 2026-12-22, 06:08 UTC, at the owner's word ("Upgrade the
agents"). The three on the server were recreated one at a time on the image built there; the
fourth, on another machine, got that image copied over, its own kept as `magicpipes:pre-0.4.0`.
Measured from another computer, their sites were down 0.3, 0.3 and 0.6 seconds; the fourth's
two probed sites never failed a request. Each agent says 0.4.0 and holds four connections at
protocol 17; the server closed its four "outdated agent" alerts and logged no error. The
tunnels in the database are the same 14 as in the backup from before, agent by agent. The
fourth agent's list now says "protected" for the eight tunnels it called private. Eight of its
thirteen declared lines are "not ready" because nothing answers at their apps' ports; four of
those weren't registered before the upgrade either, and whether the other four answered before
was not seen (the old container's log went with it).

**The owner's second server and its two agents run 0.4.0** since 2026-12-22, 23:43 UTC, at the
owner's word ("Upgrade it"). It runs in Docker with certificates from files, and its images are
built on the machine itself:

- A look first, changing nothing: server and both agents on 0.3.0, and each agent's one declared
  line says `--public`.
- Both 0.4.0 images built in 612 seconds, the running programs untouched.
- A rehearsal: 0.4.0 with no network on a copy of the data folder with the real configuration
  migrated 21 to 23 and stayed up, every table with its rows (history trimmed, as above).
- The switch: the server stopped, its data folder copied beside it (`data.bak-0.3.0-…`), the
  new image started. Measured on the machine, the management host and both sites were down 16 to
  17 seconds, most of it the old server's stop; on 2026-12-11 it was 8 to 11. Both agents were
  back with their four connections.
- The agents, each after a dry run that named only its own container: recreated one at a time,
  each site answering 502 for about half a second. Both say 0.4.0, protocol 17; the server
  closed its two "outdated agent" alerts and logged no error; the three tunnels in the database
  are the rows of the copy from before.
- Going back needs the 0.3.0 images, which are kept, and that copy of the data folder.

**Not done:** `up` with a password on macOS for a private website, and anything by hand on
Windows.

## Phase 15f: built and checked

**Status, 2026-12-23: built and checked on the owner's Windows 11 machine, on the branch
`windows-test-fixes`, not committed and not pushed. Everything was run there as an ordinary user.
Two things were not run by anyone: the system's prompt for administrator rights, and a helper that
writes the system's own hosts file. macOS and Linux share some of the changed code, and nothing was
compiled there.**

**Since, 2026-12-24: pushed (pull request 4) and in 0.5.0. CI passes on macOS, Linux and Windows
Server 2022, where its administrator job runs the helper that writes the system's own hosts file.
The system's prompt itself still hasn't been answered by anyone.**

### What was tried first

As an ordinary user on Windows 11 (build 26300), with a short script:

- Listening on `127.77.0.12` and `127.77.0.13` at ports 22, 53, 80, 443, 3389, 5432, 5900 and
  5985, TCP and UDP, needs no rights, and a connection to the address is accepted there.
- TCP ports 135 and 445, which Windows holds on every address without sharing, are refused
  (error 10013). UDP on both was allowed.
- Where another program listens at a port on every address and shares it, the app's address at
  that port can still be opened, and a connection to the app's address reaches the app. A
  connection to an address no app has reaches the other program, as on macOS.
- A second program can't take an address and port that a listener holds, with or without
  `SO_REUSEADDR` (error 10013).
- The hosts file is `C:\Windows\System32\drivers\etc\hosts`, UTF-8 with a byte order mark and
  CR LF line ends; Users may read it and only Administrators and SYSTEM may write it.

So the first two rows of the table in "Administrator rights, in one small helper" hold for
Windows, and only the names need a helper.

### What was built

- **The agent opens each app's address and usual port itself**, and a private website's port 80
  (`platform::USUAL_PORTS_NEED_ADMIN` is false on Windows; `reach::open_apps`). An app whose
  usual port can't be had is at its own port, without a name, and `up` says so, as on macOS.
- **A helper for the names** (`up/names_helper.rs`). No handle passes between processes on
  Windows, so the agent makes a named pipe with a random name and says it in the `helper` event
  (a new optional field, `pipe`); the command starts `magicpipes up-helper --pipe NAME --domain
  D...` through User Account Control and sends the agent one byte; the helper connects to the
  pipe. It answers `hello` with the new mode `names`, takes `names` and `undo`, refuses the
  rest, and checks every request with `rules::check`, as the Unix helper does. It takes the
  block out when told, when the pipe closes, and when its session ends, and clears a block left
  behind before anything else.
- **`up --no-names` on Windows needs no administrator rights**: no helper is started and nobody
  is asked. `up --no-admin` there puts each app at its own address now (`127.77.x.y`, as on
  Linux) with a port of its own; before, it was `127.0.0.1`.
- **The hosts block's lines end as the file's do** on Windows (CR LF). Taking the block out
  still gives back the exact bytes, which the tests check for ten shapes of file.
- **IPC 18.** A command on Windows asks for an agent of IPC 18 before `up` without `--no-admin`;
  an older one would answer that Windows has no names.
- **`magicpipes down`** clears a block left behind, and asks at the prompt only if there is one.

### Where it departs from what the design said

- The design had the command hand the helper to the agent. On Windows the agent makes the pipe
  and the helper comes to it, since nothing can be handed.
- `--no-admin` on Windows changed address (above). `--json` says where each app is, as before.

### What was run

All on Windows 11, as an ordinary user, on 2026-12-23:

| | |
|---|---|
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | passes |
| Unit tests | core 53; server 367, 3 ignored; client 109, 1 ignored (it takes half an hour); bench 1 and 2 |
| `tests/e2e.rs` | 96 pass, 16 ignored |
| `tests/trust.rs` | 132 pass, 11 ignored |
| `tests/flood.rs` | 2 pass |
| Release build and `scripts/smoke-test.sh` | pass; on Windows it now runs `up --no-names` and reaches an app at `127.77.x.y` and its usual port |

New or switched on: `up_gives_apps_names_and_usual_ports_on_windows` (six apps at their
addresses and usual ports, ports 22 and 443 among them, port 80 redirecting; names written and
taken out again after `down`, after the command is killed and after the agent is killed; the
file's other bytes and its permissions unchanged; `--no-names` with no helper);
`up_refuses_a_domain_nobody_approved` on Windows; unit tests of the helper's loop, a real pipe
between the agent's side and the helper's, a file replaced in place, pipe names, and starting a
program through the shell and seeing it end.

**How names were tested without the prompt:** a debug build reads `MAGICPIPES_TEST_UP_HOSTS`.
With it, the command starts the helper as it is, with no rights, and the helper writes that file
instead of the system's. A release build ignores the variable. So the tests ran the agent, the
pipe, the helper's loop, the checks and the file replacement, and did not run `ShellExecuteExW`
with `runas`, a helper that is elevated, or the system's hosts file.

### Known gaps

- **The system's prompt and the system's hosts file were not run.** The same test,
  `up_gives_apps_names_and_usual_ports_with_administrator_rights`, does both from a terminal run
  as administrator, where Windows asks nothing; it also asks the system's resolver for each name.
  Nobody has run it. Trying `magicpipes up` by hand, with the prompt answered Yes and then No, is
  not done either.
- **macOS and Linux: nothing was compiled.** `reach.rs`, `mod.rs`, `ipc.rs`, `rules.rs`,
  `hosts.rs`, the Unix `helper.rs` and the admin test changed. The Unix halves were read, not
  built. CI's Linux and macOS jobs will be their first compile.
- **A Windows machine with other users.** Any user there may listen on an app's address, and
  SEC-051 (another user answering as the agent) is still open, so the README's warning stands:
  run it only where every local user is trusted.
- The program isn't signed, so the prompt shows an unknown publisher.
- A block left by a power cut stays until the next `up` that makes names, or `down`. Its names then lead to
  addresses where nothing listens.
- `--detach` still needs `--no-admin`, on Windows too.
- CI has no job that runs the tests on Windows: only the lint and the smoke test.

## Phases 15i and 15j: built and checked

**Status, 2026-12-26: built and checked on the owner's Windows 11 machine, on the branch
`agent-served-apps`, not committed and not pushed. Nothing was compiled on macOS or Linux, and no
real `sshd` or VNC server was used: the machines in every test are stand-ins.**

**Since, 2026-12-27: pushed (pull request 5). CI passes on Linux, macOS and Windows Server 2022,
on the second commit: all twelve checks, `cargo deny` and the administrator job among them. That
run was the first compile of this on Linux and macOS, and the first time the agent's terminal met
OpenSSH's own `sshd` (`plan_b_d_against_a_real_sshd`, which on CI fails where it finds none).
What the first commit's run failed on is under "What was run".**

### What was built

- **15i, a machine only through `up`.** `add --ssh --private`, and the same for RDP and VNC under
  the base domain, is no longer refused (decision 15, reversed at the owner's word). The server
  keeps such a machine out of its gateway, its browser terminal and its desktop pages
  (`State::up_only`), and `magicpipes up` reaches it by name. Protocol 18 carries it; an agent
  withdraws a marked machine from a server below 18 instead of letting it become protected there.
- **15j, a machine's page as an app of its own.** `add <port> --ssh --web` and `add <port> --vnc
  --web`: the agent serves the terminal or the desktop page and connects to the machine itself,
  and the tunnel is an ordinary website, so tags, protected or private, a hostname and `up` apply
  with nothing new on the server. ARCHITECTURE.md, "Pages for machines, served by the agent", has
  the design: an authority of the agent's own for SSH certificates, the host key kept at `add`,
  never public, who is asking taken from the server's two headers.
- **RDP's page is not served by the agent** (`--rdp --web` is an argument error). It needs the
  server-side RDCleanPath step and a 6 MB WebAssembly client. A private desktop over RDP is
  `add --rdp --private` with a native client through `up`. Whether the agent should carry that
  client is the owner's to decide.

### What the reviews found

Four reviews by readers given the code and nothing else: one after each step, a second look at
the terminal after the third, and a last one of the session loops as they ended up. What they
found and what was done:

- The terminal's loop awaited a write to the machine without reading its output, so a paste the
  machine echoed stopped the session for good and kept its place of the 8. Rebuilt to hold one
  write and keep reading; the desktop's relay had the same shape and got the same change.
- Nothing bounded an SSH connection before its login. 120 s without traffic now ends one, in the
  agent and in the server's own terminal, which also closes in a bounded order.
- The login limit counted refusals after the fact, so logins started together all ran. An attempt
  now counts when it starts.
- An address with letters outside ASCII was refused as nobody. Read as UTF-8 now.
- noVNC's files were cached for a day under addresses that didn't change with the build. They are
  under a digest now, and both pages are `no-store`.
- A desktop page served the terminal's files. It serves its own and the one font it names.
- A desktop took messages of 1 MiB. 64 KiB now (noVNC sends 10 KiB at most).
- Nothing bounded a send to a browser that had stopped reading, so its session and place stayed
  for as long as its connection did. 30 s now, for output and pings.
- A good login that ended in the minute after the one it was counted in took a count away from
  that later minute. It is taken back only from its own.
- A machine that closed a session without starting a shell was shown as a shell that exited with
  0. The page now says the machine closed it.

Left as they are, and the owner's to weigh:

- **A desktop has no limit on how often it is opened**, only on how many at once (8 a person).
  The agent relays a VNC login without seeing how it went, so someone the tunnel is shared with
  can try passwords as fast as desktops open, or trip the VNC server's own lockout for everyone.
  The server's own desktop page is the same.
- A session whose paste is on its way holds up to 1 MiB of it: 64 MiB for an agent with every
  place taken, against "the agent stays small".
- A machine that never finishes the key exchange keeps a connection for up to 120 s after its
  login was given up.

### What was run

On the final tree, Windows 11, as an ordinary user:

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- Unit tests: `magicpipes` 159 passed and 1 ignored, `magicpipes-core` 61, `magicpipesd` 369 and
  3 ignored.
- End to end: `e2e` 99 passed (17 ignored), `trust` 133 (11 ignored), `flood` 3, `web_apps` 16,
  `web_vnc` 9, `private_machines` 16. The last three are new, written from the plans in
  `docs/test-plans/` by test writers given the plan and the binaries, not the design.
- `scripts/smoke-test.sh` on release binaries, with its new step for both pages through `up`.
- Two tests were checked against the fault they guard: with the terminal's loop put back to
  writing without reading, `a_large_paste_that_is_echoed_comes_back_whole` failed three times of
  three, and as built it passed 36 of 36 with twelve copies running at once. Before the stand-in
  was changed it failed a third of such runs: the stand-in, itself russh, and the agent's client
  each waited for the other to read. That is the stand-in's fault and not one OpenSSH has, but
  nothing here could show that against a real `sshd`.
- One run of `e2e` in four had `the_system_agent_is_installed_started_by_its_task_and_commanded_with_system`
  fail, right after the machine had been loaded with those 36 copies: the task hadn't started the
  agent within 20 s. Alone, straight after, it failed five times of eight, mostly because `login`
  returned before the system agent had written its pid file; later it passed six of six, and so
  did the last full run. Nothing it runs differs from `main`.
- **Since, 2026-12-27: that was a fault of 0.5.0, found when CI's administrator job failed the
  same way on the pull request.** The agent opened its socket and then wrote its pid file, which
  is synced to disk; a command that started it (`login`, `agent install`) waits for the socket
  and reads the file, and on a busy disk got there first. The pid file is written first now.
  With the machine loaded as before, the test passed eight times of eight. CI's Windows e2e job
  also failed once in `up_gives_apps_names_and_usual_ports_on_windows`, where the test asked
  `icacls` about the hosts file in the moment it was being replaced; the test asks again now.
  And the three new test files weren't on a `tests:` line of `ci.yml`, which CI checks.
- Both pages were looked at in a browser, light and dark, at 1180, 1024 and 320 px.

### What it costs

The agent on Windows is 18.4 MB on disk where 0.5.0 is 14.4 MB (noVNC, the SSH client and the
certificate code), and the server 33.5 MB where it was 32.8 MB. An idle agent's private memory is
5,900 KB, as 0.5.0's is at the same point of the smoke test, and 5,888 KB after both pages and
their files were served (read on the build before the last review's fixes).

### Known gaps

- **A real `sshd` only in CI.** `plan_b_d_against_a_real_sshd` runs where one is installed,
  which is not here; CI's Linux and macOS jobs run it, and it passes there. It covers who gets a
  session and the host key. The paste that is sent back, the login limit and the rest ran only
  against the stand-in, which reads `cert-authority` lines as OpenSSH documents them. Nobody has
  used the page against a machine of their own yet.
- **`scripts/bench` was not run.** `agent/forward.rs` gained a branch for the new target and
  `data/terminal.rs` its bounds; neither is on the path of an ordinary request, and neither was
  measured.
- `cargo deny check` was not run here (not installed); CI's passes. `Cargo.lock` gained one
  line: `russh` as a dependency of two more crates of this workspace, and no new crate.
- **noVNC is now compiled into the agent too.** It is MPL-2.0, unchanged, with its source in the
  repository; release archives carry its license files, the bare binaries that `--upgrade`
  fetches and the container image don't, as was already so for the server. The owner's to accept.
- The server's own terminal still writes to the machine without reading (the fault found in the
  agent's). It got the bounds, not the new loop: it can't be tried against a real `sshd` here.
- An agent older than this one that rewrites `tunnels.json` drops a page's `web` and `host_key`
  and keeps a plain port.
- The page's title shows the machine's address as the agent sees it (`127.0.0.1:22`).
- The headless-Chrome tests and the two that need administrator rights were not run.

## Not yet proven

Settled by 15b ("Phase 15b: built and checked"): a take-over with `up` active, with and without
administrator rights; an agent on a computer that was never enrolled; the agent's memory with the
role added, used and put down again.

Settled by 15c ("Phase 15c: built and checked"): how a command that holds only a pass learns that
a server can list apps (every answer of the list says the server's protocol version); a take-over
with `up` attached and nothing open, which 15b lost.

Shown in part by 15c: that one list read two ways agrees. A test reads the list with a pass and
reaches what it offers, a TCP app and an SSH machine, and is neither shown nor given another
person's app; UDP, a desktop and a VNC app are reached through `up` in the smoke test. No test
walks every kind the list can offer and asks for each.

For the revision of 2026-12-15, none of it tried:

- Level 3 for a website: designed and built since (15d-1 to 15d-3). A machine's "private by
  default" setting now means protected for a website and private for a port. `--private` for a
  desktop or an SSH tunnel without a private hostname was refused (decision 15) until 2026-12-26,
  and makes it private since (ROADMAP.md, 15i).

From before, still open:

- Windows: the system's prompt, a helper that runs with administrator rights, the system's own
  hosts file, and how quickly the resolver sees a change to it. That `127.77.x` addresses and low
  ports need no elevation was tried in 15f, and so was everything else there.
- That 64 connections per person is enough once every app shares them; a database pool or two may
  not leave room. The limit is the server's `connect::MAX_PER_PERSON`.
- 15b with administrator rights on macOS, all of it: `up`, Ctrl+C, `down`, a take-over. On Linux
  each was run; on macOS only the trial's stand-ins and 15a's `up` with Ctrl+C were.
- A UDP app at its usual port on macOS where another program holds that port on every address
  (TCP was tried in the trial; the built helper sets no option for UDP, so the app would get its
  own port and no name).
- Linux systems that label files (SELinux): a replaced hosts file takes the folder's label.
- The Windows lint check, which runs in CI after a push.
