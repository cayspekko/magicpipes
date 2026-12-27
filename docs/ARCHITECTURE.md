# MagicPipes architecture

This document records the design decisions behind Milestone 1, what is deliberately left out,
and how to run the production acceptance test.

## Topology

```text
 public client ──HTTPS/WSS :443──▶ magicpipesd ◀──HTTPS :8443 + Upgrade (outbound)── magicpipes agent ──TCP──▶ 127.0.0.1:8080
                                   │ data plane: TLS (SNI) → Host route → yamux stream ─┐             (one process per user/machine)
                                   │ control plane: registry, SQLite, certs, API/UI      │
                                   └─────────────────────────────────────────────────────┘
```

The agent always dials out. The server never connects into the private network; it only opens
streams *inside* the session the agent established.

## Library selection

| Concern | Choice | Why |
|---|---|---|
| Reverse proxy | **hyper 1.x** (+ hyper-util) | See below. |
| Multiplexing | **yamux 0.14** (libp2p) | Mature, very widely deployed, per-stream flow control (256 KiB window, auto-tuned) gives real backpressure; optimistic stream open (no extra round trip). |
| Agent transport | HTTPS + `Upgrade: magicpipes-mux/1` | Shares the management port (8443, or 443 with the tunnels) with the API, goes through ordinary TLS terminators and firewalls, authenticated with a bearer token before the upgrade. WebSocket framing would only add overhead under yamux. |
| TLS | rustls 0.23 (ring provider) | Memory-safe, dynamic `ResolvesServerCert` for per-hostname certificates; ring avoids a C/CMake toolchain dependency. |
| ACME | instant-acme 0.8 | Low-level async ACME client: lets us control which hostnames get ordered, report per-hostname readiness and back off on failure. `rustls-acme` manages a fixed domain list, which does not fit tunnels being created at runtime. |
| Management API/UI | axum 0.8 | Same hyper stack; server-rendered HTML, no frontend build. |
| Persistence | rusqlite (bundled SQLite) | One file, no service; used only by the control plane. |
| Email | lettre 0.11 (SMTP, rustls with ring) | Dot-stuffing, header encoding and STARTTLS are easy to get subtly wrong. No connection pool: a connection per message, since there are few. Its `idna` brings the ICU tables, which is most of what it adds to the server's size. |
| Allocator (server, static Linux builds) | mimalloc, `secure` | musl's allocator takes a global lock; see "Threads and memory". |
| CLI | clap 4 | |

### Why not Pingora

Pingora (0.9) was evaluated first. Its upstream side is built around connecting to a
`SocketAddr` peer. The custom L4 hook (`PeerOptions::custom_l4`, trait `connectors::l4::Connect`)
has to return Pingora's own `l4::Stream`, which wraps TCP or Unix sockets. Carrying the
connection over a yamux stream inside an agent session would mean wrapping virtual streams in
socket abstractions, or a loopback socket per request. Pingora also runs its own server and
runtime model (`run_forever`), which makes sharing one Tokio runtime with the control plane,
the agent gateway and axum awkward. Its TLS integration targets static or callback certificates
through BoringSSL/OpenSSL, with rustls still maturing there. And it had six RustSec advisories
at the time of evaluation: two critical request-smuggling issues in March 2026, plus HTTP/2
issues in Oct 2026 fixed in 0.8.1.

With hyper, the upstream is simply `hyper::client::conn::http1::handshake(stream)` over the
yamux stream: a correct HTTP/1.1 client connection, which later requests reuse (see "Upstream
connection reuse"), and `hyper::upgrade` on both sides handles WebSockets. Header parsing, chunked coding and upgrades stay in hyper; the
proxy logic (≈300 lines) only routes and rewrites hop-by-hop and forwarding headers.

## Upstream connection reuse

An HTTP request goes over an HTTP/1.1 connection to the agent, which the agent connects to the
application. Opening one per request cost a stream round trip, a TCP connect and, under load,
the agent's local ports: every closed connection to the application holds its port for about a
minute, which capped one tunnel at roughly 470 new connections a second (the 2026-11-03
benchmark against kiku also showed half of Caddy's throughput). So `data/pool.rs` keeps idle
connections:

* A connection returns to the pool once its response has been read to the end; a response cut
  short, an error or a timeout closes it instead. hyper decides whether the connection can carry
  another request (`SendRequest::ready`), so `Connection: close` from the application is honored.
* A pooled connection is reused only for the same tunnel, on the same agent session and tunnel
  version (`Route::version`, bumped when the tunnel's settings change), so a reconnected agent or
  a re-registered target starts over, while changes to other tunnels cost nothing. Local settings
  the server never sees (a static site's `--no-list`) end the agent's HTTP and
  static-file streams for that tunnel (`Entry::ended`), so the server's next request opens a
  fresh one rather than reaching the old settings.
* If the application closed an idle connection just as it was taken, hyper hands the request
  back unsent (`try_send_request`) and it goes over a new connection; a request is never sent
  twice.
* Upgrades (WebSockets) and the agent's readiness probe get a connection of their own, as before:
  an upgrade keeps its stream, and the probe checks that the agent opened a stream for it.
* Requests from different visitors take turns on a connection, as behind any reverse proxy, so
  applications must not tie authentication to the TCP connection (NTLM-style).
* Bounds: at most 224 idle connections per tunnel for each of its agent's connections, 1,792 at
  most (as many as can be in flight, or a busy tunnel closes connections only to reopen them,
  until the agent runs out of local ports), and 4096 in total, each idle for at most 4 s (shorter
  than most applications' keep-alive), swept every 2 s. A connection idle on any of the agent's
  connections serves the next request (`MuxHandle::same_group`). Idle connections count toward
  their connection's 224 data streams but not toward any client's 64; a request holds its client's
  place until its response body is done. When the streams are used up, idle connections on the
  connection that needs one are closed to make room, for pooled requests, WebSockets and port
  connections alike.
* **Connections on their way back.** A connection holds its stream from its request until the
  task that puts it back has run, a moment after the client has its response. Under load that
  moment adds up: with 150 clients on a busy 4-core VM, refusals (`agent_busy`) were logged with all
  224 streams in use, none idle, and 96 to 147 connections finished but not back yet, a few per
  million requests. So each agent counts them, across its connections (`MuxHandle::lend`,
  `came_back`), and a request that finds the streams used up and nothing idle waits for one to come
  back on any of them (1 s at most), then picks again: a pooled request takes it, and anything
  else closes it for room. More tries at closing idle ones
  (40 instead of 3) had changed nothing, since there were none. The count is a few atomics on the
  session, and wakes anyone only when someone is waiting on that session: a first version kept it
  in the pool, under a lock every request took twice, and woke waiting requests whenever any
  agent's connection came back. Measured with 150 clients, 50 runs per build on the Linux VM:
  refusals went from 71 (in 11 runs) to none, at the same rate (131,200 against 129,600 requests a
  second, ±3%), and the traffic suite didn't move. On macOS small requests from 16 clients were 3%
  slower with either version, at the same server CPU per request; nothing else moved.

## Data plane vs control plane

* `magicpipes-server/src/data/` is the data plane: public listeners, `RouteTable` lookup, proxying
  and stream bridging. It reads an immutable `Arc<RouteTable>` snapshot (one read lock to clone
  an `Arc`). It never touches SQLite, the API, or the control plane's mutex.
* `magicpipes-server/src/control/` is the control plane: the registry (`registry.rs`: tunnels,
  ports, readiness checks), agent sessions (`sessions.rs`), validation, persistence, certificate
  readiness and views for the API/UI (`views.rs`). Every mutation writes SQLite and then
  *publishes* a whole new `RouteTable` to the data plane (`DataPlane::publish`). That is the only
  interface between the two planes.
* `authz.rs` holds the one access decision, `authorize(principal, action, resource)`, used by
  both planes. Principals are the admin token, agents and anonymous public clients; actions are
  discover, connect and manage. The control plane checks it for every registry operation and
  filters every view with it. Each route carries an `AccessPolicy` (network allow-list, then
  `authorize`), which the data plane checks per HTTP request, TCP connection and UDP flow.
  Users and tags extend the same table ([USERS.md](USERS.md)); a check never bypasses it.
* `control/directory.rs` keeps who owns which agent and which tags everyone holds in memory,
  reloaded (`ControlPlane::refresh`) after every change to users, tags, rules or agents, which also
  republishes. Each `RouteTable` carries the active users with their current tags, so the data
  plane decides private-tunnel access without the database, and a revocation applies on the
  next request. A reload that fails fails closed: the copy in memory loses everyone's tags (who
  owns which machine and who is disabled stay as last read), so private tunnels admit nobody and
  sessions carry no tag until a reload succeeds, which the 5-second tick retries.
* Tag rules (`control/rules.rs`): a user's tags are those assigned plus those rules give, worked out
  when the directory loads: from `user_rule_matches` rows newer than `session_max_age_secs`, and
  from email-domain rules against confirmed addresses. A single sign-on carries the claims rules can
  use (`oidc::Person::claims`, bounded), and replaces that source's matches in one transaction;
  only a change in what matched refreshes. A sign-in asks for what rules want (UserInfo, GitHub's
  `read:org`) only when a rule wants it. The hourly prune drops stale matches and refreshes, so a
  group's tag can't outlive a session's age by more than an hour, however the person signs in.
* Sign-in codes (`totp.rs`, `control/totp.rs`, `mgmt/codes.rs`): TOTP keys sit in `totp`,
  AES-256-GCM-encrypted under the `session-key`-derived key with `totp\0<user id>` as associated
  data (`Signer::encrypt_for`); recovery codes as SHA-256 digests. A right password for such an
  account returns `SignedIn::Code`, an HMAC-signed note (`k~user~issued~expires`) carried in a
  `SameSite=Strict` cookie, and `finish_with_code` makes the session. Using a code is one
  conditional `UPDATE` on `last_step`, so two requests with the same code can't both win. Wrong
  codes go through a second `AccountLimiter` (5 per 15 minutes per account) as well as the
  per-client limiter. None of this is on the data plane.
* Single sign-on past the sign-in (`control/sso.rs`): a session an OpenID Connect provider signed
  in keeps its source and the provider's refresh and ID tokens, AES-256-GCM-encrypted under a key
  derived from `session-key` (`Signer::encrypt`), in `sessions.tokens`; only sessions with a refresh
  token get `checked_at`. A task on the control threads wakes every quarter of `sso_recheck_secs`
  (5 s to 5 min) and trades the refresh token of each session due, 500 a round, 8 at once, through
  the same small client as the sign-in (4 s each). `invalid_grant` ends the session and clears that
  provider's rule matches; a provider that can't be reached is tried next round. Signing out reads
  the session's ID token for the provider's `end_session_endpoint`, and leaves through a page of
  ours, since a form's redirect can't leave the management host. With `disable_idle_after_days`,
  the hourly prune disables, in one transaction, accounts with no password and an outside identity
  whose `users.vouched_at` (a single sign-on, a re-check the provider answered, an administrator
  enabling them) is older, marking them `disabled_reason = 'idle'`, then refreshes once. The next
  single sign-on through a known identity clears that in the same transaction that records it, so a
  sign-in and the sweep can't leave a session for a disabled account.
* Private tunnels (`data/gate.rs`, `tunnel_auth.rs`): the management cookie never leaves the
  management host, so a private tunnel's host gets its own signed cookie (`__Host-mp_tunnel`,
  HMAC-SHA256 with `data_dir/session-key`) through a redirect to `/auth/tunnel` and a one-time,
  60-second code bound to a state cookie. The code and the cookie name the host and the tunnel id
  (`tunnel_auth::tunnel_scope`), so a name's next tunnel admits nobody on what was issued for the
  earlier one: everyone signs in to it, and its first sign-in clears the browser (SEC-027). The redirect goes only to a request the browser marks as
  a top-level navigation (`Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document`, or none of these
  headers), and the state cookie's value is an HMAC of host and nonce (`Signer::state`), so no page
  script or application can start a sign-in whose state it made. Every request rechecks the cookie
  against the current table; the proxy strips MagicPipes' cookies from requests, drops an
  application's `Set-Cookie` for any of them (`gate::drop_our_set_cookies`), and adds
  `X-MagicPipes-User`. Upgraded connections watch the table's generation and close when their
  user loses access, and when the cookie they were opened with expires; so do browser terminals
  and desktops at their session's expiry, and `connect` connections at their pass's
  (`terminal::until`, one timer each, which their own limits bound; SEC-032). A private tunnel's
  ordinary response ends the same way, without a task or timer: its body (`proxy::Admitting`)
  checks the cookie's expiry at each frame it passes on, and the visitor's access after a
  publish, and fails (cutting the connection) at the first frame after either ends, so a stream
  the application has stopped sending ends at its next frame or its idle timeout (SEC-035). A
  public tunnel's response that began before the tunnel turned private runs to its end. The exchange also sets `__Host-mp_cleared`, an HMAC of host and tunnel id
  (`Signer::cleared`): the sign-in redirect sends `Clear-Site-Data: "cache", "storage"` only to a
  browser without a valid one, so a name's next holder (a new tunnel id) clears what the previous
  one left, and a tunnel's own application keeps its storage after the first sign-in. A request
  for a service worker script (`Service-Worker`) from such a browser gets a worker that unregisters
  itself. `/.magicpipes/logout` clears the cookie only for a `POST` with `Sec-Fetch-Site:
  same-origin`, or without it, with the tunnel's own `Origin` or none (a browser without Fetch
  Metadata, or a client that isn't a browser; SEC-033); anything else gets a page with a sign-out
  button, whose `Referrer-Policy: same-origin` makes its form send its real `Origin`.
* **The edge rule** (SEC-013, the owner's choice of 2026-11-30). Every tunnel under the base domain
  is same-site with every other, so `SameSite=Lax` doesn't stop a page on one tunnel from sending
  another private tunnel's visitor's cookie with a `POST` or a WebSocket handshake. Once a private
  tunnel admits a request (`gate::check`), the proxy refuses it with `403 forbidden` when
  `gate::from_another_origin` says a browser sent an unsafe method (anything but `GET`, `HEAD`,
  `OPTIONS`, `TRACE`) or an upgrade from another origin: `Sec-Fetch-Site: same-site` or
  `cross-site`; without Fetch Metadata, an `Origin` other than `https://` and the request's
  authority (`null` included). `same-origin` and `none` pass, as does a request with neither header
  (not a browser). It reads only headers and the route's `cross_site` flag: no lock, no database.
  The flag is the tunnel's opt-in (`add --allow-cross-site`, wire field `RegisterTunnel::cross_site`,
  optional, absent from older agents; column `tunnels.cross_site`, migration 20, default off), so a
  tunnel from an older agent or from before the migration has the rule on. An older server ignores
  the field and has no rule. Public tunnels have no sign-in to borrow, and the rule doesn't apply.
* `certs/` belongs to the control plane. The `CertResolver` it fills is read by the TLS
  acceptors in the handshake; issuance never happens on the request path, and only for
  hostnames the control plane authorized.
* `gateway.rs` authenticates agent connections (control plane), runs the session, and attaches
  it to the registry, which republishes routes that now point at the session.
* Per-route counters (`RouteStats`, atomics) are written by the data plane and read by the
  control plane for status display.

A slow database write or UI render holds only control-plane threads (see "Threads and memory").
Established streams hold their own yamux stream and are not affected by later route changes.

The agent is split the same way: `agent/session.rs` (control: connect, authenticate, ping,
reconnect, RPCs, restoring registrations) and `agent/forward.rs` (data: stream header, connect
to local target, bidirectional copy). `agent/ops.rs` sits on top of both.

## Threads and memory

The server has two Tokio runtimes (`main.rs`), because the control plane blocks: SQLite (with a
5 s busy timeout and, by default, an fsync per commit), the registry mutex, building route tables.

* **Traffic threads** (one per core) own every socket: listeners, TLS, public connections,
  management connections, and each agent's yamux session. Nothing on them waits on the database.
* **Control threads** (`CONTROL_THREADS`, 2) run management handlers, agent RPCs, certificate work
  and the control plane's timers. Writes go one at a time anyway, so more threads wouldn't speed
  them up, and they would compete with traffic for processor time.
* The crossings are few. `mgmt::serve_mgmt` runs each management request's handler on the control
  threads while its connection stays on the traffic threads. Control-plane code that creates
  something for the data plane (a port's listener, an agent's session) goes through
  `on_traffic_threads`, because a Tokio socket belongs to the runtime it was created on and a
  spawned task stays on it. A socket on the control threads would stop moving whenever they block.

Measured with 2 traffic threads, 1000 tunnels and 8 clients changing a tag in a loop, a tunnel on
Linux went from 696 to 67,600 requests a second, and from 23 ms to 0.2 ms at the median. Before
this split, a stuck database stopped all tunnels (`a_stuck_database_does_not_hold_up_tunnels`).

SQLite stays at `synchronous = FULL`: losing the last commits to a power failure could bring back
a revoked token, and with commits off the traffic threads their cost no longer reaches tunnels.

An agent holds a few connections (protocol 9; 4 unless configured, below), each a yamux session
shared by the streams placed on it, and three things decide how well each carries them
(`magicpipes-core/src/mux.rs`):

* **Batched writes** (`Batched`, 64 KiB per session). yamux writes a frame's header and body
  separately and flushes after each frame, which over TLS is two records and two system calls per
  frame. Frames are collected instead, and go out when yamux reads next, which it does only once it
  has nothing more to send. A full batch goes out at once.
* **64 KiB copy buffers** (`COPY_BUFFER`, per direction, so 128 KiB per bridged or forwarded
  connection instead of 16; at most about 29 MB per session on each end at 224 streams).
* **A limit on the kernel's send queue** (`SEND_QUEUE`, `TCP_NOTSENT_LOWAT`, 128 KiB; Linux on both
  ends, and macOS agents). Unlimited, it grows to about 4 MB, which on a slow link is seconds of a
  download that every other request on the session has to wait behind.

A session ends on the first I/O error of its connection, and with it every tunnel of the machine
until it reconnects. One error isn't the connection's fault: ENOBUFS, a passing shortage of the
kernel's network buffers, which one public tunnel flooded in both directions caused on macOS
(SEC-088). Every connection the server's listeners accept, and the agent's to the server, is
`mux::Patient` directly around its TCP stream: a read or write failing with ENOBUFS waits 5 ms,
doubling to 200 ms, and tries again, for up to 10 s, before the error stands. It sits below TLS
because rustls has taken the bytes it was given by the time its socket fails, so only the socket's
own write can be repeated. A session that does end on an error says why at the default log level:
the server's `agent connection failed` and the agent's `the connection to the server failed`
(`MuxHandle::failure`).

### Several connections per agent (protocol 9)

One connection was one queue for everything an agent carried, capped at 224 public streams, and its
loss took the agent offline until it reconnected. Now an agent holds several, each a session of
its own (`agent/session.rs` "lanes"; `control/sessions.rs` `Link`; `data::AgentLink`):

* **Equal, not primary and spare.** Any connection carries RPCs; each pings, and reconnects with
  its own backoff. The agent is online while one is, and re-registers its tunnels only when it
  comes back from none.
* **Kept together by instance.** Every connection carries `x-magicpipes-instance`, random per run
  of the agent. The server keeps one instance's connections together, up to
  `agents.max_connections` (default 4, at most 8, answered with 409 beyond); a connection with
  another instance, or none (an agent before protocol 9), replaces them, as the newest connection
  always did. An older server lets each new connection replace the last, so an agent opens more
  than one only once a connection has told it the server's protocol.
* **Refused for room, never for good.** A lane answered 409 while the agent's other connections
  serve goes on with fewer and asks again after 1 minute, doubling to 10 (±20%), or at once if the
  others go. With none open, a 409 means the server still counts connections that are gone (after
  a network change, until their pings stop for `session_timeout_secs`), so the lane retries with
  the usual backoff, and the agent shows itself connecting with that reason. Giving up there left
  an agent offline until restarted (LR-77).
* **Placement.** A new stream goes on the open connection with the fewest data streams in use
  (`AgentLink::pick`, an atomic read per connection). Streams stay where they're opened: a lost
  connection ends its own streams, and the next requests go on the others.
* **What counts per connection and what per agent.** yamux limits streams per connection, so each
  keeps its own 224. A client's share (64) and the pool's connections on their way back count
  across the agent's connections (`MuxHandle::join`, `same_group`), so one client can't take more
  because there are more connections, and a connection coming back on one wakes a request waiting
  on another, which then picks again.
* **Cost:** each connection holds a 64 KiB write batch and TLS buffers at each end and pings every
  15 s, and may buffer up to 128 MiB of receive window on the server, and about 56 MiB above it
  (see the known costs below).
* **Measured** (2026-11-10, traffic suite against one connection, 3 rounds). Static Linux, 4-vCPU
  VM: 4 downloads at once +47%, 4 raw-port streams +102%, small requests during downloads 1.91 ms
  to 0.28 ms, 400 requests in flight served in full at 117k/s where one connection turned away a
  third (`agent_busy`); small requests at 16 to 150 clients and CPU per request within noise (-4%
  to +4%), agent memory after load unchanged (about 10 MB). macOS: downloads +30%, raw ports +60%,
  small requests during downloads 3.6 ms to 0.45 ms, but small requests at 64 and 150 clients -5%
  and CPU per request +8% (server) and +12% (agent), since each connection batches only its share of
  the frames. Two connections gave about half the gains (Linux: downloads +33%, raw ports +51%,
  small requests during downloads 0.89 ms), so the default is 4. Over a shaped link (`wan` suite,
  20 Mbit/s, 15 ms each way, a 200-packet queue shared by all the connections, as a home router's
  would be): a small request during a download 339 ms to 207 ms; with 0.5% of packets lost, 358 ms
  to 34 ms (about the bare round trip), since a lost packet stalls only its own connection, and
  small requests from 16 clients +7%. Single downloads and requests alone were the same.
* **Tests:** `streams_go_where_an_agents_connections_have_room` (placement, waiting across
  connections), `an_agents_connections_stay_together_up_to_a_limit` (joining, the limit,
  replacing), `several_connections_carry_more_than_one_can` (300 requests held open: 224 with one
  connection, all with four; one client still 64),
  `an_agents_connections_carry_on_when_one_is_cut` (a relay cuts one, then all) and
  `an_agent_refused_for_room_on_every_connection_comes_back` (the server still counts all four).

The server's static Linux builds use mimalloc rather than musl's allocator, which takes a global
lock around every allocation. In `secure` mode (guard pages and encoded free lists, since this
process faces the internet and holds C code; about 2% slower than without). It's musl only:
macOS's allocator measured the same, and it isn't for the agent, whose memory after load went from
6 MB to 130–460 MB with it, because the blocking threads of a static site's traffic leave their
heaps behind. On the server it costs memory too: about 30 MB idle instead of 10, and up to about
100 MB kept after heavy load instead of 10.

Fast uploads show it most (measured 2026-11-15 with production's x86-64 image, mimalloc 3.3 through
`libmimalloc-sys` 0.1.49, on one host with an internal Docker network). One 300 MB upload at about
500 MB/s left the server at 69 MB, and six 50 MB parts at once at 97–112 MB, with a high-water mark
of 102–140 MB over four runs; mp.applegate.us went from 62 to about 207 MB after uploads to an S3
store behind a tunnel. It isn't data held up on its way: the agent stayed at 1–2 MB, and on macOS
the server's high-water mark through a 300 MB upload at 1.5 GB/s was 22 MB. It's memory a worker
thread freed for another (a chunk read on one, dropped on the other), which mimalloc keeps until
that thread allocates again, and an idle one doesn't. Repeated rounds don't keep adding to it.
Smaller yamux windows wouldn't change it, and can't go below 256 KiB per stream anyway (64 MiB per
connection at 256 streams). `MIMALLOC_PURGE_DELAY=0`, which returns freed memory at once, gave
about 16% lower high-water marks and 24% less afterwards, in four alternating runs each, with no
difference in the server's CPU over 20,000 small requests, though at a low rate. A shorter arena
purge on top was about the same in one run; collecting more often (`MIMALLOC_GENERIC_COLLECT=1000`)
or keeping no full pages was worse. mp.applegate.us sets it in its environment; it isn't the
built-in default until the traffic suite has measured it on static Linux.

Measured on a 4-core Linux VM holding the client, server, agent and application, with static musl
binaries, so these numbers are only relative. [`scripts/bench`](../scripts/bench/README.md) repeats
these measurements. The last two rows shape the agent's connection with
`netem`, as a home or office uplink would:

| | Before | After |
|---|---|---|
| Small requests, 16 at once | 57,900/s | 74,700/s |
| Small requests, 150 at once | 78,300/s | 117,200/s |
| 64 KiB responses, 16 at once | 540 MB/s | 846 MB/s |
| One download | 834 MB/s | 1,264 MB/s |
| Two downloads, with small requests alongside at a median of 2 ms in both | 720 MB/s | 1,243 MB/s |
| Small request during a download, 100 Mbit/s, 20 ms round trip, median | about 290 ms | about 195 ms |
| Small request during a download, 20 Mbit/s, 30 ms round trip, median | about 750 ms | about 365 ms |

Downloads on those two links ran at the same speed before and after. What remains of the wait there
is the link's own queue, which a server can't shorten.

Measured, and not worth doing:

* LTO with one codegen unit: no change in throughput on macOS, though binaries are 23% smaller.
* A 64 KiB `BufReader` under TLS (slightly worse), TLS session resumption (about 7% on new
  connections) and fewer allocations in the proxy (they barely register in a profile).
* Batches or copy buffers under 64 KiB: they move less, and don't shorten a small request's wait
  during a download.
* A different `SEND_QUEUE`: anything from 32 to 256 KiB behaved the same.
* `sendfile`: impossible through TLS and yamux.

Known costs, left as they are for now:

* `publish` is linear in tunnels and users (6.8 ms at 10,000 tunnels), and a reconnecting agent
  publishes once per registration.
* A request over the stream budget gets a 503 at once, rather than waiting briefly for a stream.
* Static files hand off to the blocking pool for each read (`ServeFile`): about 20,000 small files
  a second on that VM, against 75,000 proxied requests.
* The UI has no compression or pagination, which starts to matter at thousands of tunnels (9 MB
  and 46 ms for the home page at 10,000).
* No HTTP/2 toward browsers, so they open several connections.
* A 64 KiB yamux frame size gave about 18% more on a Mac, and hasn't been measured on Linux.

### Replicas: copies of one machine side by side (phase 10c)

With `agents.replicas` on (the machine page, or `PATCH /api/v1/agents/{id}`; whoever manages the
machine; audited), a connection with a new instance doesn't replace the others: it starts a run
beside them, up to `MAX_RUNS` (16, 409 beyond). The server's `Link` is a list of runs, each its own
connections (`Run::lanes`, kept together as above) and the tunnels it registered since it connected
(`Run::serves`, recorded from the `Register` RPC's own connection and pruned to live tunnels).

* **Routing.** `publish` gives each tunnel an `AgentLink` of the connections of the runs serving it,
  or of all of them if none says so yet; with one run, one link per agent as before, so the data
  plane is unchanged: `AgentLink::pick` spreads streams over whatever connections it's given.
* **Publishing.** A run registering a tunnel it didn't serve publishes only beside other runs. With
  one run every registration after a reconnect would otherwise rebuild the table
  (`registering_again_with_one_run_publishes_nothing`).
* **Checks** go through the run that asked (`Rpc::Check` on its connection), and a removal is told
  to every run. History counts a run starting beside the others as no reconnect, and expects each
  run's most connections, so a scale-down isn't "fewer connections".
* **Probes (protocol 11).** `TunnelInfo::replicas` tells an agent that another run may answer its
  readiness probe; it then takes the server's acknowledgement (tunnel id and nonce) without having
  seen the stream itself, and a public port's connection without the stream.
* **Settings.** Runs share the tunnel's row: an `add` sets it, the last one wins. A registration after
  a reconnect sends no visibility, tags or checks, so it can't change them.
* **Why copies, not different machines** (decided 2026-11-12): copies cover replicas, rolling
  updates and a gateway that survives a pod, without changing who owns a hostname or adding a rule
  to `authorize`. It's opt-in per machine, so a stolen token can't quietly take a share of a
  laptop's traffic instead of visibly replacing its agent.

## Metrics (`/metrics`, `control/metrics.rs`)

What tunnels carry is counted where it happens, on the traffic threads, in each tunnel's
`RouteStats`: atomics shared with the control plane, so counting takes no lock and touches no
database. Per request or connection that's its outcome (failures by cause: `agent_offline`,
`local_unreachable`, `upstream_timeout`; refusals for want of streams counted apart, as they never
reach the agent), the time to the app's answer in 15 fixed buckets (one add each for the bucket and
the sum), and bytes: one add per body frame over HTTP, per read on a joined connection
(`io::bridge`) and per UDP datagram, so a long connection shows its traffic while it lasts. The counters live as long as
the tunnel's record, which outlasts route publishes, and start at zero when the server starts.

Every 15 seconds, and when a connection attaches, the control plane times a round trip on each of
an agent's connections: a control stream (`MuxHandle::open`, outside the data budget) carrying
`ServerOpen::Ping`, which the agent answers with a status byte at once. An agent from before that
answers it as unsupported (protocol 2 and later), which times it as well, so no protocol bump. The
ping waits behind the connection's traffic, so a slow or full link shows, not just a far one.

`/metrics` is on the management host only, for administrators (`authorize`'s `Discover` on the
organization), with a bearer token or a signed-in browser. Rendering copies what it needs under the
registry lock (strings and `Arc`s) and writes the text after letting go; certificate state comes
from the certificate manager's own locks. Series are labeled by tunnel name and agent id, which are
unique, so a scrape never has two series with the same labels.

### History (`control/history.rs`, `control/health.rs`)

Every 10 seconds the control loop reads each tunnel's counters and each agent's connections (open,
average round trip) under the registry lock, lets go, and records the differences in `History`,
which has its own lock and is never held while taking the registry's. It keeps two views: 90 slots
of 10 seconds and 288 of 5 minutes, the second filled from the first. Only a slot with something in
it is stored, so an idle tunnel costs a few counters and a busy one at most 378 samples (about 70 KB
with their latency buckets). Tunnels and agents that are gone are dropped at the next sample.
When a 5-minute slot closes it's written to SQLite (`tunnel_history`, `agent_history`, one row per
tunnel or agent with something in it), and pruned hourly to `monitoring.history_days`. At startup
the last day is read back into memory; longer views add the database's slots up in SQL and add the
slot still filling from memory. A tunnel's or agent's rows go with it (`ON DELETE CASCADE`).

A tunnel's counters start at zero with its record, so its first sample counts everything since.
Percentiles come from the latency buckets, interpolated within one; anything in the first bucket is
shown as "under 1 ms" rather than an invented figure. A reconnect is an agent connection attached
after one of the same run was lost, or from a new run (a restart, a network change) once the agent
had connected since the server started; a run's first connections aren't.

### Alerts (`control/alerts.rs`)

After each sample the control plane gathers what the rules need (machines' connections and
protocols, the history's last 5 minutes and hour, certificates, ports, certificate orders, refused
keys), taking each lock in turn and never two at once, and `judge` returns what's wrong: a rule, a
subject (`machine:<id>`, `tunnel:<id>`, `certificate:<tunnel id>`, `server`), a severity and a
sentence. `Alerts::apply` keeps a tracker per rule and subject: two findings in a row open an alert,
three samples without one close it, and a subject that's gone closes at once. Only opening, a
change of severity and closing are written to the database, so the sentence shown while one is open
is the latest in memory. Open alerts are read back at startup and close normally once fine.
Visibility follows `authorize`: an alert about a machine or tunnel is seen by whoever manages it;
one about the server, or something gone, only by administrators. Trackers are bounded by rules
times subjects, and closed alerts in the database by `history_days` and `MAX_CLOSED_ALERTS`.

### Checks (`control/checks.rs`)

Every `check_interval_secs` the control plane checks each tunnel that has them on (a column on
`tunnels`, set by `add` and left alone by a reconnect, which sends neither field): it opens a
control stream (`MuxHandle::open`, outside the data budget) to the tunnel's machine with the
tunnel's `ServerOpen::Data` header, as a visitor's request would, waits for the machine's status
byte, and then has a short exchange by kind: an HTTP `GET` of the tunnel's check path, read up to
the status line (any status counts); SSH's banner; VNC's `RFB` greeting; an RDP connection request
and its TPKT answer; nothing more for TCP and UDP. At most 16 run at once, each within 10 seconds,
and an app's answer is read to at most 1 KiB. This reaches private tunnels too, which a request to
the public address can't without signing in, but not the server's own listener: certificates
have their rules, and DNS and firewalls need a probe from outside. A tunnel whose machine is
offline is skipped. The last result per tunnel stays in memory; two failures in a row open an
alert. The check path goes into a request line as it is, so registration accepts only an
absolute path of printable characters without spaces, at most 200.

### From outside (`control/outside.rs`, `magicpipes-cli/src/probe.rs`)

The probe from outside is the CLI, run wherever someone likes, not the server or the agent: the
server can't see its own DNS, firewall or front proxy, and an agent on the server's network wouldn't
either, while a CLI with an API token runs on any network, needs no protocol change, and keeps the
agent from growing. `magicpipes probe` lists the tunnels its token's user manages (`GET
/api/v1/tunnels`), checks those with an address of their own (HTTP tunnels with `GET <check path>`,
public TCP ports by connecting), 16 at once within 10 seconds each, and reports in batches (`POST
/api/v1/probes`, at most 200 results). It skips a tunnel reached only through `magicpipes up`
(`"up_only": true` in the list, protocol 17's websites and 15d-1's private names; the latter's ports
have no `public_port` anyway). The server keeps a result only for a tunnel its sender may manage
(`authorize`) and that isn't reached only through `up` (so an older probe's results for one are
ignored, and one kept from before it turned so is dropped at the next sample), cleans the sentence
like a check's, and keeps the last per tunnel in memory, bounded by the tunnels there are. Two
failed reports in a row make a finding on the next sample while the last report is under an hour
old, so a probe that stops running closes its alert rather than holding it open.

### Telling people (`control/notify.rs`)

`judge` hands each sample's changes to `tell`, with the alerts open before it: an alert that opened,
got worse (warn to bad) or closed because its subject is fine is told; one that got better, or
closed because its subject was removed, isn't. Webhooks hear at once and email comes as a digest.

Each webhook has a task on the control threads and a queue of 100 deliveries; when it's full, a
delivery is dropped with a line in the log, so one receiver that hangs can't hold up the others or
grow memory. A delivery is one POST through the same small client as OpenID Connect (HTTPS, or HTTP
to this machine; no redirects; 256 KiB read), tried three times, 10 and 60 seconds apart, and the
last outcome is kept for the Settings page. The body is the same for every webhook and is signed
for each: `X-MagicPipes-Signature` is HMAC-SHA256 under the webhook's secret. An address can be a
capability (Slack's are), so the address and secret are a file in `<data_dir>/webhooks/` (0600,
written atomically) like other secrets the server must read back, the database keeps only a name
and the host, and the log and the page show only the host. At most 10 webhooks.

Alert email goes to accounts that chose it (`users.alert_email`), have a confirmed address and
aren't disabled, about what they may see (`may_see`, the same `authorize` as the pages) and chose:
`mine` is subjects whose machine they own, and for an administrator also service agents and the
server; `all` is everything, for administrators. Each person has an inbox in memory, bounded by the
accounts there are and 50 changes each (more are counted): its first change waits 30 seconds for
what comes with it, and a message goes at most every 10 minutes. Sending is after each sample, on
the control threads, through the same limits as other email (500 an hour for the server, 4 at
once), to the address and choice read again then. A restart loses what's waiting, which is
acceptable for a digest; alerts themselves are kept.

The pages draw history as SVG on the server, one series per chart (the accent and the "bad" color
are too close to share one), with the marks stretched to the card (`preserveAspectRatio="none"`,
strokes that don't scale) and all text in HTML around them. Hovering a slot shows its values
(`<title>`), and each chart has a table for keyboards and screen readers. No script is involved.

## Management UI

Server-rendered pages (`mgmt/`) with one small script, which only enhances them. The aims are that
someone can always tell where they are, whether things are working, and what their last action did.

* **Where you are:** the navigation marks the current section (`aria-current`).
* **Where people land:** **Apps** (`/`, `mgmt/apps.rs`), everything they may open as tiles:
  `control.apps` lists every tunnel `authorize` lets them Connect to, offline machines included and
  marked, and leaves out revoked or disabled ones. Each kind opens as it does elsewhere (a web app's
  address, `/terminal/<name>`, `/desktop/<name>`), and ports show what to copy. Titles and
  descriptions are the server's (`tunnels.title`, `tunnels.description`), set by whoever manages
  the tunnel; an agent registering again leaves them alone, and nothing routes by them, so saving
  one publishes nothing. The generic icons are drawn on Lucide's grid at the UI's stroke, on a tile
  tinted with `--tile`.
* **Whether things are working:** the Tunnels page (`/tunnels`) leads with one line, such as "All
  5 tunnels are healthy" or "1 machine offline · 1 certificate failed". A machine with no tunnels
  isn't a problem for being off. From nothing, it and Apps show the three steps to a first tunnel.
* **What just happened:** a change redirects to `?done=<key>`, and that page shows the key's fixed
  message. Keys rather than text, so a link can't put words on the page; `ui.js` then drops it from
  the address, so reloading doesn't repeat it. This keeps the redirect after a POST that makes
  reloading safe, without a flash cookie to store.
* **What went wrong:** a form that fails comes back with what was typed (never a password), the
  message beside it, its field marked `aria-invalid` and focused, and "Error:" in the title.
* **Before anything that can't be undone:** a question that names the effect, in a dialog whose
  button says what it does (`ask` in `ui.js`). Cancel has the focus. Without scripts these go ahead
  straight away.
* **Tags** are small chips that wrap, in the shape the tag picker uses. A row of the Tunnels list
  shows three and "+N more" (a person's own access first), since seven once pushed the rest of the
  list off the page; the tunnel's page, Users and Machines show them all. To leave them room, the
  list puts a tunnel's local target under its machine, and mentions its certificate only when it
  isn't ready.
* **Words:** a *machine* is what people enroll and see; the *agent* is its background process; a
  *service agent* is a machine nobody owns. Tunnels and machines have a page each, like Tailscale's
  Machines or Pangolin's sites and resources. `/agents/...` form addresses and the API keep their
  names, since scripts rely on the API.

A handler says what it needs in its signature (`mgmt/extract.rs`), so a check can't be left out:
`UiUser` to look, `AdminUser` for what only administrators see, `Posted<T>` and `AdminPosted<T>` to
change something, which check the CSRF token before the handler runs. `authorize` still decides
what each one may do. Markup that pages share is in `mgmt/html.rs`, and `theme.rs` lists the few
type sizes and corner radii a new rule picks from. No management page uses a `style` attribute.

`ui.js` is served with a digest in its address and cached for good, so moving between pages doesn't
fetch it again, and a new version still arrives at once.

## Settings: the file, the database and the generated copy

Settings have two homes, because neither can hold everything:

* **The configuration file** holds what's needed before the database opens, or what could lock an
  administrator out of the page that would fix it: listeners, domains, the TLS mode, `data_dir`,
  trusted proxies. It's read once and never written; in Docker it's a read-only mount in a read-only
  container.
* **The database** holds what the Settings page changes: OpenID Connect providers and the two
  lists of who a first sign-in may create an account for (`control/settings.rs`). Certificates are
  the exception, kept only as files (below). A change is
  validated, saved and audited like any other, then the providers and lists in effect are replaced
  whole. There's no restart, and a sign-in under way keeps the provider it started with. This is
  management-side only: the data plane never sees any of it.

What's in effect is the two together. A file's provider wins over a saved one of the same id and is
locked on the page; lists are combined. The file can't be overruled, so someone who manages servers
declaratively stays in charge, and a generated file can start another server.

**`<data_dir>/magicpipesd.generated.toml`** is a copy of the settings in effect, written (0600,
atomically) at startup and after every change. It's output only: nothing reads it back, so it can't
disagree with what the server does, and a failed write is only logged. A round-trip test holds it to
parsing back to the same settings. The file name differs from the usual one so it can't overwrite a
configuration file kept in `data_dir`.

**Client secrets** must be readable, so they can't be digests. They're files under
`<data_dir>/oidc-secrets/` (0600 in 0700), like `session-key` and the file's own `client_secret_file`,
named by the provider's validated id. They're never shown again, and aren't in the database or the
generated copy. A saved provider whose secret can't be read is left out with an error in the log,
and the page says so; a file's provider with a missing secret stops startup, as a configuration
mistake.

**The mail server on the page** is one row, and its password is `<data_dir>/smtp-password` (0600),
named as `password_file` in the generated copy like any other secret file. Saving connects, starts TLS
and signs in first, and a password that was typed is only kept once that has worked. One saved whose
password can't be read leaves email off, and the page says so; one in the configuration file stops
startup, as a configuration mistake. A private CA (`ca_file`) can only come from the file, since the
page has no way to put one on the server.

**Certificates added on the page** are files under `<data_dir>/provided-certs/` (0600 in 0700), named
by a digest of the certificate, and the directory is the only record of them. A private key is never
shown again, and a form that fails doesn't give back a certificate box with a key pasted in it. The
generated copy names their files like any other `[[tls.certificates]]`. One that can't be read at
startup stays listed so it can be removed, and costs nothing else; one in the configuration file that
can't be read stops startup.

**Certificate authorities** (`certs/authority.rs`, `[[tls.authorities]]`) issue the certificates of
every name under a domain, for internal names and closed networks:

* **One per domain**, so a device that installs one trusts it for that domain only: one the server makes
  carries an X.509 name constraint for it (and a path length of 0), and adding a domain adds a CA rather
  than widening one that devices already trust. One people bring is checked at start (a CA, its key,
  valid, constraints that allow the domain) and stops startup otherwise, like any configuration mistake.
  The development CA of `tls.mode = "dev-ca"` is the same code, for the server's own names.
* **Where a name's certificate comes from** is decided per name: a certificate people brought first,
  then the authority with the longest domain that is the name or a parent of it, then `tls.mode`. So an
  authority works in any mode, `files` included, and one for the base domain and the management host
  makes a server that needs nothing from outside (it then needs no `http_listen`). The management host
  may use an authority, unlike a certificate added on the page: an authority comes only from the
  configuration file, so nothing on the page can break it.
* **Issued, not ordered**: in memory, 30 days, again at every start and at two thirds, never past the
  CA's own end, with the server-auth extended key usage Apple's platforms require. Nothing is cached in
  `certs/`, and a cached ACME certificate for a name an authority now covers is passed over. There's no
  rate limit to protect, so these names don't count against `max_new_certificates_per_day`.
* **The agent's readiness probe** has to trust the CA too: from protocol 13 the server sends the CA's
  certificate with the registration (`TunnelInfo.authority_ca`), and the agent trusts it for that probe
  of that tunnel and nothing else. A server could vouch for a probe anyway, by answering it, so this
  gives it nothing new.
* **Its certificate is public, its domain less so**: anyone signed in downloads it (`/ca/<domain>.crt`,
  linked from the tunnels it issued for, and `GET /api/v1/authorities`), but nobody signed out, since a
  management host on the internet shouldn't list internal domains.

**Wildcard registrations** (`*.exhub.internal`, `control/hostnames.rs`) are rows of the `hostnames`
table like exact ones, so they needed no migration. They cover names one label under the domain: the
same names a wildcard certificate covers, so DNS-01's fits them. A name's own
registration wins over the wildcard (`State::registration_for`), but isn't granted to someone else while
a tunnel under the wildcard has the name. Each name gets its own certificate when a tunnel takes it,
from the same sources as any other, and stops being renewed when no tunnel has it. Removing a wildcard
removes the tunnels under it in the same transaction. An older release reading the table during an
upgrade sees `*.exhub.internal` as a hostname no tunnel can have, and orders a certificate for it that
fails and backs off: harmless, and only while both run.

**Private registrations** (15d, migration 22: `hostnames.private`, default 0, set when the row is
made and never changed) are names reached only through `magicpipes up`. Under one, a machine it is
assigned to serves TCP, UDP, SSH, RDP and VNC tunnels, which are then always private (no public
port, no allow-list, no public visibility); a website there is reached only through `up` too
("Private websites", below), and a port tunnel on a public registration is refused. Such a tunnel is named as a website on a hostname is
(`--name`, else the first label when free, else a made-up name): the name stays one per server and
the hostname is where people find it, so the Apps list gives both (`name`, `host`) and `up` keys on
the name and makes the hostname. Its row has that hostname where `<name>.<base domain>` would be.
Whether a tunnel is reached only through `up` is decided in one place, `State::up_only`, from the
registration (failing closed: a port, SSH or desktop tunnel at a hostname other than `<name>.<base
domain>` whose registration can't be found counts as one; 15d-2 sets the same from the level), and
`publish` turns it into the table: such an SSH tunnel goes into `by_connect` with its kind instead
of `by_ssh`, so the gateway's jump, its list of machines and browser terminals, which read only
`by_ssh`, can't find it; a desktop carries `Route::up_only`, which browser desktops refuse; and the
control plane's `terminal` and `desktop` lookups refuse it too, so the pages answer as for a name
nobody has. The data plane reads a map or a bool, nothing more. What people are shown follows
(`public_url`, the Apps list's `command`, the tunnel's page): the hostname at the port `up` gives it,
with no browser link and no `ssh -J`. Only HTTP tunnels are in `by_host`, so nothing on a public
listener answers for a private name, and `publish` leaves private registrations out of the names it
wants certificates for. An older client (protocol below 16) can't give an app a name other than
`<name>.<base domain>`, so `GET /api/v1/apps` gives it `reach: false` for the others; an agent checks
the server's protocol before sending a hostname for a port tunnel (`server_outdated`). An older
release reading the table during an upgrade sees a private registration as a public one, and may
order its certificate, which fails and backs off.

**Private websites** (step 15d-2) are websites at the level "only through `magicpipes up`":
`Visibility::ClientOnly` on the wire (`client_only`, protocol 17), stored as `visibility = private`
with `tunnels.client_only = 1` (migration 23; a value that can't be read counts as set). Every
website on a private registration has it, whatever was asked except `public`, which is refused; a
machine may also ask for it under the base domain. It is refused for a port (it already is reached
only through `up` when private; an SSH machine or a desktop may ask for it since protocol 18, see
"Private machines" below), under a public registration (its name
is in public DNS and its certificate is ordered publicly; nothing in the code would break if it were
allowed, but the level would promise more than such a name keeps), and for an agent below 17, which
is never sent the word (`agent_outdated`, also when it registers such a tunnel again by id). A
registration never takes it away (`public_not_allowed`: removing and adding it again is a decision
someone makes on purpose). A new one on a private name needs a certificate the server can present
with no public check (`CertManager::presents_privately`: a `[tls.dns01]` wildcard, a
`[[tls.authorities]]` domain, one people brought, `files` mode, or the development CA within its own
names), else `unsupported`; nothing is ordered on demand. Nor later, whatever asks (a registration,
`refresh`, startup, removing a brought certificate): `publish` gives the certificate manager the
tunnels' names on private registrations (`set_private_names`), and `ensure` never starts an ACME order
of its own for one. Without an authority or DNS-01 wildcard for it, it gets a failed status saying
why, which the pages and `add` show, and takes no order slot or daily allowance.

* **One flag.** `State::up_only` decides it for every kind (a website: `client_only`, or a private
  name, failing closed) and `publish` puts such a website in `by_host` under its hostname, with
  `Route::up_only`, and in `by_connect` under its name. The public listeners' only new work is one
  test of that flag in `proxy`, straight after the lookup and before the network check, the reserved
  `/.magicpipes/` paths and the cookie: the answer is the unknown host's, byte for byte. The
  management host's tunnel sign-in finds no such tunnel either, and the certificate resolver hides
  the exact certificate of such a name from the public listener (`CertResolver::set_hidden`, set
  before each publish), which then presents what it presents for a name nobody has (a wildcard over
  it, or nothing). ACME's HTTP-01 check, on port 80, works for any name as before.
* **The inner connection.** `connect` checks the pass, the rate limit, `connect_find` and the
  person's slot as for a port, and opens nothing on the agent. On the traffic threads, among the
  public listener's tasks (its `Stop` and the tracker shutdown waits for), the upgraded connection
  gets a TLS handshake within the listener's 10 seconds, with the tunnels' certificates hidden names
  included (`certs::ThroughUp`), refused on the ClientHello before any certificate is sent unless the
  name is exactly this tunnel's hostname, published now and still up-only. Then the public
  listener's own HTTP/1.1 (`listen::serve_through`: its header and idle timeouts, `Stop` at shutdown
  and handover) with `proxy`, whose `ConnInfo::through` names the person, the tunnel and the client
  address. Each request is admitted from that, not a cookie, against the current table
  (`gate::admit_through`: the same tunnel id, still up-only, the pass not expired, the person valid
  after "sign out everywhere" and admitted by `authorize` Connect); anything else, another host
  included, is the unknown host's answer (or the SNI check's, as on any connection). No sign-in
  redirect and no cookie: MagicPipes' cookies are still stripped, the reserved paths get a plain
  not-found of our own, and the app gets `x-magicpipes-user` and `x-magicpipes-user-id`. The client
  address is `connect`'s for everything (allow-list, `open_data`'s per-client budget, the
  X-Forwarded-For the app sees, logs): nothing inside is believed, whatever `trusted_proxies` says.
  It ends when either side closes, on the listener's timeouts, when the pass expires, at the first
  publish after which the person isn't admitted, and at `Stop`; WebSockets and downloads with it.
* **Its limits.** It holds the person's place among their 64 (`MAX_PER_PERSON`) and one of the
  shared `[ports] max_connections` until it and anything upgraded from it end
  (`ConnLimits::holding`), and nothing of the public listener's places or per-client counts, which
  stay public clients'. So one person can hold no more than a port through `connect` lets them, and
  public clients lose nothing to it. Its requests use the agent's streams as public requests do
  (`open_data` and pooled connections under the reaching computer's key).
* **Other sites.** Every request on such a connection is the person's, whatever page caused it, so
  unless the site allows cross-site requests it takes from another site a top-level navigation and
  nothing else (`gate::from_another_site_through_up`): what the edge rule refuses, plus, with Fetch
  Metadata, any `same-site` or `cross-site` request that isn't a `GET` or `HEAD` with `navigate` and
  `document` (frames, embeds and objects are refused). Without Fetch Metadata only the edge rule's
  `Origin` test applies, for unsafe methods and upgrades.
* **The Apps list** gives a client of protocol 17 such a website with its `host`, `reach: true` and
  port 443, and `authority`, the `[[tls.authorities]]` domain whose CA issued its certificate, if
  one did (an optional field); an older one gets it as websites always were (`reach: false`), since
  15c's `up` refuses a whole list that says a website can be reached. 15d-3's `up` opens them
  ("Private websites in `up`", below).
* **An older release on the migrated database** doesn't know the column and serves such a website as
  a private (protected) one: signed in to from anywhere, by the same people. It may order its
  certificate as for any website. Writing such a row it keeps the mark (its updates don't name the
  column).

**Private machines** (protocol 18, IPC 19). An SSH machine or a desktop under the server's own
domain may ask for `client_only` too (`add --ssh|--rdp|--vnc --private`, with tags or without).
It takes the same column and the same switch: `State::up_only` is true for it, so `publish` leaves
it out of `by_ssh`, which the gateway's jump, its list of machines and the browser terminal read,
and marks its `by_connect` entry, which the desktop pages' relay refuses; what is left is the
relay `magicpipes up` dials. So a private SSH machine needs no `[ssh]` gateway (the `ssh_disabled`
refusal is for machines the gateway would serve), and nothing on the server's own pages opens it:
its row in Apps gives the address that works while `up` runs. Until then `--private` on a machine
without a private name was refused (PRIVATE-CLIENT.md, decision 15, reversed at the owner's word
on 2026-12-26: a person who types `--private` means "not through the browser or the gateway
either", and only a refusal told them otherwise).

* **Never wider in place.** As for a website, a registration never takes the mark away
  (`public_not_allowed`), whatever it asks; making a protected machine private is allowed, and
  ends what was open through the gateway and the pages, since their routes go.
* **Older peers.** An agent below 18 is never sent the word, and one that registers a marked
  machine again by id is refused (`agent_outdated`), since it would serve and show it as
  protected. The agent refuses to ask a server below 18 (`server_outdated`, before anything is
  registered, also when re-adding a machine it keeps marked). On reconnecting to one (a rollback
  to an earlier release, which reads the row as a protected machine and hands it to the gateway),
  it doesn't register the tunnel at all and shows it as failed with the reason; to a server of
  this protocol that answers anything but `client_only` (a backup from before), it removes the
  tunnel there, as for a website. An earlier release on the migrated database still serves such a
  machine as protected to the people it is shared with while no agent of this release objects:
  the same limit as for private websites, above.
* **`tunnels.json`** keeps `visibility: private` plus `up_only: true` for it, as for a website.

**The words** (15d-3, decision 11). People and scripts are told a level in three words, from one
function, `magicpipes_core::level::Level::of(kind, visibility, up_only)`, which both binaries use:
`public`; `protected` for a website, SSH machine or desktop that a browser or the gateway opens
after a sign-in; `private` for anything reached only through `up` (a port with no public port,
anything on a private name, a `client_only` website). That word is `"visibility"` in `add`/`list
--json`, the API's tunnel, shared and Apps JSON, and the pages; `"up_only"` stays beside it. The
wire and the database keep their own words (`public`, `private`, `client_only`), so no peer reads a
level differently and no protocol is bumped for it. Only typed words changed: `add --private` on a
website asks for `client_only` (`server_outdated` from a server below 17, before anything is
registered), `--protected` is new and asks for `private` with `AddRequest::protected` set (IPC 17),
and a `--tag` alone still asks for `private`, which the agent turns into `client_only` when the
tunnel it has is reached only through `up` (saying nothing keeps the level). On a port `--private`
is unchanged and `--protected` is refused by the CLI. The server can't tell `--protected` from a
`--tag` on the wire, so the agent refuses `--protected` itself: before asking, over a website it
keeps reached only through `up` ("remove it first"; the server refuses that too), and after, when the
answer is `client_only` because the name is private (it removes what it just created). Lines of
`MAGICPIPES_TUNNELS` and the Ingress annotation are typed words, so their `--private` follows the new
meaning and the agent logs each declared tunnel's level. `tunnels.json` isn't typed words: it keeps
`visibility: private` for a website reached only through `up`, which every release reads as it
always did, plus `up_only: true`, which an older release ignores and which has re-adding and
restoring after a reconnect ask for `client_only` again; a server that answers anything else gets
the tunnel removed (restore) or the `add` refused (`server_outdated`), never a wider level.

**DNS-01** (`[tls.dns01]`, `certs/dns.rs`, `AcmeClient::order_wildcard`) gets one certificate for a
domain `D` and `*.D` from the ACME CA:

* **Its own DNS responder, no API keys.** Each domain's `_acme-challenge` name is delegated to the
  server once (NS), or CNAMEd into a zone delegated to it, and the server answers the TXT query itself.
  Any DNS host works, nothing at the DNS host is ever changed by the server, and there is no token
  that could rewrite a zone. The cost is port 53 on the internet, so the responder is narrow:
  authoritative answers for those names only (`REFUSED` for anything else, no recursion), one question
  per query, no compression pointers followed in what it reads, answers under 512 bytes (truncated
  with TC past that, never seen in practice), a rate limit of 200 answers a second (burst 400) of which
  each source address (IPv6 by /64, 4,096 remembered at once) may use an eighth and only queries for a
  name with a challenge waiting the last quarter of the burst, so a flood from anywhere, forged
  sources included, leaves the certificate authority its answer (SEC-065); 32 TCP connections of 8
  queries with 10 s timeouts, 8 for one source address, the oldest giving way to a newcomer when
  they run out; and at most 4 values per domain, each served for at most 15 minutes. Values
  live in memory only (`DnsChallenges`), published by an order and withdrawn by a guard however the
  order ends, as HTTP-01 tokens are. Hand-written rather than a DNS crate: it parses one question and
  writes four record types.
* **One certificate per domain.** Any name that is `D` or one label under it maps to the key `*.D` in
  the certificate manager (`CertManager::key`): one order, one status, one renewal, one cache file
  (`_.D.crt`, since `*` isn't allowed in Windows file names and no hostname has `_`). It covers the
  management hostname when that's `D` or under it, and every tunnel when `D` is the base domain. A
  per-name certificate cached from before isn't loaded, so the wildcard takes over at once. Precedence
  for a name: a certificate people brought, an authority, DNS-01, then the mode's HTTP-01. New tunnels
  under `D` cost no order, so they don't count against `max_new_certificates_per_day`.
* **At an upgrade**, the UDP and TCP sockets are handed over like the other listeners (`dns-udp`,
  `dns-tcp`). For the moment both processes read them, a query may reach the one that isn't running
  the order; the order then fails and is retried after `failure_backoff_secs`.

**Bounds:** 32 saved providers, 500 entries per list, and the request limits of the management
listener. Adding a provider asks it about itself first: at most two requests of 4 s and 256 KiB,
sharing the limit of 16 exchanges with sign-ins. Only administrators can trigger this, and the only
thing shown from the answer is the issuer it states, escaped and at most 2 KiB.

Provider ids and issuers can't be edited: the callback URL depends on the id, and identities on the
issuer, which is unique among saved providers for the same reason.

## Static file tunnels (`add --serve`)

A tunnel's local target is a TCP service, a directory or a program in a terminal
(`state::Target`). For a
directory, `agent/forward.rs` acknowledges the data stream with `StreamStatus::Ok` and hands it to
`agent/serve/`, which runs hyper's HTTP/1 server directly on the yamux stream: no local port,
and no server-side change (to the server it is an ordinary HTTP tunnel; the stored target string
is `static:<path>`). tower-http's `ServeFile` writes file responses (content type, ranges,
conditional requests); `serve/mod.rs` decides which file and enforces the safety rules: GET/HEAD
only, hidden names refused, segment-wise percent-decoding that rejects `.`/`..`, separators and
NUL, and the canonical path must stay inside the canonical root (so symlinks leaving the root
are refused and not listed). Trailing-slash redirects are built from the validated segments, so
a `//host` path cannot become an open redirect. The readiness probe works unchanged.

The check can't be separated from the read. `open_servable` resolves the path, then opens the real
path one component at a time from a descriptor of the root, with `O_NOFOLLOW` and `O_NONBLOCK`
(`platform::open_beneath`): a component swapped for a symlink since the check makes the open fail,
and a FIFO can't block it. File contents are read through the open handle: `ServeFile` only takes
paths, so it gets one that reaches the handle (`platform::handle_path`: `/proc/self/fd/N` on Linux,
`/dev/fd/N` on macOS). A folder is read by its path, because on macOS 15 it reads as empty through
`/dev/fd`. That gives nothing away, since a listing shows an entry only if its own resolved path is
inside the root, and a download opens each one with `open_servable`; a folder that can't be read
answers 500, never an empty listing. Windows has neither in std, so there the walk is made with
the system's own call for opening one name in an open folder (`access::open_in`: `NtCreateFile`
with a root directory and `FILE_OPEN_REPARSE_POINT`), refusing a junction or symlink at each step,
and `ServeFile`'s place is taken by tower-http's `ServeDir` over a file system of one file, the
open one (`serve/checked.rs`), since no path reaches a handle there (SEC-050). That costs an open
for each folder on the way, and saves the second open by name: measured on Windows 11 with 16
clients and a 6-byte file, about 9,400 requests a second where it was 7,700 at the top of the
folder, and no difference beyond the noise four folders down. An archive entry is exactly the size in its header (`archive::exactly`): bytes appended while it's being read
would otherwise be read as further entries.

HTML, SVG and XML get `Content-Security-Policy: sandbox` without `allow-scripts` unless the tunnel
has `--site`, so a file in a shared folder can't read the rest of it with a visitor's session. It
keeps `allow-same-origin`, which with scripts off only means that a page's own styles and images
load with the session cookie, as a private tunnel needs. A `tunnels.json` from before `--site`
reads as `site: true`, so an upgrade doesn't break a site being served. `check_root` refuses folders
nobody usually means to publish whole unless `--allow-sensitive-root` is given.

`serve/kinds.rs` maps names to a kind (icon, open-in-browser or download) and a `Content-Type`;
text and source files are served as `text/plain; charset=utf-8` so browsers display them. The
listing (`serve/listing.rs`) uses the shared theme from `magicpipes-core::theme`, the same
stylesheet and mark as the management UI, and works without JavaScript; its small inline
script is allowed by a per-response CSP nonce. Bulk downloads (`serve/archive.rs`) are a POST
of the selected names to the directory URL, or `?archive` for a whole folder: a blocking task
writes tar + gzip (pure Rust `tar`/`flate2`) into a bounded channel that is the response body,
so archives of any size stream with flat memory and pause when the client stops reading.

## Web terminal tunnels (`add --shell`)

The third local target is a program run in a pty (`Target::Shell`: argv, working directory,
writable flag, write key, session limit). Like static files it is served inside the agent
(`agent/shell/`): hyper on the data stream, with upgrades enabled. `GET /` is the terminal page
(shared theme, CSP nonce), `/assets/*` are the vendored xterm.js 6 modules and stylesheet
(compiled into the binary, gzip-compressed once on first use) and Symbols Nerd Font Mono (WOFF2,
a fallback after the viewer's monospace font, limited by `unicode-range` to the Nerd Font icon
code points so it is fetched only when one is drawn), and `/ws` is the WebSocket. The
server proxies it like any tunnel WebSocket, so it needs no change.

Each WebSocket session starts its own copy of the program (`portable-pty`: openpty on Unix,
ConPTY on Windows), the ttyd model. The browser opens with a JSON hello carrying the terminal
size and, for writable tunnels, the key read from the URL fragment; afterwards binary messages
are input and JSON messages resize. Output flows back as binary messages, coalesced up to
64 KiB. pty reads, writes and the exit wait are blocking, so each has a thread and a bounded
channel: a slow viewer pauses the program's output rather than growing a buffer, and input is
dropped (not queued) if the program stops reading. Access is decided in the agent, never in the
page: read-only sessions have their input discarded; on writable tunnels a session without the
key (constant-time comparison) is refused before anything is spawned; `Origin` must match
`Host`; `max_clients` bounds the programs running at once, since a session's place is given back
only once its program has gone, and a tunnel starts at most 60 programs a minute, because each
visit runs the program and its login scripts and read-only visitors are anonymous. Pings every
30 s keep idle sessions under the server's WebSocket idle timeout. On Windows the agent answers what
ConPTY asks before it starts the program (where the cursor is), since a read-only viewer's answer is
dropped, and gives the program the agent's own environment, not the registry's.

A session ends when the browser goes away, the program exits (output still in flight is
forwarded for 300 ms, since a background process may hold the pty open, and ConPTY reports no
EOF), or the tunnel is removed or re-added with other settings: every tunnel has a cancellation
token that `Tunnels::upsert`/`remove` cancel when its target changes, which a viewer that stopped
reading can't hold up. Ending sends SIGHUP (as when a terminal closes; the kernel then hangs up the
foreground job), then SIGKILL after 2 s; on Windows the process is terminated.

## Port tunnels (`add --tcp`, `--udp`)

A tunnel has an ingress **kind** (`http`, `tcp`, `udp`; `RegisterTunnel.kind`, the `tunnels.kind`
column) next to its local target. Port tunnels get a `public_port` from `[ports] range` instead of
a routed hostname; their hostname row still exists (names are unique across kinds) but never gets
a certificate or an HTTP route.

* **Allocation** (control plane): a requested `--remote-port` or a free port picked from a random
  starting point. The data plane binds it *before* the tunnel is stored, so a port another
  program holds fails the registration (`port_unavailable`) or is skipped. SQLite enforces one
  tunnel per (kind, port).
* **Listeners** (data plane, `data/ports.rs`): `DataPlane::publish` diffs `RouteTable.by_port`
  against the bound listeners, binding new ports and closing removed ones. Each TCP connection
  or UDP client looks its route up again, so allow-list changes and agent reconnects apply at
  once. A port stays bound while its agent is offline; connections are then closed at once.
* **TCP**: one `ServerOpen::Data` stream per connection, piped after the agent's status byte. No
  idle timeout (database and SSH sessions are long-lived); TCP keepalive drops vanished clients.
  An optional PROXY protocol v1/v2 header (`proxy_protocol`) supplies the client address behind
  a TCP load balancer; it is read only from `trusted_proxies`.
* **UDP**: one `ServerOpen::Datagram` stream per client address ("flow"), carrying `u16`-length
  framed datagrams both ways; the agent relays them through a connected UDP socket of its own,
  so replies reach the right client. Flows end after `udp_idle_timeout_secs` and are capped per
  tunnel (`udp_max_flows`, of which one client address may hold an eighth); a full flow queue
  drops datagrams, as a congested network would.
* **Changes apply to open connections**: on every publish, open TCP connections and UDP flows
  check their tunnel again and close if it is gone or its allow-list no longer admits them. A
  port outside the current `[ports] range` is not opened (after the range is narrowed or
  removed), and the server logs it at startup.
* **The agent ends a removed tunnel's connections itself** (`agent/tunnels.rs` `removed`): raw TCP
  connections and UDP flows as well as HTTP ones, when its user removes the tunnel, the server
  says it was deleted, or the agent withdraws it. The server closes them too, but `magicpipes
  remove` is the user's own cut and must hold against a server that keeps the streams open
  (SEC-090, decided after the 2026-11 audit). A tunnel added again over itself is another matter:
  its raw connections keep going, as they always have, since ending a database connection for an
  allow-list change would surprise; HTTP connections end then, because the server reuses them.
* **Allow-lists** (`--allow-cidr`) are validated by the CLI, the agent and the server, stored in
  canonical form and enforced by the server on every connection and flow.
* **Readiness**: the `Check` RPC makes the server open a data (or datagram) stream for the tunnel
  and report the agent's status byte, so a missing local service fails the `add`. For TCP the
  agent then connects to the public port and waits for that connection to arrive as a stream;
  failure there is a warning (`reachable: false`), because some networks cannot reach their own
  public address.
* **Compatibility**: an old server ignores `kind` and would create an HTTP tunnel, so the agent
  checks the kind echoed in `TunnelInfo` (absent = `http`) and fails with `server_outdated`.
  Old agents never send `kind` and keep getting HTTP tunnels.
* **Private port tunnels** get no port: a raw port can't ask anyone to sign in. They are in the
  table by name (`by_connect`), and people reach them with `magicpipes up` (below). Their
  `public_url` is that address, `<hostname>:<the app's port>` (just the hostname for a Unix socket),
  where `up` puts them; in 0.3.0 and earlier it was the command `magicpipes connect <name>`. A port
  tunnel follows the machine's default visibility like any other, except that an allow-list means a
  public port. `--allow-any` is an empty list on the wire, the same as none, so a current agent says
  `public` with it; the server takes a missing visibility with no list from a current agent to mean
  "nothing was asked for", which makes the tunnel private where the machine's tunnels are, and is
  refused where they're public. An agent before protocol 6 always sends a list (or `--allow-any`)
  for a new port, so the server keeps making those public. Changing a tunnel to private gives its
  port back; changing it to public takes one.

Planned ingress kinds (browser desktop) are described in [ROADMAP.md](ROADMAP.md).

## Unix socket targets (`add --unix`)

A socket is a local target, not a tunnel kind: `kind` says how the public side looks (`http`, or `tcp`
with `--tcp`), and the server doesn't know the difference. `ServerOpen::Data` still names a tunnel id,
and `agent/forward.rs` looks the path up in the agent's own table. So there's no protocol or schema
change, and any server works. All the server gets is `unix:<file name>` as a description, because the
full path can name the local user.

* **The path stays as given** (absolute, made so by the CLI, which knows the working directory), with
  links unresolved, and the agent connects anew per stream. A deploy that points `current` at a new
  release therefore takes effect under a running tunnel. Resolving it once, as `--serve` does for a
  folder, would keep a tunnel on the old release after every deploy.
* **File permissions don't carry through.** The agent connects as its own user, whoever opened the
  tunnel, which is what a tunnel is for. For a few kinds of socket that amounts to handing over the
  machine or the user's keys, so `agent/unix.rs` refuses those without `--allow-sensitive-socket`,
  recognizing them on the canonical path, and before connecting, since merely connecting can make a
  service act. The list is by name and place, and can't be complete: the README and the CLI say what the
  person publishing one is taking on.
* **The data path is the same as a port's**: `copy_bidirectional_with_sizes` with `COPY_BUFFER`,
  with the same end when the tunnel's settings change. `set_nodelay` has no meaning here. `tokio` has no
  `UnixStream` on Windows, so `platform.rs` keeps that behind `unix_connect`, and the CLI answers
  `unsupported` there. `tunnels.json` gains `{"unix": path}`; older files load as before.
* **What it costs** (`scripts/bench/compare.sh --suite unix`, 3 to 5 rounds). On static Linux a socket
  matches a port: about 1,100 MB/s for a download, 74,000 requests a second against 62,000, and 970 ms
  against 1,040 for a 1 GiB upload. macOS starts a socket's buffers at 8 KiB, and there the sender's
  buffer is the one that counts. So the agent gives its own 256 KiB, which took that upload from
  1,630 ms to 481 ms (a port takes about 600), measured with one binary choosing at runtime so that
  code layout couldn't explain it. A larger receive buffer on the agent's side added nothing, so it
  has none. Downloads on a Mac stay at about 650 MB/s, against 2,100 for a port, because there the
  application is the sender: a 256 KiB send buffer in the test application alone took them to 1,200 to
  1,900. An application can set that itself; the agent can't do it for one.

## HTTPS apps (`add --local-https`, `agent/local_tls.rs`)

For apps that only speak HTTPS (Proxmox on 8006, a NAS). The server still speaks HTTP/1.1 inside the
tunnel; the agent wraps its connection to the app in TLS. Like a socket, it's a local target and not
a kind: the server sees only `https://host:port` as the description, and any server works.

* **Trust on first use, at `add`.** A self-made certificate can't be checked against anything, so
  `add` keeps the SHA-256 of the one the app shows (`Target::Port::https` in `tunnels.json`, the
  fingerprint browsers show), and the agent's verifier accepts only that certificate from then on,
  while still checking handshake signatures. Running `add` again keeps whatever the app shows then;
  the person running it is at the machine, which is the consent the first time needed. The result
  says which certificate it replaced.
* **A different certificate** makes the stream `LocalUnreachable`, so the public side gets the
  usual 502, and the agent logs a warning that says to run `add` again. No new status byte, so no
  protocol change.
* **Cost:** one rustls config per kept certificate (at most 64), so connections to the same app
  resume TLS sessions; the handshake falls inside `LOCAL_CONNECT_TIMEOUT`. ALPN offers only
  `http/1.1`; SNI is the `--host` name, none for an address. Plain ports take the path they always
  did.
* **IPC 11** carries `local_https`; an older agent would ignore it and send plain HTTP to the app.

## SSH gateway (`add --ssh`, `data/ssh.rs`)

A jump host, written with `russh`. `ssh -J` authenticates to it, then asks for a `direct-tcpip` channel
to a tunnel's name; the channel is piped into an ordinary `ServerOpen::Data` stream, and the client's
real SSH session runs inside. So the agent needs no change beyond accepting the kind, the server sees
only ciphertext and holds nothing that logs in to a machine, and everything SSH does works. The other
design, terminating SSH and replaying sessions, would have the server read every session and hold a
credential for every machine.

* **The server still names a tunnel, never an address.** The host a client asks for only picks a
  tunnel by name, and the port is ignored. The agent dials what its own user configured. It's a tunnel
  kind of its own, not a local target, because what differs is how people get in.
* **One access rule.** The check is `authorize(user, Connect, tunnel)`, through the same
  `AccessPolicy::admits` as everything else, so tunnels are always private and the public-tunnel paths
  never see them. Refusals read like "no such machine".
* **The key decides who, and only after it has signed.** `auth_publickey_offered` is left accepting
  everything, so a client must prove it has the private half before the key is looked up. Answering
  the offer would tell anyone holding a public key, and GitHub publishes those, whether it's registered
  here. The cost is a signature per key offered, and `MAX_AUTH_ATTEMPTS` bounds those.
* **No database on the path.** Keys are in the published `RouteTable` (`ssh_keys`, `users`, `by_ssh`). What's
  worth keeping (`last_used_at`, the audit entry) goes through a bounded queue to the control threads,
  which write it at most once a minute per key and machine; when the queue is full it's dropped.
* **A slow agent holds up nothing.** A channel is answered from its own task once the agent has
  connected, so the client sees a real error, and the session's loop keeps running in the meantime.
* **Ending a connection** means shutting down its socket. `russh` runs the session in a task of its own
  that can't be aborted from outside, and this works whatever that task waits for and costs nothing per
  read. That's how the sign-in time limit, shutdown and revocation all work. Each connection watches
  its key, and each channel its tunnel, on every publish.
* **Bounds:** connections in all and per client (`[ssh]`); unauthenticated connections in all (128) and
  per client (8), 60 s to sign in; 10 keys per connection; 16 channels per connection; streams through
  `open_data` like other public traffic. A dead client is found by keepalives, not an idle limit, since a
  quiet shell is normal.
* **The CLI can't add keys.** It holds only the machine's credential, and if that could add a key, a stolen
  agent token would become its owner's access to everything. A `magicpipes ssh-key add` would need a
  browser approval like `login`.
* **Host key:** Ed25519, `<data_dir>/ssh-host-key` in OpenSSH's format, 0600. A damaged one stops the
  server rather than being replaced, because a new key makes every client warn about an attack.
* **What it costs** (`scripts/bench --suite ssh`, 1 GiB through the same `ssh`, three rounds, upload and
  download in MB/s, on one machine). The session is encrypted twice through the gateway, once for the
  gateway and once inside. Static Linux in a VM: directly to sshd 652 and 695, a raw port 470 and 548, the
  gateway 339 and 390. macOS: 462 and 471, 444 and 451, 416 and 412. A login took 147 ms on Linux whichever
  way it went, and on macOS 60 ms directly and 87 ms through the gateway. The server's binary grew from
  16.4 to 18.8 MB, and the agent's didn't change.
* **`russh` is built with `ring`**, not its default `aws-lc-rs`, and without `rsa`, which is why RSA keys
  aren't taken. It brings RustCrypto's Ed25519, ECDSA and AES into the server only; the agent doesn't
  link it.

### Browser terminals (`data/terminal.rs`)

The server is the SSH client here, and logs in with a certificate it signs itself. It opens the same
`ServerOpen::Data` stream to the agent that `ssh -J` uses, so the agent changes nothing: it connects to
the sshd its own user configured, and older agents, Windows agents and `--host` machines all work.

* **One authority, short certificates.** `<data_dir>/ssh-user-ca` (Ed25519, made on first use, never
  replaced on its own). For each session a new key and a certificate valid for five minutes (one more
  before now, for a slow clock), principal the person's email, extension `permit-pty` only: no
  forwarding, no agent, no X11. The key lives in memory for the session. The machine maps principals
  to accounts (`AuthorizedPrincipalsFile`), so MagicPipes never knows Unix names, and a refusal comes
  from sshd. TLS certificates have authorities of their own, one per domain (see "Certificate authorities").
* **Why the server, not the agent.** The agent could hold the authority, and a stolen server database
  couldn't log in anywhere. But the server decides who is signed in either way, a server authority
  needs nothing from the agent, and it's the start of the server being a certificate authority in general.
* **Host keys are kept** (`ssh_host_keys`, migration 9): the first one after a successful login, through the
  reports queue, and a different one is refused with both fingerprints. Changing the tunnel's target
  forgets it; so does its owner, on the tunnel's page.
* **Checks** before the WebSocket: the session cookie, `Origin` equal to the management URL (cookies go
  with cross-site WebSockets), and `authorize(user, Connect, tunnel)`. During it, on every publish, the
  same, and that the user hasn't signed out everywhere since this browser signed in. The user name is
  plain characters only, as it's passed to sshd.
* **Threads:** the handshake answers on the control threads; the session itself runs on the traffic
  threads, like every other stream. At most 256 sessions, 8 per person; 10 s for the first message,
  20 s to log in, and keepalives for the rest, since an idle shell is normal.
* **The page** is the agent's web terminal page (`magicpipes_core::terminal`, assets vendored there),
  with a form for the user name. It has its own CSP, which adds the stylesheet, font and WebSocket.
* **Tests:** `browser_ssh_terminal` logs in to a real sshd that trusts the authority; the ignored
  `browser_opens_an_ssh_terminal` types into it in headless Chrome.

### Remote desktops (`add --rdp`, `data/desktop.rs`)

IronRDP's browser client, from npm, vendored in `mgmt/assets/desktop/` (its README has versions and
digests), on a page of the management site, `/desktop/{name}`. The client starts with RDCleanPath, the
protocol Devolutions Gateway speaks: its first WebSocket message carries the RDP handshake's X.224
request. The server opens an ordinary `ServerOpen::Data` stream to the agent, passes the request on,
reads the machine's answer, completes TLS with the machine itself (a page can't), and answers with the
X.224 reply and the machine's certificates. From then on the page's RDP travels unencrypted inside the
WebSocket and the server re-encrypts it. So, as with browser terminals, the server reads browser
sessions; `magicpipes up` with a native client stays end to end. ROADMAP.md has why the stock
client and not a fork that would keep the server to ciphertext.

* **The agent changes nothing** beyond accepting the kind (protocol 7, IPC 9): it dials the target its
  user configured, as for a TCP tunnel. RDP tunnels are never public (protected, or private: on a
  private name, or with `add --rdp --private` since protocol 18, which this page then doesn't open)
  and have no port on the server; they're in `by_connect`, so `magicpipes up` reaches them like a
  private TCP tunnel.
* **Where to go** comes from the tunnel. The client's `destination` and `proxy_auth` are ignored
  (the session cookie is the authentication), and a preconnection blob (Hyper-V's console) is refused.
* **The machine's certificate** is checked against the first one seen: the SHA-256 of its public key
  (so a certificate Windows renews for the same key still counts), in `ssh_host_keys` like SSH host
  keys, kept through the reports queue and forgotten by a target change or by the owner. The TLS
  client accepts any certificate otherwise, since Windows makes its own, but still checks handshake
  signatures; no SNI, and no session resumption.
* **Only TLS is spoken.** An X.224 answer choosing standard RDP security is refused; a negotiation
  failure (NLA required and not offered, say) goes back to the client, which explains it.
* **Checks** are the browser terminal's: the session cookie, `Origin`, `authorize(user, Connect,
  tunnel)` before the WebSocket, and again on every publish with the sign-out-everywhere time.
  Refusals reach the page as RDCleanPath errors with an HTTP status it turns into a sentence.
* **Bounds:** 256 desktops, 8 per person (separate from terminals), the first message 16 KiB within
  10 s, the machine's answer one TPKT packet of at most 1 KiB, 20 s to reach TLS, WebSocket messages
  of 4 MiB, pings every 30 s.
* **Threads:** like terminals, the handshake answers on the control threads and the session runs on the
  traffic threads. Each message from the page is flushed through TLS at once, since a TLS stream holds
  what the agent's stream couldn't take (`what_the_page_sends_reaches_the_machine_whole`).
* **The page's CSP** adds `'wasm-unsafe-eval'` (the WebAssembly is inlined) and `data:` for
  `connect-src` (the npm build fetches it from a `data:` URL) and for cursor images. It is its own
  page, so the management UI's CSP stays as it was.
* **Its files** are served under a digest of all three (`/assets/desktop/<version>/`), cached for
  good, as `ui.js` is; `page.mjs` imports the others by relative path, so a new server's files reach
  browsers at once and never mix with an old version's.
* **Tests:** `rdp_desktops` runs a stand-in machine (X.224 answer, then TLS) and speaks RDCleanPath as
  the client does. Nothing runs the WebAssembly client in CI; try a real Windows machine after
  updating it (first done 2026-11-09: Windows 11, NLA, through `--host` over Tailscale).

### VNC desktops (`add --vnc`, `data::desktop::relay`)

noVNC 1.7.0, vendored unchanged in `magicpipes-core/assets/vnc/novnc/` (README there; in core
because the agent serves the same page for `--vnc --web`, see "Pages for machines, served by the
agent"), on the same `/desktop/{name}` page with its own script. noVNC speaks RFB itself, so the server is a plain relay,
as websockify would be: the WebSocket's binary messages to an ordinary `ServerOpen::Data` stream and
back. Unlike RDP there's no step the server must do, and the agent changes nothing beyond the kind
(protocol 8, IPC 10).

* **Trust:** the server passes the RFB bytes on as they are. Most VNC servers don't encrypt, so the
  server can read VNC sessions, through `magicpipes up` too; that's in the README. There's no
  certificate to keep. noVNC handles the VNC server's own sign-in (VNC password, VeNCrypt, Apple's,
  RealVNC's RA2ne) in the page.
* **One check:** the relay reads the machine's 12-byte greeting (`RFB 003.008\n`) before passing
  anything on, so that a port that isn't a VNC server gets its own message.
* **Refusals** close the WebSocket with 4000 plus the HTTP status `run` would send in RDCleanPath
  (4404, 4429, 4502, 4503). noVNC hides a close's code, so the page opens the socket itself, reads
  the code, and hands the socket to noVNC.
* **Checks, bounds and threads** are the RDP desktop's: the same `admitted` for the tunnel's kind,
  the same limit of 256 desktops and 8 per person (RDP and VNC together), the same pump.
* **The page's CSP** is the RDP one without `'wasm-unsafe-eval'` and `data:` connections; `data:`
  images stay, for JPEG rectangles and the cursor. Its files are versioned like RDP's
  (`/assets/vnc/<version>/`); `magicpipes_core::vnc` lists them, and a test keeps the list equal to
  the folder.
* **Tests:** `vnc_desktops` runs a stand-in that greets as a VNC server (or, switched, as something
  else) and echoes.

## Pages for machines, served by the agent (`add --ssh --web`, `--vnc --web`, `agent/web/`)

The server's browser terminal and desktop pages are the server's: it holds the credential or reads
the session, they hang off the management host, and a machine is opened by whoever its tags admit
there, never "only through `up`". `--web` makes the same page an app of its own. The tunnel is an
ordinary website (`TunnelKind::Http`) whose local target is `Target::Web { web, host, port,
host_key }`: the agent serves the page and its files itself, as it does for `--serve` and
`--shell`, and connects to the machine from where it runs. So everything a website has applies
with no new code on the server: tags, protected or private, a hostname, private registrations,
certificates, the Apps list, `magicpipes up`. Nothing in the wire protocol changed for it, and a
server of any version serves it; `needs_current_agent` keeps an agent from before IPC 19 from
being asked (it would ignore `web` and publish the machine's port as a web app).

* **Never public.** `register` refuses `--web` with `--public`, and with no level asked it asks
  for protected, unless the tunnel it replaces already is: the page hands out a login or a screen,
  and the server's word for who is asking is all the agent has.
* **Who is asking** is `X-MagicPipes-User` and `X-MagicPipes-User-Id`, which the server sets on
  every request to a protected or private website and strips from what clients send
  (`data/proxy.rs`). `web::person` takes exactly one of each, an id of plain characters and a
  printable address (UTF-8, so an address with letters outside ASCII is one); without them `/ws`
  answers 403, so a tunnel that somehow isn't protected opens no session. The agent trusts the server for this, as every protected website's app does:
  a server that lies about who is asking can open a session as anyone. What it can't do is choose
  the machine, the account's trust, or the host key.
* **The terminal** (`agent/web/ssh.rs`) is the server's (`data/terminal.rs`) moved to the agent:
  the page is `magicpipes_core::terminal`'s with a login form, and the agent is the SSH client
  (russh). It logs in with a certificate from an authority of its own, `~/.magicpipes/ssh-user-ca`
  (Ed25519, made on first use by `add`, 0600, never replaced on its own; `ssh_ca` in `add`'s JSON
  is its public key). `magicpipes_core::sshcert` signs for both binaries: a new key per session, five
  minutes, the person's address as the only principal, `permit-pty` and nothing else. The machine
  decides who gets in: an account's `authorized_keys` line `cert-authority,principals="<address>"
  <ca>` needs no root, and a refused login is told the exact line. An address a certificate can't
  carry safely (`valid_principal`) is told so on the page instead. Six logins a minute per person
  that the machine refuses or never answers (`web::Refused`, at most 4,096 people remembered): a
  login counts when it starts and is taken back when it succeeds or fails for another reason, so
  logins started side by side can't all be tried before the first is refused, and it is taken
  back only from the minute it was counted in. Each refusal is logged. It slows guessing of account names; it isn't a reason to give the authority's line to
  an account that shouldn't have it.
* **A session's loop** (`ssh::pump`) holds one write to the machine at a time and goes on taking
  the machine's output while that write waits. russh hands output to a channel through a queue
  of 8 and takes nothing from the client meanwhile, so a loop that awaited a write inline would
  stop both: a paste the machine echoes ended that way, and kept its place of the 8. The page's
  next message waits for the write, which is the backpressure. When the loop ends the channel is
  dropped before the connection is closed, and the close has 5 s. The server's own terminal
  (`data/terminal.rs`) got the same order of teardown and the same bounds, not the new loop.
* **The host key** is read once, at `add`, and kept in the target (`host_key`, SHA-256; in
  `tunnels.json`, so the format's unknown-`web` fallback, a plain port, never carries a key
  nobody checks). Every session's handshake must show it; another one is refused and the page
  says how to accept it (run the same `add` again, which says which key it replaced). The same
  rule as `--local-https`'s kept certificate.
* **The desktop** (`agent/web/vnc.rs`) is the server's VNC page with the agent as the relay:
  `magicpipes_core::vnc` holds noVNC, the page's script, markup, style and CSP for both, the
  files are compiled into the agent and served under `/assets/vnc/<version>/` (one digest for
  both, `vnc::version`; cached for good, where the page is `no-store`, as the terminal's is),
  and `/ws` is piped to the machine once it greets as an RFB server (4502 otherwise, 4429 without
  a free place), with `COPY_BUFFER` and a 30 s write timeout. The machine is read while it is
  written to, for the same reason as the terminal's loop: a VNC server sending a screen reads
  nothing until that is taken. A desktop page serves none of the terminal's files but the font
  its style names. `add` checks the greeting too (`local_unreachable`).
  Most VNC servers don't encrypt, so the server still reads the session, as with its own page;
  what `--web` adds is the level, not secrecy from the server.
* **RDP** isn't offered (`--rdp --web` is an argument error): its page needs the server-side
  RDCleanPath step and a 6 MB WebAssembly client, which the agent doesn't carry. A private
  desktop over RDP is `add --rdp --private` with a native client through `up`.
* **Bounds:** 64 sessions in all of an agent's pages and 8 per person (`web::Limits`), a
  WebSocket message of 1 MiB for the terminal (a paste) and 64 KiB for a desktop (noVNC sends
  10 KiB at most), 10 s for the first message and 20 s to log in, 30 s for a write the machine or
  the browser doesn't take (`web::to_browser`, for output and pings alike), 120 s for an SSH connection on which nothing moves (before the login
  too, where keepalives don't run), 8 buffered messages of output per SSH session, and every
  session ends with its tunnel's token, as a `--shell` session does.
* **Tests:** `tests/web_apps.rs` (the terminal) and `tests/web_vnc.rs` (the desktop) run the pages
  against stand-ins (`common/certsshd.rs` reads `cert-authority` lines as sshd does), and
  `tests/private_machines.rs` the levels of a machine; `docs/test-plans/` has the plans they
  implement. `a_large_paste_that_is_echoed_comes_back_whole` and
  `the_machine_is_read_while_it_is_written_to` fail on a loop that writes without reading. The
  SSH stand-in takes 32 KiB of input at a time: russh, on either side, reads nothing while it
  writes to the socket, so two of them with megabytes allowed each way can wait for each other,
  which OpenSSH's sshd, reading and writing at once, doesn't do.

## Reaching private apps from a computer (`data/connect.rs`)

How a person reaches a private TCP or UDP tunnel, an SSH machine or a remote desktop from their own
computer (`magicpipes up`, below; `magicpipes connect`, which reached one at a time, is retired since
15c, and its pieces are `up`'s now). The CLI listens there and,
for each local connection (TCP) or local client (UDP), makes an HTTPS connection to the management
host: `GET /api/v1/connect/<name>`, upgraded to `magicpipes-connect/1`, with a connect pass as the
bearer token. The server opens an ordinary `ServerOpen::Data` (or `Datagram`) stream to the agent and
joins the two; for UDP the CLI writes and reads the agent's own framing (a `u16` length per datagram).
So the agent changes nothing, older agents serve these tunnels too, and the server still names a
tunnel, never an address. A name not in `by_connect` is looked up in the SSH table (`by_ssh`) with
the same check as the gateway's (`access.admits` for the person, from the client's address), so an
SSH machine is reached as `ssh nas.<domain>` with no `-J`; the bytes are the same SSH the gateway
would pass on, end to end to the machine's sshd.

* **The list of what one may reach** is `GET /api/v1/apps`, the list the Apps page shows: it takes a
  connect pass as well as an API token or the admin token, checked exactly as a connection's pass is
  (`ControlPlane::pass_principal`, against the published table), and answers on the control threads
  with `control.apps` for that person. Each app gains `reach` (whether `up` reaches it: a TCP or UDP
  tunnel with no public port, SSH, RDP, VNC; a web app only when it is a private website, from
  protocol 17) and `port` (its usual one: SSH 22, RDP
  3389, VNC 5900, a TCP or UDP tunnel the app's own port), and the answer gains `domain`, the base
  domain, and `as`, the person's email from the published table (an optional field, so older agents
  ignore it; absent for the admin token). Every answer carries `X-MagicPipes-Protocol`, which is how `up` tells this server (15)
  from an older one, whose refusal of a pass says nothing: an answer without it, or below 15, is
  `server_outdated`. There's one list and one shape, so what a pass reads is what Apps shows and
  what a connection is given.

* **A connection per connection.** Each has its own TCP flow control and its own handshake, and one
  person's bulk transfer doesn't queue behind another's. The cost is a TLS handshake for each new
  connection; one multiplexed session per `connect` would save that but put every connection in one
  queue, as an agent's session does.
* **A pass, not a session.** Signed by the server (`tunnel_auth`, kind `p`, bound to the management
  hostname), with the user and when it was issued, like a private tunnel's cookie. The handshake
  checks it, the person and `authorize(user, Connect, tunnel)` against the published table, with no
  database; so does every publish, for open connections. Signing out everywhere, a tag taken away, a
  disabled user or the tunnel going ends them.
* **Two ways to get one.** Approved in a browser, through the same device flow as `magicpipes login`
  (`POST /api/v1/passes/device`, then the `/cli` page, which says what approving gives), lasting
  `session_max_age_secs`; the browser can be on any device, which is how a machine without one signs
  in. Or from an API token (`POST /api/v1/passes`), lasting 8 hours and never past the token's own
  expiry. A connection ends with the pass that opened it (SEC-032), which at the earlier 15 minutes
  cut every long connection a script held; the owner chose 8 hours after the 2026-11 audit. The CLI
  trades the token for a new pass once it has held one 15 minutes, so each connection starts with
  nearly the whole 8 hours. The cost: a deleted token's pass works until it ends, where 15 minutes
  bounded that; what ends a person's passes at once (above) still does. Connections that follow
  the token itself are on the roadmap. A new path, not a field on `/api/v1/device`:
  an older server would ignore the field and offer to enroll a machine.
* **Refusals are "not found"**, whether the tunnel is missing, someone else's or not shared with you.
  An offline machine is `agent_offline`, a service its agent can't reach `local_unreachable`, both as
  HTTP errors before the `101`, so `up` can say which.
* **Bounds:** 64 open connections and UDP flows per person (`connect::MAX_PER_PERSON`), and in all
  they share `[ports] max_connections` with public ports; agent streams through `open_data` under the
  client's and the session's budgets, like other public traffic. A UDP flow ends after
  `udp_idle_timeout`, a TCP one after `tcp_idle_timeout` if that's set. Bad passes count against the
  client like any bad credential. The CLI keeps the same 64.
* **Threads:** the handshake is a management request, answered on the control threads (it reads only
  the published table); the connection runs on the traffic threads.
* **Audit:** approvals (`connect.approve`, `connect.deny`), and use through the gateway's report
  queue (`tunnel.connect`, once a minute at most per person and tunnel, dropped when the queue of 256 is full; the gateway,
  terminals and desktops report the same way). Dropped reports are counted, and every 10 s the
  count goes to the log (a warning) and the audit log (`audit.dropped`), so a loss is never silent
  (SEC-070).
* **What it cost** as `magicpipes connect` (`scripts/bench --suite connect`: the same HTTP
  application through a public TCP port and through `connect`, three runs; the suite now goes through
  `up --no-admin` in builds without `connect`). Static Linux in a VM, port against `connect`: small requests
  16 at a time, 102,600 a second against 75,300; new connections 23,000 against 6,750, since each makes
  its own TLS connection; one download 1,130 MB/s against 1,165, four at once 1,350 against 1,155; a
  1 GiB upload 1,130 ms against 1,010. macOS: 52,400 and 39,600; 11,300 and 3,850; 2,170 and 1,820
  MB/s, and 1,970 both; 445 ms and 530. `connect` itself held 5.5 MB on Linux and 9.7 MB on macOS. It
  runs on one thread like the rest of the CLI: two or four changed nothing on macOS.

## `magicpipes up` (`magicpipes-cli/src/up/`)

The private apps a person may open, on their computer at once, each at an address of its own and,
with administrator rights, at its usual port and under a name (docs/PRIVATE-CLIENT.md has the plan,
the owner's decisions and the trial this follows; this is phases 15a to 15c). Every connection is a
connect-pass connection (above), through `connect::Link` and its loops (`connect::serve_tcp`,
`serve_udp`), so access is checked per connection on the server exactly as above.

* **One list** (15c, `up/list.rs`): with nothing typed, `up` reaches every app the server's list
  marks `reach`, at the `port` it gives; names only narrow it. The list is hostile input: at most
  1 MiB read, a valid domain, every name one tunnel label (and valid under the domain), ports 1 to
  65535, no duplicates, a web app marked `reach` refused unless it is a private website (protocol
  17: port 443, a host that passes the same name check, an `authority` that is null or a valid
  domain; anything else refuses the list), kinds this build doesn't know skipped and
  counted, titles cut to 80 characters and shown only through `shown()`; after narrowing, more than
  256 apps is refused, not cut. The list gives ports and names, never an address or a command: the
  agent still dials only the server, and what the list says only decides where on loopback the
  person's own listeners are, and under which approved name. From protocol 16 each app has `host`,
  which must be one valid tunnel label directly under a domain `valid_domain` accepts, not
  necessarily the app's name; anything that isn't a lowercase hostname, the server's own name, or a
  hostname twice refuses the list, and a whole domain (`example.com`) or a name over 253 characters
  is left out and counted. The label is checked as a DNS label (`up/rules.rs` `dns_label`, which the
  helper's `name_under` uses too), not as a tunnel name: `www` and 63 characters are fine under a
  domain someone approved. Without `host` an app is `<name>.<domain>`.
* **Each domain is approved by the person** (15c; several since 15d): the first `up` that makes
  names under a domain (the server's, or a private name's) shows it and asks (`--domain`, repeated,
  is a script's answer). The agent keeps the answers per server in `addresses.json`
  (`Book::approve`, at most 16; `domain` keeps the first, for the version before, which reads only
  that), and gives the helper only those domains, as arguments. An app under a domain not approved
  is left out, with the command that approves it; none approved at all is `domain_not_approved`.
  One run asks at most 16 questions, and what is said of a long list names three domains and counts
  the rest, so a server listing 256 domains gets neither. While up, a new domain is never approved:
  its apps wait for the next `up`, said once. Nothing forgets an approved domain but editing the file. So the
  server proposes the domains, and nothing it says becomes a name on the computer without the
  person's yes.
* **The list is kept current** (15c, `up/reach.rs`): the agent reads it again every 30 s and when
  a connection is refused as gone or not shared, one read at a time and at most every 10 s, on its
  control threads; connections never wait for it. An app that appears gets its place in the book,
  its listener (through the helper where it has one), redirect and name; one that goes (or changes
  kind or port) loses its listener, redirect and name, with a notice. Connections already open
  through it aren't cut by the agent: the server closes those it no longer admits (a tag taken
  away, the tunnel removed, the person signed out), and one to an app that only changed kind or
  port runs until either end closes it. A list that can't be followed (a bad name, too many apps,
  another domain, a server that no longer says protocol 15) leaves the apps as they are, and is said
  once until the reason changes.
* **A sign-in ending** (15c): the listeners stay and connections are refused locally. The first
  refused pass is dropped (`Link::drop_refused`) and never presented again, since every refusal
  counts against the address's failed attempts and a few would lock the person's new pass out too;
  it is also taken out of `connect.json` if the file still holds it (off the traffic threads), so
  `list`, which scripts run in loops, doesn't present it on every run. With an API token, a refused
  pass is traded once for a new one; if that one is refused too, or the token itself is refused
  (`/api/v1/passes` answers 401), the token is never presented again by that agent: connections are
  refused locally, `signed_in` is `false`, and one line says to run `up` again with a valid token.
  The agent tells an attached command (`notice` with `sign_in`), which signs in again in its
  terminal and sends a line on its connection; the agent reads the new pass from `connect.json` (one
  other than the one refused) and the same addresses work again. `list` and `status` say
  `signed_in`, and as whom (`as`: the account's email, which the Apps list carries for a pass or an
  API token, not for the admin token); `status` says when the pass in use ends
  (`signed_in_until`, from the agent; `null` when signed out).

* **A role of the agent** (15b, `up/reach.rs`): reaching apps is the agent's second role, beside
  publishing, so one process per user holds both, and `list` and `status` show both (`up` in their
  answers). The command (`up/mod.rs`) makes sure an agent runs (one started on a machine never
  enrolled only reaches apps: `add` and `remove` answer `not_logged_in`, and it exits 3 s after
  nothing is up and no command is connected), signs in (the agent never prompts: it reads the
  pass the command kept in `connect.json`, or trades the API token the request carries, held in
  memory and never logged), reads the list and has the domain approved, then sends `up` over IPC
  and stays attached. The agent reads the list again first, so a refused name costs no password,
  then, with administrator rights,
  asks for the helper (`helper` event): the command starts it through `sudo`, where a password can
  be typed, greets it, and passes its socket with one byte (`SCM_RIGHTS`, read with `recvmsg`
  after the request line, never through the buffered reader), closing its own copy. The agent
  takes it only if it's a connected local stream socket and a helper answers `hello` on it. Then
  it sets up listeners, redirects and names exactly as 15a did, answers with the list (`up` event),
  and passes on notices (`notice` events) while the command is attached.
* **Lifetime:** the agent goes down when the command's side of the connection closes (Ctrl+C, the
  terminal closing, a kill) or it says `down` (sent before it closes, since a Windows pipe has no
  half-close: tokio's `shutdown` there only flushes; any other line is `refresh`, and an agent of
  IPC 15 takes `down` as one, then sees the side close), on `down`, when the agent stops (`agent stop`, signals; the command
  then ends with `agent_unavailable`), or when the helper's socket closes. With no app left, or the
  sign-in ended, it stays up: an app shared later appears, and a new sign-in carries on. Going down closes the listeners and every connection through them, and has
  a live helper undo; a helper gone already (Ctrl+C reaches it too) undid when it went, which is no
  error. `--detach` (with `--no-admin` for now) leaves it up until `down`. One `up` per user: a
  second is `busy`. `down` answers once everything is gone; held open (`down` with `hold`), its
  connection keeps any `up` from starting while it clears what a killed agent or helper left
  (with no agent running, it holds `agent.lock` instead). The agent records in `addresses.json`
  that a redirect table may be left while it is up with one (Linux), so `down` knows to clear it.
* **Take-over** carries it (`agent/takeover.rs`): the old agent hands the new one each app's
  listener (`up-0`…) and the helper's socket (`up-helper`) with the lock and the IPC socket, and
  after go sends the rest on their pipe (`go up`, then one JSON line, at most 1 MiB: apps, server,
  CA, API token, and, optional so agents either side ignore what they don't know: whom the list
  is for, the pass traded for the token with its expiry, and whether the token was refused). It
  stops accepting then, lets connections open through it finish within the same 30 s drain, and
  tells the attached command `moved`; the command sends `up` with `rejoin` to the new agent,
  which goes down if nobody does within 10 s. The old agent's drain also waits until the command
  has been told `moved` (at most the 10 s a line to the command may take, so a command that
  doesn't read holds nothing up for longer); before, with no connection open, it could exit
  first, and the command read the end of its connection instead. Once handed on, the old agent's
  `up` can only end as moved: its own shutdown never takes it down, and it never lets go of the
  helper, which is the new agent's. A command whose agent's connection ends without a last line
  still asks for 2 s whether a new agent holds its `up`; with no agent there (killed, nothing
  took over) it says at once that the agent stopped. The new agent greets the helper
  again before using it, and closes whatever it was handed but doesn't use, on every path.
  Only an agent that can carry `up` is handed it: one handed `up-…` descriptors says `ready up`
  instead of `ready`; an agent carrying `up` that hears plain `ready` (a binary from before,
  through `--upgrade --rollback`) stops it and refuses the take-over, saying to run `magicpipes
  down` first, and `up` carries on as it was. With nothing up, neither side says anything new, so
  agents before and after take over from each other as before.
  - An agent of IPC 14 (a 15b build, never released) carries `up` without the names it was asked
    for, so the new agent follows the whole list: every app shared with the person, not only those
    named. Released agents are all IPC 15.
  - UDP flows open through the old agent are not carried: the next datagram from a client starts
    a new flow in the new agent.
  - If the old agent is in the middle of a helper call (an app closing) as the new one greets the
    helper, either may read the other's answer. The new agent then takes nothing over (its
    greeting fails, or the old agent's call does), closes what it was handed, and the helper
    undoes once the old agent's copy of its socket closes too, as that agent exits after its
    drain; the attached command ends saying the agent stopped. Nothing is left set up.
  - The agent raises its open-file limit to 4096 at its first `up`; programs it starts afterwards
    (a new agent taking over, an upgrade's self-test) inherit the raised limit.

* **An address per app, on loopback.** Each app gets one address in `127.77.0.0/16` from `.0.10`
  up (`.0.0` to `.0.9` kept; `.0.1` for a later resolver), and a port of its own from 20000 to
  31999, kept per server and name in `addresses.json` (`up/book.rs`), at most 256. A listener on
  loopback is something the system delivers ordinary connections to: no virtual adapter, no driver,
  no packet parser fed by every program on the machine, which a TUN design (what phones need) would
  add for the same result on a desktop. The cost: containers and virtual machines don't share the
  host's loopback, and names are IPv4 only.
* **The client never runs privileged.** `up` starts its own binary as `magicpipes up-helper`
  through `sudo` (directly when already root), with one end of a socket pair as its standard input,
  and asks it for things one JSON line at a time (`up/rules.rs` has the whole list and the checks).
  The helper may add and remove loopback addresses inside the range (macOS: `/sbin/ifconfig lo0
  alias`), open a listening socket on one of them and pass it back (`SCM_RIGHTS`), replace its own
  nftables table (Linux), and rewrite its marked block in `/etc/hosts` with names that are exactly
  one tunnel label under the domain it was started with; and undo all of it. It checks every field
  again, whatever the client checked: a hostile program running as the person could be talking to
  it. It opens no network connection, reads nothing under the MagicPipes home, and runs programs
  by absolute path with an empty environment. It undoes everything when told to, when its socket
  closes (the client ended, however), and on SIGINT, SIGTERM and SIGHUP; first thing, it clears
  what a killed helper may have left (the block, every address in the range, its table).
* **Names only under approved domains.** The domains are the server's, approved by the person (above),
  kept per server; another domain later needs approving too. The helper is given the approved
  domains as arguments (`--domain`, at most 16), not in a request, and refuses any name that isn't
  one label under one of them.
* **macOS:** an ordinary user can't listen on `127.77.x` until the address is added, so the helper
  adds each as its app appears (about 8 ms each) and opens the app's port there, low or not. An
  app's own listener there takes its connections even where another program listens on that port
  on every address (the trial). A port an app doesn't use still answers with the computer's own
  programs: closing that needs a packet filter rule, a system-wide setting, so it's a stated limit.
* **Linux: a redirect table.** Every `127.77.x` address works unprivileged, but a program listening
  on a port on every address (sshd) holds that port on all of them, so the helper opens nothing:
  the client listens on the app's address at its own port, and the helper's `table ip magicpipes`
  leads the usual port there. One `nft -f` transaction replaces the whole table on every change
  (create, delete, create, so it works whether or not it was there):
  a `to_apps` chain (nat, `output` hook, priority -100; not `redirect`, which is a word of nft's
  own) with `ip daddr A tcp dport 22 dnat to A:T` per app, and a `refuse` chain (filter, `output`,
  priority 0, so after `to_apps`) that accepts what isn't in the range, then established flows,
  then each app's own listener, and refuses the rest of the range at once: a TCP connection gets
  a reset, and sending a UDP datagram there fails with "Operation not permitted" (for a sender on
  this computer, the reject is the send's own error; nft lists the rules back as `reject with tcp
  reset` and `meta l4proto udp reject`). So a name never leads to one of the computer's own
  services. Without `nft` (some containers), the helper opens
  the ports as on macOS; an app whose port is taken there gets its own port and no name. Root
  alone can list nftables tables, so `down` assumes a table may be left when the `up` that made
  one didn't finish, and runs the helper to make sure.
* **Without administrator rights** (`--no-admin`: containers, CI, the tests): no helper and no
  names; each app at its own port, on its address (Linux, Windows) or `127.0.0.1` (macOS).
* **Windows: the agent listens, and a helper of its own writes the names.** An ordinary user may
  listen there on any address in `127.0.0.0/8` and at any port (tried: 22, 53, 80, 443, 3389 and
  5432 on `127.77.0.12`, TCP and UDP; a connection to an app's address reaches the app even where
  another program listens at that port on every address; 135 and 445, which Windows holds without
  sharing, are refused, and that app gets its own port and no name, as on macOS). So the agent
  opens each app's address and usual port, and a website's port 80, itself
  (`platform::USUAL_PORTS_NEED_ADMIN`), and only the hosts file needs administrator rights. With
  `--no-names` there is no helper and nobody is asked. For names, no handle can pass between
  processes, so the agent makes a named pipe with a random name (first instance, one instance, no
  remote clients) and names it in the `helper` event; the command, because the prompt is the
  person's, starts `magicpipes up-helper --pipe NAME --domain D...` through User Account Control
  (`ShellExecuteExW`, verb `runas`, no window), sends the agent one byte once it is started, and
  closes the connection if the person said no (`admin_unavailable`); the helper connects to the
  pipe (`up/names_helper.rs`). It answers `hello` with the mode `names`, takes `names` and `undo`,
  refuses everything else, and checks each request with the same `rules::check` as on Unix. It
  connects only to a pipe on this computer with the prefix `up` uses, and with
  `SECURITY_IDENTIFICATION`, so whatever serves the pipe can't act as the helper; all such a
  program could have it do is write names under the domains on its command line, which the prompt
  showed, at addresses in `127.77.0.0/16`. The block's lines end as the file's do (CR LF), the
  file is replaced through `ReplaceFileW`, which keeps its permissions, and a file in use is tried
  again for a second. The helper takes the block out when told, when the pipe closes (the agent
  ended, however), and when its session ends; a block left by a power cut is cleared by the next
  `up` that makes names, or by `down`, which asks at the prompt for that. A debug build reads
  `MAGICPIPES_TEST_UP_HOSTS`: the tests' helper is started as it is and writes that file, so no
  test waits at the prompt; a release build ignores it.
* **One code otherwise.** The `--no-admin` path has no `cfg` in it: the
  command, the agent's role, the list, the book and the IPC events are one code on every system,
  over `platform::split_client` / `split_conn` (a Unix socket's halves; a named pipe's through
  `tokio::io::split`, which works because mio keeps a read and a write of a pipe's own in flight,
  and a broken pipe reads as end of file, as a closed socket does). Only what needs Unix is behind
  `cfg(up_unix)`: the Unix helper (`up/helper.rs`), redirects, passed sockets, and carrying `up`
  to a new agent (`up/reach/carry.rs`; `no_carry.rs` elsewhere). `build.rs` sets `up_unix` on
  Unix, and leaves it unset when `MAGICPIPES_CHECK_UP_WITHOUT_UNIX` is set, so what Windows shares
  with Unix (everything but its helper) is linted and tested on macOS and Linux, where no Windows
  target is installed; nothing ships built that way. In that build `up/no_helper.rs`, an
  uninhabited `Helper`, stands in, and `up` without `--no-admin` is `unsupported`, naming
  `--no-admin`, rather than going without names. Windows has no take-over, so an agent restarted or upgraded there stops: the
  apps go with it, an attached `up` ends with `agent_unavailable` (exit 5), a `--detach` one is
  gone (`status` shows no `up`), and `--upgrade` and `login` say to run `up` again. Nothing is
  left listening: the listeners are the agent's.
* **The hosts file** is rewritten only between `# magicpipes: begin` and `# magicpipes: end`
  (`up/hosts.rs`, a pure function): everything else stays byte for byte, and taking the block out
  gives back the exact bytes. The helper refuses a hosts file that isn't a regular file or is over
  1 MiB, and replaces it through a new file beside it (`O_CREAT | O_EXCL | O_NOFOLLOW`, same owner
  and mode, flushed), renamed over it. If names can't be written, the apps still work by address.
* **Bounds:** 256 apps; 64 connections and UDP flows in all, one semaphore shared by every app (the
  server allows a person 64); a request line of 64 KiB, beyond which the helper undoes and ends;
  256 entries per request; answers read with the same limit; the process's open-file limit raised
  to 4096 or the hard limit (a terminal on macOS starts programs with 256), at the first `up`.
  The 64 are the reaching role's own, apart from what the agent publishes. A helper clears for
  the whole computer, so two accounts on one computer running `up` at the same time take each
  other's names and addresses away. Toward the command: 64
  notices waiting, beyond which they're dropped, and 10 s for each line, after which a command
  that stopped reading is taken as gone (the `up` goes down); the helper's socket waited for at
  most 330 s (`sudo`), a `down` hold at most 10 minutes. Nothing of the role exists before the
  first `up`, and what it held goes with `down`; no panic on what the command, the helper or the
  agent before sent.
* **Private websites in `up`** (15d-3). A website is an app like the others: an address, a TCP
  listener, and each connection carried byte for byte to `connect/<name>` with the pass
  (`connect::serve_tcp`). The browser's TLS goes through still encrypted and ends at the server
  ("Private websites", above); the agent ends no TLS, holds no certificate and reads nothing of it,
  so nothing about it is new on the traffic path. With administrator rights it gets its name and
  443, and port 80 of the same address too: on macOS the helper opens both sockets (`listen`), on
  Linux the redirect table sends both to unprivileged ports, so the helper's cap on redirects is two
  per app (`rules::MAX_REDIRECTS`, 512). Port 80 never reaches the server: the agent answers it
  itself (`up/plain.rs`), reading at most the request head (8 KiB, 5 s) and writing one 308 to
  `https://<the hostname the list gave><path>`. The path is the request line's, used only when it
  starts with `/`, is printable ASCII without spaces and is at most 2,048 bytes, else `/`; the `Host`
  the request sent is never read, so a request can't send the browser anywhere else. Its
  connections have their own bound, 64 at a time for the whole `up` (one more is closed at once),
  apart from the 64 that reach the server, and 5 s for each read and write. Where port 80 can't be
  had, the website still opens at `https://`, and `up` says so. Without administrator rights
  (`--no-admin`) there is no port 80, and the website is at its address and a port of its own, which a
  browser can't use (TLS and cookies need the name): `up`, `list` and `--json` (`needs_name`) say
  so. A website's certificates from a server authority are named once per authority (the list's
  `authority`, valid domains only, a few named and the rest counted, through `shown()`), with the
  address of that authority's certificate; nothing is installed.
* **Access ending:** a connection refused as `not_found` or `forbidden` has the list read again, and
  an app no longer on it closes alone (its listener, name, redirect and address); an ended sign-in
  refuses connections until a new one (above).

## Wire protocol

Defined in `magicpipes-core/src/proto.rs`. It is a yamux session over the upgraded connection.

* **Handshake**: the agent's upgrade request and the server's `101` carry
  `X-MagicPipes-Protocol: <version>` (`PROTOCOL_VERSION`, now 18: 2 added the handshake and
  answers to unknown messages, 3 visibility and tags, 4 custom hostnames, 5 SSH tunnels, 6 private TCP
  and UDP tunnels, 7 RDP tunnels, 8 VNC tunnels, 9 several connections per agent, 10 why an app
  couldn't be reached, 11 replicas, 12 upgrades: see "Upgrades without downtime", 13 the CA that issues a
  tunnel's certificate: see "Certificate authorities", 14 the port of public addresses, below, 15
  the Apps list for a connect pass, with `domain`, `reach` and `port`, which `GET /api/v1/apps`
  says by carrying the header on every answer: see "Reaching private apps", 16 private names: a
  hostname for TCP, UDP, SSH, RDP and VNC tunnels, and `host` in the Apps list for a client that
  says 16, see "Private registrations", 17 private websites: `Visibility::ClientOnly`, which the
  server never sends to an agent below 17, and a website with `reach` and port 443 in the Apps list
  for a client that says 17, see "Private websites", 18 `client_only` for an SSH machine or a
  desktop under the server's own domain, see "Private machines"). A peer without the header is
  version 1. Each side knows the other's version before sending anything, so a new feature can
  be skipped or refused with `server_outdated` / `agent_outdated` instead of misbehaving. Bump
  the version when a peer must know about a new request, stream type or field before using it,
  and document what the version adds next to the constant. `GET /api/v1/agents` shows each
  connected agent's `protocol`, and `magicpipes status --json` shows `server_protocol`.
* **Unknown messages are answered, not dropped** (version 2): a request the server cannot parse
  gets the error code `unsupported`, and a server-opened stream the agent cannot parse gets the
  status byte `3` (unsupported). Version 1 peers dropped them, which looked like a dead peer.
* **Agent-opened stream = one RPC**: a length-prefixed JSON `Request` (`Ping`, `Register`,
  `Unregister`, `CertStatus`, `Check`), answered with one `Response`. A stream per call means no request
  ids and no head-of-line blocking between RPCs.
* **Server-opened stream = data or push**: a `ServerOpen` frame. For `Data { tunnel_id }` the
  agent looks the id up in **its own** table, connects to the local target and writes one status
  byte (`StreamStatus`: `0` ok, `1` local unreachable, `2` unknown tunnel, `3` unsupported), then
  raw bytes flow both ways. After `1`, an agent talking to a server at version 10 sends an
  `Unreachable` frame: a reason (refused, timed out, not found, permission, certificate changed,
  TLS, other) and what it saw, such as `connection refused by 127.0.0.1:8080`. The server reads it
  where the tunnel's owner will see it (its checks, and the check behind `add`), never for a
  visitor: the detail can name local addresses and paths, and the HTTP path reads the status byte
  inside `StatusPrefixed`, where it stays one byte. An older agent closes the stream after the
  byte, so reading the frame ends at once.
  `Datagram { tunnel_id }` is the same for one UDP client, followed by `u16`-length framed
  datagrams. `TunnelRemoved` tells the agent an administrator deleted a tunnel. `Reconnect` and
  `Upgrade` (version 12) ask the agent to connect again, to the server's new version, and to
  upgrade itself; both are answered with a status byte, and neither carries anything for the agent
  to act on but the request itself.
* The status byte is read lazily by the server (`StatusPrefixed`): the HTTP request is written
  immediately, so a successful request costs no extra round trip, but local connection failures
  are still attributed exactly (`local_unreachable` vs `upstream_error` vs `agent_offline`).
* **Error codes** are one enum, `magicpipes_core::error::ErrorCode`, with each code's HTTP
  status (API errors and server-generated pages) and CLI exit code. On the wire the code stays
  a string, so codes from a newer peer pass through unchanged.

## Readiness

`magicpipes add` drives `LOCAL → CONNECTED → REGISTERED → TLS_READY → PROBING → READY`
(`agent/ops.rs`), all under one deadline. The probe goes through the real public path: DNS (or
`MAGICPIPES_PROBE_ADDR`), TLS verified for the public hostname, the public listener, routing,
the yamux stream, the agent, the local application. It is accepted only if:

1. the response carries `x-magicpipes-probe-ack: <tunnel id> <nonce>`. The server adds this only
   to responses that came from the tunnel's upstream, and strips any `x-magicpipes-*` header an
   application sets, so infrastructure errors and impostor servers cannot produce it;
2. there is no `x-magicpipes-error` header (always present on MagicPipes-generated responses);
3. the agent's per-tunnel counter of streams that reached the local target increased.

Port tunnels replace the last two steps with `CHECKED` (the server's `Check` RPC) and, for TCP,
a connection to the public port that must arrive back at the agent (a warning, not a failure).

## Agent process lifecycle

* The CLI checks `agent.sock`. If nothing answers, it spawns `magicpipes agent run --detached`
  (`std::process::Command`; the only code between fork and exec is `setsid()`), with stdio
  redirected to `agent.log`. No Tokio runtime is ever forked: the new process builds its own.
* The agent takes an exclusive `flock` on `agent.lock`. Concurrent spawns lose the lock and
  exit 0; every CLI then connects to the single winner. Holding the lock proves any existing
  socket file is stale, so it is removed and re-bound.
* A CLI holds a shared lock on `agent-start.lock` for as long as it waits for an agent, and a
  `--detached` agent that gets `agent.lock` runs only if some CLI holds it. Otherwise a spawn
  that was slow to start could get the lock after the winner had been stopped, and run with
  nobody waiting for it. An agent run in the foreground (`agent run`) doesn't check.
* IPC is newline-delimited JSON over a Unix socket: mode 0600, inside a 0700 directory, and the
  peer's uid is checked against the agent's. On Windows it is a named pipe named after a hash
  of `MAGICPIPES_HOME`, created as the first instance (so no other process can own the name),
  rejecting remote clients and using the default pipe ACL (the creating user, SYSTEM and
  Administrators). The agent is started with `DETACHED_PROCESS`. All OS-specific code lives in
  `magicpipes-cli/src/platform.rs`. Operations: add, remove, list, status, shutdown
  (`if_idle` variant used to clean up an agent a failed `add` started; an agent reaching apps
  isn't idle), hand over, and `up` and `down` (IPC 14; an older agent answers `bad_request`,
  which the command reports as `agent_outdated` after checking `status` first, so it sends such
  an agent nothing else). `up` is the one request that lasts: see "`magicpipes up`".
* **Not enrolled:** `magicpipes up` starts an agent on a machine never enrolled. It reaches apps
  and nothing else, says `"connection": "not_logged_in"`, and exits once nothing is up and no
  command has been connected for 3 s. `login` while it is up hands over to a new agent with the
  new identity, which carries the `up` on; otherwise `login` stops the agent as before.
* Registration is serialized inside the agent, so concurrent `add`s of one port yield one
  tunnel.
* **Take-over** (`agent/takeover.rs`, Unix): a background agent can hand everything to a new one,
  which is how `magicpipes --upgrade` changes binaries without a gap. It starts the binary at its
  path with `agent.lock`'s descriptor, its IPC listener and a socket pair inherited
  (`magicpipes_core::fds`): `flock` belongs to the open file, so the new agent holds the same lock
  and no third agent can start in between, and no command ever finds the socket gone. The new agent
  connects as a new run naming the old one (`X-MagicPipes-Replaces`), registers its tunnels, says
  ready; the old one stops accepting commands, says go, waits for its streams (counted in
  `forward`, and those open through `magicpipes up`) for up to 30 s, and exits without removing
  the socket or the pid file, which are the new agent's. With `up` running it carries that too
  (see "`magicpipes up`"). An agent run in the foreground isn't taken over: its service manager or container
  owns its process.
* Agent state (`tunnels.json`) is written atomically (temp file plus rename, mode 0600).
* **At sign-in** (`magicpipes agent install`, `install.rs`; Windows so far): what the system starts
  is `magicpipes agent start`, the command a person would type, so there is one kind of background
  agent whoever started it: detached, logging to `agent.log`, stopped by `agent stop` and replaced by
  `--upgrade` like any other. Nothing new runs with rights, and nothing supervises it: an agent
  that ends is started again by the next command, as before.
  * **Windows: a task of the Task Scheduler** (`install/task.rs`). An account may make a task that
    runs as itself at its own sign-in without administrator rights; only the trigger for any
    account needs them. So the task names the account, by its security identifier, both as who
    signs in and as who it runs as, with `LeastPrivilege`. A registry `Run` key would do too, but
    a task can be run on demand, which is how `install` shows it works and how the tests run it.
  * **No window:** `magicpipes` is a console program, and a task that runs one opens a console
    window at every sign-in. The task starts it through the system's console host
    (`conhost.exe --headless`), which gives it a console nobody sees.
  * **Through `schtasks.exe`**, from the system's folder by its whole path, with a time limit and
    its output read up to a bound (`platform::access::run_hidden`). Only its exit status is read:
    its messages are in the system's language. It can't say why it shows no task, so that is taken
    as no task. The task is given as an XML file, written in the home for that moment.
  * **One task per account and home**, named after a digest of both: every account's tasks share
    one list, and two homes are two agents. A task has no environment, so it passes the home as
    `agent start --home`, which sets `MAGICPIPES_HOME` before the process has a second thread;
    `install` refuses where `MAGICPIPES_SOCKET` or `MAGICPIPES_CONFIG` chooses the agent, since the
    task couldn't say so.
  * **Run again, it changes only what differs:** the task's description carries a digest of the
    whole task as this version writes it, so a moved program, a new version's settings or a task
    switched off by hand are each put right, and anything else is left alone.
  * Settings that matter: no stop or refusal on battery (the scheduler's defaults would leave a
    laptop without its agent), one instance at a time, and a five-minute limit that only ever ends
    a start that hangs; the agent isn't the task's process and outlives it.
* **The system agent** (`--system`, `install/system.rs`; Windows so far; the plan is ROADMAP
  "System install"). The same program as a second agent with another home, and no new mechanism:
  `--system` sets `MAGICPIPES_HOME` to the system's folder before the process has a second thread,
  and drops `MAGICPIPES_SOCKET` and `MAGICPIPES_CONFIG`, so nothing in an administrator's
  environment redirects it.
  * **What it runs as.** Local Service, by a task at startup that runs `magicpipes --system agent
    run` in the foreground. Being a service and having rights are separate: it has none, and what
    a bug in it costs is what that account can reach. An account of its own would need a password
    stored for the task, so it shares Local Service with whatever else runs as it.
  * **Who may command it** is decided by the system, not by the agent: its home's permissions and
    its pipe's (the default: the account that made it, the system, administrators). The command's
    own check for an elevated terminal only makes the refusal readable.
  * **The home can't be planted.** Any account may make a folder in `C:\ProgramData`. So `install`
    makes the home with its owner and permissions in the one call (`CreateDirectoryW` with a
    security descriptor), takes an existing folder only if its owner and list are exactly the
    home's or it is empty (then sets them and looks again), and refuses a link. Every `--system`
    command checks the same before it reads or writes there.
  * **The program can't be replaced by its users:** the task runs a copy under `Program Files`,
    put there as an upgrade puts a binary (the one it replaces is kept beside it).
  * **Started only as the system starts it.** A command that needs the agent runs its task
    (`client::ensure_agent`) instead of starting a process, which would run as the administrator.
    Not enrolled, the agent says so in its log and ends without an error.
  * **Not restarted if it ends.** The scheduler's "restart on failure" tries again a task that
    couldn't be started, not one whose program ended with an error (tried by hand: a task ending
    with 1 ran once in two and a half minutes), so the task doesn't set it and nothing claims it.
  * **Terminals** are off unless the task's command line says `--allow-shell`, where the agent's
    account can't change it; checked when a terminal tunnel is added and again when one is opened.
  * **Its log** is a file: the process points its error output at `agent.log` when it starts
    (`SetStdHandle`), since nothing reads what a task writes.
* **Who answers at the pipe** (Windows, SEC-051). While no agent runs, any account can make a pipe
  with the agent's name. A command therefore asks who owns the pipe it opened (`GetSecurityInfo`)
  and sends nothing unless that is the account the agent runs as (its own, or Local Service with
  `--system`), the system, or administrators, whose pipe an agent started from an elevated
  terminal has. Otherwise the command fails saying so, and doesn't start an agent. Tried with one
  account only: the refusal itself has unit tests of the rule and none with a second account.
* **Who may open the pipe, and the state folder** (Windows, EXC-11). Both are made with their
  permissions, never left to the system's choice. A pipe (`access::private_pipe`: the agent's, and
  the one a names helper connects to) admits the account that makes it, the system and
  administrators; the system's own list for a pipe also lets everyone open it for reading (seen
  on Windows 11 on 2026-12-23), which is enough to hold one of its connections. The state folder
  (`access::private_dir`, Unix's 0700) gets the same three, for itself and all it holds, with
  nothing passed down from the folder above, which matters where `MAGICPIPES_HOME` is outside the
  profile; one that exists is looked at by each process once and closed if it differs. Where it
  can't be closed (another account's folder, or a drive without permissions, which takes them and
  keeps none) the command refuses, as on Unix (the owner's decision, 2026-12-23); the refusal was
  tried with a folder whose permissions can't be changed, not with such a drive. The
  system agent's home is left as `agent install --system` made it.
* **In a container** (`agent run` in the foreground; [KUBERNETES.md](KUBERNETES.md)): tunnels can be
  declared in `MAGICPIPES_TUNNELS` or `MAGICPIPES_TUNNELS_FILE`, one per line as `add` arguments,
  parsed by the same clap definition and checks as the command (`declared.rs`), so a declaration
  can't ask for anything `add` can't. They're checked before anything starts, and a bad line stops
  the agent. Once connected, `agent/declared.rs` removes the tunnels in `tunnels.json` that aren't
  declared, then runs each declaration through the same `Agent::add` as IPC, with steps discarded,
  retrying at 1 s doubling to 30 s; at most 100. `MAGICPIPES_HEALTH_LISTEN` starts a small HTTP/1
  listener (`agent/health.rs`: 16 connections, 5 s for headers, 10 s each, no keep-alive) for
  `/livez` and `/readyz`, which reads the session state and each declared tunnel's registration.
  None of it touches the data path. A `--detached` agent ignores all of these, as it does the
  first-start enrollment from `MAGICPIPES_SERVER` and `MAGICPIPES_TOKEN`.
* **Ingress objects** (`MAGICPIPES_INGRESS_CLASS`; `agent/ingress.rs`, `agent/kube.rs`). The gateway
  agent is its own ingress controller: no `kube-rs`, but a client of a few calls on the agent's
  hyper/rustls stack, trusting only the cluster CA and reading the service account's token again for
  each request. It lists Ingress objects, then watches from that version (bookmarks on; a 410 or a
  broken watch lists again), parsing only the fields used, at most 1 MiB an event and 16 MiB a list,
  2000 objects and 200 tunnels. Each rule becomes `add` arguments (the Service's cluster IP and
  port, looked up in the Ingress's namespace only) checked by the same clap definition, and is
  declared in `agent/declared.rs`, which keeps a live set: a changed declaration ends its tries and
  starts new ones, a removed one removes its tunnel. Readiness waits for the first list. Statuses are
  patched (JSON merge patch) every 10 s when a host's tunnel has come or gone. The agent still dials
  only what the local configuration names, here the cluster's own objects; the server names nothing. `MAGICPIPES_CONFIG` moves
  `config.json`, which the agent only reads, to a read-only Secret.

## Lifecycle policies

* **Route removal** (agent `remove`, admin delete): new requests get 404 immediately. In-flight
  requests on that tunnel run to completion; the agent also stops accepting new streams for it.
* **Long-lived connections** (WebSockets, port connections) are checked again on every publish,
  public tunnels' included, and closed once the tunnel no longer admits them, for example when it
  turns private, or is removed. A website's also end when it stops being reached from the side they
  came from (`gate::still_admitted`): one opened on a public listener when it turns reached only
  through `up`, one through `up` if it stops being so. A removed tunnel's WebSockets get 2 s for the agent to end them
  first, so a web terminal can tell its viewers. Requests are short, and aren't interrupted.
* **A removed tunnel's name is held** (`control/held.rs`, `store/held.rs`, migration 21; SEC-007
  and SEC-012's remainder). A tunnel's name is its address: colleagues come to know `wiki` as
  private, and a browser keeps what the name's pages left in it (a service worker, a cache). So
  every removal (the agent's, an administrator's, a revoked machine's, a removed hostname's) first
  writes a row in `held_names`, under the registry lock and before the tunnel's row goes, for
  `agents.name_hold_days` (30). While it runs, a new tunnel takes the name or the hostname only
  for the same holder: the user who owned the machine, so any of their machines, or the service
  agent itself, which means nobody once that agent is revoked. Anyone else gets `name_taken`, as
  for a name in use, with nothing about who had it. A hold remembers that the tunnel was private,
  and then the name comes back only as private (`public_not_allowed`): a copy of a machine's
  token can't make a private hostname public by removing the tunnel and adding it again, which
  is why only an administrator releases a hold (`DELETE /api/v1/held-names/{name}`, the Tunnels
  page; audit `name.release`), never the machine. A new tunnel that takes its held name ends the
  hold. Holds are read only where a new tunnel is made, which already writes to SQLite; an
  agent registering its tunnels again by id reads none. A hold that can't be read refuses the
  tunnel. One holder has at most `agents.max_held_names` (1000) holds: at the limit their new
  tunnels take only names they already hold, and no hold is dropped to make room, since that
  would free a name early for exactly whoever churns names. Removing a tunnel is never refused,
  so a holder's rows are bounded by the limit plus the tunnels they have. Holds that have ended
  are deleted hourly. `name_hold_days = 0` turns all of it off. During an upgrade the previous
  release ignores the table, so a name removed through it is free at once, as it was before.
* **Agent revocation** (admin): the agent row and its tunnels are deleted in one transaction,
  the routes are unpublished (404) and the live session is closed. The agent's reconnect gets
  401 and it reports `unauthorized`. `attach_session` re-checks the agent under the registry
  lock, so a connection that authenticated just before the revoke cannot attach after it.
* **Agent disconnect**: routes stay registered and answer `502 agent_offline`. The server drops
  sessions without a ping for `session_timeout_secs` (default 45 s; agents ping every 15 s).
* **Agent reconnect**: the newest session of an agent replaces the old one, unless replicas are on
  for it (above). The agent
  re-registers every local tunnel by id (idempotent). A tunnel deleted on the server meanwhile
  returns `not_found` and is dropped locally.
* **Server restart**: tunnels persist in SQLite and cached certificates in `data_dir/certs`.
  Agents reconnect with exponential backoff (0.5 s → 30 s, ±20% jitter).
* **Tag edits in the UI** send the tags the page showed (`base`) and the tags wanted; the
  control plane applies only the difference to what is stored now (`change_user_tags`,
  `change_agent_tags`, service agents only), reading and writing under the state lock. Personal
  tags never appear in the picker and survive every edit. Two administrators changing
  different tags of the same user at once both keep their change. The API's `PATCH … {tags}`
  still replaces the whole list. Tags an administrator makes up in the picker travel as
  `create` fields and are registered just before the change (`Submitted::create_missing`). The picker dialog (`mgmt/ui.js`) is an enhancement over a page
  of checkboxes at the same URL, so the UI still works without JavaScript; the tag registry
  reaches it as a JSON data block, which the CSP doesn't treat as a script.

## Upgrades without downtime (phases 12 to 12d)

Releases carry `release.json`, each binary's address, SHA-256 and size, and `release.json.sig`, its
Ed25519 signature, made in the release workflow's `release` environment with a key whose public half
is compiled into the binaries (`release::RELEASE_KEYS`). A binary installs only a release signed by
one of those keys (checked with `ring`), with a binary for its own platform, of a newer version than
its own; it downloads to `<binary>.new` beside itself, checking size and SHA-256 as it goes (at most
256 MiB, 30 s between pieces, 10 minutes in all, redirects never from `https` to `http`), runs its
`--version`, links the running binary to `<binary>.old`, and renames the new one over it, so the
path is never without a binary (`upgrade.rs`). On Windows the running binary is renamed aside first,
which Windows allows; a kept one that an agent not restarted since still runs is renamed aside too
(`<binary>.old-1`), and removed by a later upgrade. Debug builds also trust `MAGICPIPES_TEST_RELEASE_KEY`, for the tests.

**The server hands over** (`handover.rs`, Unix), asked by `magicpipesd --upgrade` (which writes a
request file and sends `SIGUSR2`, the pid from `magicpipesd.pid`), the Settings page, or `systemctl
reload`. The old process backs up the database (`VACUUM INTO`, newest 5 kept), has the new binary
read the configuration and migrate a copy (`magicpipesd rehearse`), then starts it with every
listening socket inherited, ports included, and a Unix socket of their own. The new process adopts
the sockets instead of binding (a listener the configuration moved is bound anew) and migrates the
database. It accepts on its TLS listeners only once it has every HTTP tunnel's certificate and the
management hostname's: until then the old one, which has them, takes every new connection from the
sockets they share, since one the new process took would be refused its handshake. It waits at most
10 s, since a certificate slower than that is being ordered from an ACME CA, for a name the old
process has none for either. Listeners without TLS (port 80, SSH, the DNS-01 responder) start at
once. Then it says ready; only then does the old one stop accepting, so the kernel queues every new
connection on sockets the new process accepts from, and none is refused. The old process then asks each agent at protocol 12 to reconnect (`Reconnect`):
the agent dials new connections, which reach the new process, and leaves the old ones to the old
process, which closes each once it carries no stream (`MuxHandle::data_streams`, its pool of idle
connections emptied and closed first). Older agents' connections are closed once idle, and they
reconnect as after any restart. The new process holds requests for those agents' tunnels
(`DataPlane::wait_for_agent`: their routes have no agent yet) until they arrive, at most
`hold_secs` and 4096 at once, so the moment between stopping and reconnecting costs a short wait
rather than errors; TCP ports wait the same way, UDP doesn't, since one socket carries every flow.
A connection the old process accepted a moment before it stopped gets its first request answered
before it closes (`listen::FirstRequest`). On a plain stop (`SIGTERM`, a container restart) nobody
takes the new connections, so those close at once instead (`listen::Stop::nobody_takes_over`):
browsers keep spare connections that never send a request, and waiting for them held a stopping
server for its whole 15 s, which was then the outage of every restart behind Docker. The old process finishes what's under way, up to
`drain_secs`, and exits once systemd knows the new one is the main process (`MAINPID`, which needs
`Type=notify`: the old process says so, and the new one too where `NotifyAccess=all` lets it). Background work (certificate renewals, sweeps, checks,
alerts) runs in one process at a time: the new one starts its own when the old one stops accepting.
Tested end to end with requests, TCP round trips and a slow response going on through it
(`the_server_hands_over_to_a_new_process_without_dropping_a_request`), and with the new process's
certificates held back (`a_new_server_process_takes_no_connection_before_its_certificates_are_in`,
through `MAGICPIPESD_TEST_HOLD_CERTIFICATES`, which only debug builds read): every handshake in
that window is the old process's, and with the old one stopped too, a handshake waits in the queue
until the new one has its certificates. Accepting first, the new process used to refuse one now and
then on a busy machine.

Costs left in place: one relaxed load per request on every connection (`FirstRequest`), and two
atomic additions per agent stream (counting what a take-over waits for). A route with no agent
looks at the hold before failing, which takes a lock only on that already-failing path.

* **Migrations keep the previous release working.** For a few seconds the old process may still
  write to a database the new one has migrated, and a failed handover leaves the old one running
  on it. A migration adds tables and columns (with defaults) and doesn't rename or drop what the
  previous release reads; anything else waits for the release after. `rehearse` tries the new
  migrations, not the old code against them, so this is a rule, not a check.
* **What doesn't move**: rate-limit counts, sign-ins and device logins in progress, the last day of
  history kept in memory, UDP flows, and long connections past `drain_secs`.
* **Where it doesn't apply**: Windows, launchd and systemd with `Type=simple` (the new process
  would be stopped with the old one), and containers (the image is the thing to upgrade). `blocker`
  says which, and the Settings page and `--upgrade` say so instead of trying.

**Agents** upgrade with `magicpipes --upgrade`, which installs the binary and has the running agent
hand over (take-over, above). On the server a run naming another of the same agent
(`X-MagicPipes-Replaces`) is attached beside it with the old one marked leaving: it gets no new
streams while another run can take them, even with replicas off, and goes when its connections
close.

**The check after `add` is the one connection the agent makes to an address from the server's
answer** (`TunnelInfo::public_url`), so it is held to the same rule (SEC-049): the host must be
the tunnel's own hostname, one label under the base domain kept at enrollment or the custom
hostname this machine asked for, never something that reads as an IP address; and the port must
be the one the server's public addresses use. The agent can't work that port out (it is the
server's `url_port`, not the management port it connects to), so the server says it: in the
enrollment answer and, for machines enrolled earlier, in `X-MagicPipes-Public-Port` on the
handshake (protocol 14). The agent keeps the first value it is told in `config.json`
(`public_port`) and never replaces it from the wire: a server that turns hostile later can only
name the port the honest one named. The price is that an operator who changes the public port
has to clear that line on each machine; `add` says so. Until a machine has been told, by an
older server, the port is the answer's, as it was before.

**Asking an agent to upgrade** (`ServerOpen::Upgrade`) is the server reaching into someone else's
machine, which the rule "the server names a tunnel, never an address" exists to prevent. It stays
inside that rule: the message carries nothing, and the agent answers it only if its own user turned
it on (`magicpipes --upgrade --allow-remote`, kept in `config.json`, which the server can't write).
The agent then reads the release from its own source and checks the signature itself, so the most a
compromised server can do is have an opted-in machine install a genuine newer release early. It
can't keep one installing and rolling back either: after a failed upgrade the next ask waits 10
minutes, doubling after each further failure up to a day (`agent/upgrades.rs`, SEC-054). Asks a
minute apart at most are taken otherwise; debug builds read `MAGICPIPES_TEST_ASK_COOLDOWN_SECS` in
place of that minute, so a test can ask past it without waiting.

## Security model (Milestone 1)

* Credentials:
  * **admin tokens**: API bearer tokens and a UI login; always valid, whatever else is
    configured (break-glass);
  * **user passwords**: Argon2id (19 MiB, 2 iterations, 1 lane), at most 4 hashed at once on
    the blocking pool; an unknown email is checked against a throwaway hash so it takes as long
    as a wrong password. Administrator-set passwords must be changed at first sign-in;
  * **single sign-on** with OpenID Connect providers (`oidc.rs`, `control/oidc.rs`,
    `mgmt/oidc.rs`): the authorization code flow with PKCE and an exact redirect URI. State,
    nonce, verifier and destination travel in a signed 10-minute `__Host-mp_oidc` cookie, so
    abandoned sign-ins cost the server nothing and a callback only works in the browser that
    left. ID tokens are verified with `ring`, RS256 and ES256 only, against the issuer, audience
    (`azp` too when there are several), expiry and nonce. Metadata is fetched on first use and
    kept for an hour, at most once a minute while it's in hand (every 5 s while it isn't). Each
    request to a provider has 4 s and 256 KiB, redirects aren't followed, at most 16 code
    exchanges run at once (`users.max_sign_in_exchanges`) and each provider may hold an equal share
    of them, at most half: 8 with one or two providers, 5 with three, 4 with four
    (`control/oidc.rs` `share_of`), so however many providers stop answering, they hold only their
    own sign-ins and the last one keeps its share (SEC-081; with more providers than places each
    holds one and that no longer follows), and a failed exchange counts against the client's failure limit, which
    is checked before the next one. Providers must be HTTPS (plain HTTP to this machine only, for
    tests). GitHub (`github.rs`) is the same flow without the OpenID Connect parts: there's no ID
    token, so who someone is comes from its API over TLS with the token the code buys, which isn't
    kept. A provider's `kind` says which it speaks. This is control-plane work; nothing here is on
    the data path. Who gets in is described in the README: accounts are keyed by `(issuer, subject)`, and only a verified
    email (any address, on a provider an administrator marked `trust_email`) can create or link
    one;
  * **invitations and emailed links** (`mail.rs`, `control/email.rs`, `mgmt/email.rs`), if there's
    a mail server: 256-bit codes, of which only digests are stored and a used one is deleted. A code
    is in the link's `#fragment`, so it reaches no server's logs, and only a POST uses it, so a mail
    scanner opening a link changes nothing. An invitation becomes an account in one transaction, with
    a password or a provider's identity; the code is the proof, so a provider's own idea of the address
    doesn't matter. A sign-in link needs a password and a verified address: an address an
    administrator typed could be someone else's, and on an account that only uses a provider a link
    would get around that provider's checks. So a person proves their address with a link that only
    works in their own session, or else the owner of a mistyped address could confirm it. Asking for a
    link joins a queue and returns, and the lookup, the code and the mail server are all in the
    background, so neither the answer nor its timing says who has an account. Ending someone's
    sessions ends their links, and invitations end when whoever sent them is disabled or demoted.
    Public forms are refused from other sites (`Sec-Fetch-Site`), since signing a browser in to the
    wrong account is as bad here as at the password form. None of it is offered behind an
    authenticating proxy;
  * **an authenticating proxy** (`proxy_auth.rs`, `mgmt/proxy_auth.rs`), if configured: a signed
    token, checked as an ID token is but without a nonce, or a plain header from a
    `trusted_proxies` address with a shared secret. A header sent twice counts as nobody. A layer
    in front of the page handlers turns that into a normal session, and every page request must
    keep naming the session's user, or the session ends. So passwords and providers aren't offered,
    whose sessions couldn't last; admin-token sessions don't depend on it. Accounts follow the
    same rules as single sign-on (`control/oidc.rs`). A refusal is only logged, since every page
    request would otherwise add to the audit log;
  * **user API tokens** `tok_<id>.mpu_<secret>`, acting as their user with the user's current
    role, at most 20 per user, optional expiry;
  * **single-use enrollment tokens** with an expiry;
  * **per-agent tokens** `ag_<id>.<secret>`.

  A UI login becomes an HttpOnly, Secure, SameSite=Lax `__Host-` session cookie plus a
  per-session CSRF token on every form (Lax, so a private tunnel on another site can send the
  browser here to sign in). The management CSP has `form-action 'self'`, which browsers apply to
  a form's redirects too, so a form never redirects off the management host: sign-in continues
  to a tunnel through a page that navigates on its own. It also allows `img-src 'self'`,
  for the favicons (`mgmt/assets/`). Sessions are rows in SQLite (hash of the cookie): they
  survive restarts, at most 20 per user, and end on logout, "sign out everywhere"
  (`users.sessions_valid_after`), a password change, or when the user is disabled.
  `sessions_valid_after` is the second of the revocation (or one after the previous revocation,
  if that is later, so a second revocation in one second ends what the first let through), and only what was issued after it
  counts (`tunnel_auth::outlives`): sessions, tunnel cookies and sign-in codes, connect passes,
  pending sign-ins, and the terminals and desktops a session opened. Whole seconds can't tell what
  came before a revocation in its own second from what came after, so whatever is issued in that
  second counts from the next one (`tunnel_auth::issued_after`): what came before ends, and a
  sign-in right after still works.

  Tokens have ~256 bits of entropy (session cookies too; CSRF tokens and web terminal keys
  ~190) and are stored as SHA-256 digests, compared in constant time. Failed logins and
  enrollments are rate-limited per client (IPv6 per /64, at most 10,000 tracked); valid
  credentials are accepted even from a rate-limited client, so nobody can lock an admin out.
  Passwords can be guessed, so each account also has its own limit, checked *before* the
  password: after 10 failures in 15 minutes, one attempt per 10 seconds (at most 10,000
  accounts tracked). That slows guessing without letting anyone lock an account out. Neither
  table makes room by forgetting an entry that is blocked or slowed down; when every entry is,
  what doesn't fit is counted together in one of 4,096 buckets (a keyed hash of the account, or
  of the client's /24 or /48), which then limits everyone in it. A full table never means "not
  counted"; while an attack keeps one full, an honest person in a busy bucket is slowed: an
  account shares its bucket's one attempt per 10 seconds; a client the bucket doesn't remember
  failing (it keeps the last 16) shares one failed attempt per 30 seconds with the others, and
  is refused for the rest of the bucket's 5 minutes only once it has failed itself (SEC-057).
* Roles: `admin` and `member`, checked only through `authz::authorize`. Users can't change their
  own role or status. The audit log (bounded: 90 days by default, at most 100,000 rows) records
  sign-ins, failed sign-ins, account changes, tunnel deletions, agent revocations and
  enrollment tokens. Past 100,000 rows the hourly prune takes from whoever wrote the most: each
  actor (a machine, a person, anonymous failed sign-ins together, the server's own doings as
  `server`: `audit.dropped`, `session.ended` when a provider stops vouching, `user.disable` for an
  account gone idle, SEC-087) keeps its newest rows up to the
  largest equal share that fits, so a machine registering tunnels in a loop pushes out only its
  own rows (SEC-066). Between prunes the table grows with what is written.
* The management UI, API and agent endpoint answer only for `management.hostname`: its TLS
  listener has no certificate for other names and returns 421 for another `Host`. Tunnels share
  the parent domain, so serving the UI under a tunnel's name would hand its cookie to that
  tunnel's application.
* One port for both (`management.listen` = `public.https_listen`): the management host is a
  second site on the public listener, the way a tunnel is a route on it, without a load balancer
  in front to split the port by name. The handshake's SNI decides, once, which side serves the
  connection (`listen::serve_with_site`), and the certificate follows the same name
  (`certs::WithManagement`): the management hostname gets only what `SingleHost` gives it, never a
  tunnel's or one people brought, and a tunnel's name never reaches the management side. Each
  side then checks `Host` against that name as before (421). Until the handshake names its side,
  a connection counts as one being set up, bounded like the public listener; then it takes a place
  on that side only, the tunnels' counts or the management ones, and is dropped if that side is
  full. The two never share a count, so a client with every place it may have on tunnels (an
  office behind one address, or everyone on the LAN behind hairpin NAT) still reaches the
  management host, and the reverse (`the_site_and_the_tunnels_count_apart`). A PROXY header comes
  before TLS, so `management.proxy_protocol` must equal `public.proxy_protocol`. Agents' sessions run on the same
  connection code either way, so this costs tunnels one comparison per handshake and nothing per
  request. Sign-in, its cookies and its addresses are unchanged: they follow the management
  hostname, not the socket.
* Client addresses come from the TCP peer unless it is in `trusted_proxies`; then from its
  PROXY header (listeners with `proxy_protocol = true`) or the right-most untrusted
  X-Forwarded-For entry. A PROXY header that relays a connection without naming its client (v1
  `UNKNOWN`, v2 with an unspecified family or Unix addresses) gives it `[::]:0`
  (`proxy_header::UNKNOWN_CLIENT`): it matches only an allow-list open to everyone, its
  `X-Forwarded-For` isn't believed, and all such connections share one client's limits. Only v2
  `LOCAL`, the proxy's own health check, keeps the proxy's address (SEC-036). Tunnels receive `X-Forwarded-For` rewritten accordingly; from untrusted
  peers `Forwarded`, `X-Real-IP` and the other headers that say how a request came (port, prefix,
  server, scheme, original URL or host: `forwarded::FORWARDING`) are dropped. From every peer,
  a name with `_` that reads as one of those, an `x-forwarded-*`, an `x-magicpipes-*` or an
  identity header once `_` is `-` on both sides is dropped (`proxy::only_the_servers`, SEC-028,
  SEC-045), as servers
  such as Puma before 6.4.3 and CGI map both spellings to one variable.
* Data streams need no separate credential: the server opens them only on the authenticated
  session of the agent that owns the tunnel, and the agent only dials targets from its own table.
  The server can name a tunnel, never an address.
* Hostname ownership: names are unique, tied to one agent, validated (DNS label rules, reserved
  names, management hostname; new tunnels also can't take names that pass for a sign-in page,
  `SIGN_IN_NAMES` in `control/registry.rs`, which existing ones keep). Another agent cannot register or query them. A custom hostname
  (`add --hostname`) must first be registered by an administrator for one user's machines or one
  service agent (`control/hostnames.rs`, checked with `authorize` on `Resource::Hostname`; a
  personal agent asks as its owner, without an administrator's role). It is an exact name, not
  the management hostname, the base domain or a `<name>.<base_domain>` tunnel name, and with the
  development CA it must be under the base domain (the CA is name-constrained). Removing the
  registration deletes the tunnel on it.
* Private HTTP tunnels admit users who share a tag with them that grants access (exact match),
  after signing in, and nobody else: owners get in through their personal tag (`user:…`), which
  the server puts on every tunnel of their machines; administrators manage tunnels but don't
  get in through their role. Only administrators assign tags to people and service agents, and
  a tunnel can carry only ordinary tags its publisher holds (its owner's, or a service agent's
  own), checked on every registration that names tags, so nobody can widen access by tagging
  their own tunnel, and turning a tag's access on opens nothing to a group the owner isn't in.
  Anyone's personal tag may go on a tunnel, to share it with that person. Personal tags are
  random (`user:k8p4x2m9qa`), held only by their user, always grant access, and go only with the
  account. A tunnel's tags are its own: removing a tag from its owner doesn't unshare it. A tag the directory doesn't know grants nothing; a visibility stored in a form
  that can't be read keeps the tunnel private. Members enroll only their own machines, which
  have no tags of their own.
* A new port tunnel needs `--allow-cidr` or `--allow-any`, and re-adding keeps its list (the CLI
  decides this, so a modified one can still ask for an open port: it's a safeguard for its user, not
  a limit on them). The server never widens a public port's list in place: a registration whose
  list lets in anyone the stored one doesn't (`cidr::narrows`) keeps the stored list (audited as
  `tunnel.allow_kept`), and one asking for no list with a visibility is refused. UDP allow-lists aren't authentication, since a source address can be forged. The server
  enforces allow-lists on every connection, and an allow-list it cannot read keeps the tunnel
  unpublished (fail closed); behind a TCP proxy, only `proxy_protocol` with `trusted_proxies`
  makes the checked address the client's. Raw ports are bounded by `[ports] max_connections`
  (TCP), `udp_max_flows` per tunnel and `max_ports_per_agent`. That pool is one for every port
  tunnel of every machine, and a raw connection has no request that ends and, by default, no idle
  time-out, so two shares apply to public ports' connections (`ports::Shares`, SEC-091): one
  member's tunnels, across all their machines, hold at most `max_connections_per_member` (a
  quarter of the pool unless set; a service agent, which nobody owns, has a share of its own),
  and one client address (`forwarded::network_key`, as on the listeners) at most
  `max_connections_per_client` (256). Both are counted when a connection opens (the address
  once the PROXY header has named it, the member once the route is known) and given back when
  it ends: two brief locks per connection, none per byte. What they leave: four members who
  each fill their quarter, or 40 addresses at 256 each, still fill the pool at the defaults;
  connect-pass connections (`magicpipes up`) take places from the same pool under their own limit of 64
  per person, not under a member's share.
* No open proxy: `CONNECT` is refused, absolute-form URIs must match `Host`, and the TLS SNI must
  equal the `Host` header (421 otherwise). Unknown hostnames get no certificate at all, since
  certificates are never issued on demand from SNI.
* Bounded resources: connection semaphores per listener and per client (an IPv4 address or an IPv6
  /48, `forwarded::network_key`: counted per /64, two /64s of one /48 held every place of the
  tunnels' side with requests that never finish, SEC-077; held by the
  connection's task on every listener, and by a proxied WebSocket for as long as it lasts; an
  agent's authenticated session gives its place back once upgraded; when a listener's places, or
  one side's of the public listener, run out, the connection that has waited longest without a
  request under way, still in its PROXY header or TLS handshake, before its first request, or kept
  open after an answer, gives way to the newcomer, so addresses holding silent connections, or
  connections that ask once and keep quiet, can't keep others out; a connection in the middle of a
  request keeps its place, except on the management host, where, when none is idle, the one that has
  been busy longest, past 2 s, is closed for the newcomer, so bodies or answers that trickle can't
  hold every place there either. Busy counts from the first of the requests a connection made
  without a 2 s pause between them: a connection that finishes one request and starts the next in
  the same write (no new connection, no handshake) ages as one long request would, which was how
  two kept connections held every place before (SEC-083). Holding every place now takes a new
  connection, with its TLS handshake, for each place every 2 s: 512 a second at the default 1,024
  places, under each client's share. Under that contention a browser's kept connection that has
  been loading for over 2 s with no pause may be the one closed), header read and TLS handshake
  timeouts, a 15 s deadline and 64 KiB body
  limit for management requests and 30 s with no byte moving for their answers,
  64 KiB control frames and IPC lines (5 s to send one), ≤256 concurrent streams per agent
  connection of which public traffic may use 224 (64 streams or in-flight requests per client
  across the agent's connections; idle pooled HTTP connections count toward the 224, see
  "Upstream connection reuse"), so pings and RPCs always get through; `agents.max_connections`
  connections per agent (4 by default, 8 at most); one 64 KiB write batch per session and 64 KiB copy buffers per direction per connection; `max_tunnels_per_agent`, `max_new_certificates_per_day` per agent, and for a member's machines
  together `users.max_tunnels_per_user`, `max_ports_per_user` and
  `max_new_certificates_per_user_per_day` (SEC-080: the limits per agent multiplied with every
  machine; administrators and service agents have only those; new hostnames are counted per member
  in a list of their own, so removing a machine gives nothing back); `agents.max_registrations_per_minute`
  tunnels added, changed or removed per agent a minute (SEC-066: each is an audit row and a
  publish; an allowance that refills evenly, kept for agents that changed something in the last
  minute; registering a tunnel again as it is costs nothing and isn't counted, and a removal is
  counted but never refused); `agents.max_held_names` names of removed tunnels kept for one
  person or service agent, each for `agents.name_hold_days` (above); at most two
  concurrent ACME orders, per-hostname failure backoff (renewals included); for email, 4 messages
  being sent at once (8 s per step and 12 s per message), a queue of 256 requests for sign-in links
  answered one at a time, 3 links per account per 15 minutes, 10 requests per client per hour, 100
  messages per administrator and 500 per server per hour, at most 300 of them sign-in links
  and up to 100 more for accounts that have had no link that hour (SEC-068), a link's share given
  back if it never reached the mail server
  (counters in memory, at most 10,000 keys each), 1,000 waiting invitations and 8 open links per account; at most 8 archive
  downloads at once per agent, 2 of them for one client (its `X-Forwarded-For` chain, IPv6 by
  /64) and 6 for one tunnel, each dropped after 30 s without reading or, after its first 30 s,
  when it averages under 16 KiB/s; at most 5000 names in a selection. Upgraded (WebSocket)
  connections keep their listener's connection slots until they close. Used private-tunnel
  sign-in codes are remembered per user (32 per minute each), so one account can't use up
  everyone's sign-ins; pending device logins are capped at 5 per address and 1000 in total, and
  a full table drops a waiting login of the network (IPv4 /24, IPv6 /48) holding the most, when
  it holds more than the newcomer's, rather than refusing: pushing out someone else's takes a
  thousand networks holding one each (SEC-023).
* Certificates: the control plane tells the certificate manager which hostnames it serves on
  every publish, registered custom hostnames included (with or without a tunnel). Others are no
  longer renewed, and are forgotten (resolver and cache) after a week, so a hostname removed and
  added again soon keeps its certificate; at most 256 such names are kept, and past that the one
  given up longest ago is forgotten at once (`MAX_UNWANTED`): with a CA on the server a name costs
  no ACME order, and one machine renaming a tunnel in a loop kept every certificate and key for the
  week (SEC-089). Registering a custom hostname orders its certificate
  at once, so it can be ready before traffic moves over. Your own certificates are bounded too: 64
  on the Settings page, 64 in the configuration file, 64 KiB of PEM each.
* Secrets are never logged. The bootstrap admin token goes to a 0600 file, not to the log.
* The server sees only what it needs about local targets: the program name of a web terminal
  (not its arguments) and the folder name of a static site (not its path). The public terminal
  page shows the program name only. The write key moves from the link's fragment into the
  tab's `sessionStorage` and out of the address bar.
* The server terminates TLS, so its operator can see tunnel traffic, including a web terminal's
  write key, and could use it, or add a script to the terminal's page. So `--write` means trusting
  the server with a shell as you, which the agent's other rules otherwise never do, and the CLI
  says so. Only end-to-end encryption would change that. Run writable terminals only through a
  server you trust.
* Cookies don't cross tunnels: `Domain` is taken off an application's cookie when it would reach
  the base domain or the management host (`public.allow_cookie_domain` turns this off), since one
  tunnel could otherwise log visitors in to another as someone else, or lock them out of the
  management UI with oversized headers. A Public Suffix List entry for a shared base domain makes
  browsers enforce the same thing. It is also taken off when another hostname lies below the
  domain the cookie names, even the tunnel's own name (a custom hostname `shop.app.<base>` under
  someone's `app`, or a wildcard's names): `RouteTable::below` counts them at each publish, so a
  response with a `Set-Cookie` looks up one map entry. A cookie set before such a hostname was
  added still reaches it. Cookies a page's script sets never pass through the server, so none of
  this applies to them (EXC-13).
* Every response MagicPipes writes itself carries `Strict-Transport-Security: max-age=31536000`:
  on the management host, and on tunnel hosts the sign-in redirect, the `/.magicpipes/` pages and
  the error pages (`proxy::handle`). An application's own responses carry what it sends.
* `tls.mode = "dev-ca"` creates a CA name-constrained to `base_domain` and the management
  hostname, so trusting it cannot vouch for other sites (CAs created before this was added are
  unconstrained; delete `data_dir/dev-ca` to replace one).
* Public tunnels are anonymous by design; this is stated in the CLI output, the UI and the README.
* The agent serves only what it added: when restoring after a reconnect, a tunnel the server
  registered differently (public instead of private, an HTTPS hostname instead of a raw port)
  is withdrawn locally, so its streams are refused even if removing it on the server fails.
* `POST /login` is refused when the browser says it came from another site (`Sec-Fetch-Site`,
  `Origin`), so a third-party page can't sign a browser into the attacker's account. An agent
  missing from the in-memory directory gets the narrowest enrollment settings (private only).

## Known limitations

* **ACME** is covered by the default suite only through the failure test (unreachable CA →
  `tls_failed`). The success path is covered by the opt-in `acme_with_pebble` test, which needs
  Docker. On 2026-10-28 it passed against Pebble with real HTTP-01 validation: account
  registration, order, challenge served by `magicpipesd`, finalize, download, on-disk cache, no
  reissue after a restart. A validation failure (nothing listening on the challenge port) was
  reported as `tls_failed` with the CA's reason. Let's Encrypt issues certificates for a live
  deployment too, but the acceptance test below hasn't been run from start to finish.
* Per-hostname certificates, so the first `add` of a new name waits for one ACME order (a few
  seconds with Let's Encrypt). Wildcard certificates via DNS-01 are planned for a later
  milestone (Cloudflare integration); `tls.mode = "files"` covers wildcard certs today.
* Your own certificates (`certs/provided.rs`) sit alongside the mode. They come from
  `[[tls.certificates]]` or the Settings page, go before the usual source in the public listener's
  resolver, and a name one covers is noted but never ordered, so removing the certificate can start
  an order at once (never for a name on a private registration: "Private websites"). A handshake only reads a map that's replaced whole; files are read on the control
  threads, checked every 5 minutes for those in the configuration. When several cover a name, an
  exact name beats a wildcard, the configuration file beats the page, and then the one that lasts
  longest wins. One that has expired stays in use and shows as failed instead of falling back: it was
  chosen on purpose, and the usual source may be why it was needed. The server's own names never use
  them: the management listener asks `lookup_issued`, and neither status nor ordering counts them
  for those names. So a bad certificate pasted on the page can't lock anyone out of the page that
  removes it, the same reason listeners stay in the configuration file.
* Public side is HTTP/1.1 only (ALPN `http/1.1`); no HTTP/2 or HTTP/3 yet.
* One TCP connection per agent: yamux streams share it, so a lossy link causes head-of-line
  blocking across tunnels of that agent. UDP tunnels ride the same TCP connection, so they
  inherit its retransmissions and ordering (poor for VPNs and real-time media).
* At most 256 streams per agent session: HTTP requests in flight, TCP connections and UDP
  clients together.
* There is no body idle timeout for regular HTTP requests, only a time-to-first-response timeout,
  counted from the last request body chunk (so uploads can take as long as they keep moving).
  Upgraded (WebSocket) connections have an idle timeout.
* Read-only web terminals are anonymous: anyone with the link can hold one of its
  `--max-clients` sessions for as long as they keep the page open, and start up to 60 programs a
  minute.
* Four client addresses (or /64s) can hold one agent connection's 224 data streams, and 14 all of
  an agent's at 4 connections, which `body_idle_timeout_secs` and `tcp_idle_timeout_secs` can only
  shorten.
* Each agent connection may buffer up to 128 MiB of yamux receive window, and above it, for each
  of its 224 public streams whose visitor reads slowly, up to 256 KiB more: hyper's read-ahead on
  the stream and the answer waiting for the visitor (64 KiB each, `COPY_BUFFER`, plus a piece on its
  way) and TLS's 64 KiB. About 184 MiB a connection in all, so an agent up to
  `agents.max_connections` times that (about 736 MiB at the default 4): more connections carry more
  users, and buffer more for them. Measured with 225 visitors who read nothing (SEC-082, macOS): the
  server grew by 136-155 MiB, from over 300 MiB with hyper's default buffers (about 400 KiB each way). UDP flow queues are bounded by datagram count (64 per flow), not
  bytes.
* Windows IPC relies on `first_pipe_instance`, the pipe's own list of who may open it and the
  command's check of who made the pipe (both since 2026-12-23: "Who answers at the pipe" and the
  item after it), none of which anyone has tried with a second account. Since `magicpipes up`, a request can carry a secret: with
  an API token (`--api-token`, `--api-token-file`, `MAGICPIPES_API_TOKEN`), `UpRequest.api_token`
  holds it, so that user would be handed it. A browser sign-in sends none: the command keeps the
  pass in `connect.json`, which the agent reads (SEC-051).
* Windows support is newer and less tested than Unix. The unit tests and the end-to-end suites run
  there, by hand since 2026-12-23 (Windows 11) and in CI since 2026-12-24 (`ci.yml`, Windows Server
  2022, where the two tests that need administrator rights run too); the release workflow runs the smoke test (login,
  `add`, a public request, `up --no-admin` attached and detached, `down`, `agent stop`, `agent
  install`). The tests of what Windows doesn't have (take-over and handover, Unix sockets) are
  left out, and so are those that need an SSH server to connect to: the tests run Unix's `sshd`
  as an ordinary user, and nothing like it has been made for Windows (`common::os::may_lack_sshd`). Names there are tested with a helper
  started as it is, writing a file of the test's; the system's prompt and the system's hosts file
  are in an ignored test, for a terminal run as administrator, which CI's administrator job runs. The server's `data_dir` on Windows relies on the
  permissions of the folder it is in; the agent's state folder has its own (above).
* One server node, one agent per tunnel; no load balancing. Upgrades hand over without downtime
  (above), but a crash or a plain restart is still an outage until it's back.
* Upgrades without downtime need Linux or macOS: a Windows server or agent restarts.
* The `Host` header is forwarded unchanged; dev servers with host allow-lists must allow the
  public hostname.
* No device posture check (EXC-15, proposed): a private tunnel admits who someone is and the tags
  they hold, on every request, plus a network allow-list for ports, whatever device they use. A
  posture check would need a program of ours on every visitor's device, and MagicPipes admits
  browsers and standard SSH and RDP clients as they are.
* Heads are bounded by hyper's buffer (`CONN_BUFFER`, 64 KiB, which a head may pass by part of a
  read): a request's head of up to 64 KiB is always served, one of 128 KiB or more always gets
  `431`, and in between it depends on how the bytes arrive, so it is not dependable. An application's
  response head over 64 to 100 KiB gets a `502 upstream_error` (`proxy::answer`, `is_parse_too_large`;
  not counted as "couldn't reach app"). Measured by `trust` `a_requests_head_may_carry_60_kib_of_cookies_and_not_128`
  and `an_applications_response_head_too_large_is_an_upstream_error`.

## Production acceptance test (real certificates)

On a server with `*.t.example.com` and `example.com` pointing at it, and ports 80/443/8443 open:

1. Start `magicpipesd` with `tls.mode = "acme"` and `acme_directory = "letsencrypt-staging"`.
2. On a machine behind NAT: `magicpipes login --server https://example.com:8443 --token ...`.
   Staging certificates are not publicly trusted, so for the staging run pass `--ca-cert` with
   the Let's Encrypt staging roots.
3. `python3 -m http.server 8080 & magicpipes add 8080 --json`. Expect exit 0 and a
   `public_url`.
4. `curl -v <public_url>` from a third network, then a WebSocket client (`websocat
   wss://<name>.t.example.com/`) against a local echo server registered with `magicpipes add`.
5. Check `data_dir/certs/<host>.crt`, restart `magicpipesd` and confirm no new order in the log.
6. Switch to `acme_directory = "letsencrypt"`, delete `data_dir/acme-account.json` and
   `data_dir/certs/`, rerun 2–4 without `--ca-cert`, and confirm a browser shows a valid
   certificate.
7. Break port 80 (firewall), `magicpipes add 9090 --name broken`: expect exit 7,
   `certificate provisioning failed`, and no URL printed.
