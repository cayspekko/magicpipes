# T08 fixes

Fixer, 2026-11-30, on `claude/magicpipes-security-audit-d49c74` from `a8255a0` (the tests) and
`d732f30` (the fix list). Not pushed. Two fixers worked this turn: the first was cut off by a
network error after `01e1a7e`..`e771444` (SEC-064, SEC-077, SEC-082, SEC-081, SEC-079, SEC-070's
rest) with SEC-072's rest uncommitted and no report, measurement or gate. I continued from there,
re-read those commits as my own, finished SEC-072, fixed SEC-074 and SEC-076, and added to SEC-077
(the first fix left requests that never finish able to hold every place: below). One commit per
finding, two for SEC-077. Each fix-list test lost only its `#[ignore]` line. Before-fix failures are
the auditor's reproduction on `a8255a0` (fix list header); I did not re-run each one against the
unfixed code.

| # | Finding | Outcome | Commit | Test |
|---|---|---|---|---|
| 1 | SEC-064 | fixed; data path measured (macOS, static Linux): `upload_1gib` slower on Linux in both runs, cause not found | `01e1a7e` | `listen.rs` `connections_that_never_finish_their_handshake_leave_the_site_its_places` |
| 2 | SEC-077 | fixed for what the finding describes, with a residual stated below; **one new documented behaviour for the owner to confirm** (management requests past 2 s give way under pressure) | `ea1be90`, `4410997` | `listen.rs` `a_few_clients_that_asked_once_cannot_hold_every_place`; `a_connection_that_has_asked_keeps_its_place` (T07's fixer's) replaced by `only_a_connection_without_a_request_under_way_gives_way`; new `on_a_side_with_a_limit_requests_that_never_finish_give_way_too` |
| 3 | SEC-082 | test passes (123-155 MiB against its 160); **the bound by reading is about 184 MiB a connection, above the test's number** (below); data path | `3c1ed58` | `trust` `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` |
| 4 | SEC-081 | fixed | `5e8e5e6` | `trust` `a_provider_that_never_answers_holds_up_no_other_providers_sign_in` |
| 5 | SEC-079 | fixed | `98c4a20`, `cddffe0` | `config.rs` `a_config_error_does_not_quote_a_secret_written_inline`; new core `secret.rs` `parse_errors_lose_the_values_they_quote` |
| 6 | SEC-070 (rest) | fixed | `e771444` | `control/tests.rs` `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins` |
| 7 | SEC-072 (rest) | fixed; timing still differs (stated in the finding as accepted) | `49a7db2` | `control/notify.rs` `a_failed_webhook_does_not_tell_a_silent_port_from_a_closed_or_open_one` |
| 8 | SEC-074 (rest) | fixed, with four siblings | `9ec86b0` | `control/device.rs` `a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around`, `control/sso.rs` `a_mail_servers_reply_cannot_write_a_line_of_the_log` |
| 9 | SEC-076 (rest) | fixed (documentation; **no cluster here**: not applied) | `6d85004` | none |

## SEC-064

- **Cause**: T07's fix put every connection in the handshake stage's `Waiting` list and took it out
  only when it was dropped, so an established connection's entry stayed there (`listen.rs`, the
  `ticket` of `serve_with_site`, shadowed by the side's own). It was the oldest, so a newcomer making
  room cancelled it and freed nothing (T07-R-1).
- **What changed** (`listen.rs`): the setting-up ticket is dropped as soon as the handshake is done,
  before the connection takes its place on a side.
- **Siblings checked**: `serve` (one count, one ticket for the connection's life: no second stage);
  `place` for both sides gets a fresh ticket; the gateway and ports have no handshake stage of this
  kind (`data/ports.rs`, `data/ssh.rs` count connections only).
- **Docs**: none needed (ARCHITECTURE.md already described the intended behaviour).
- **Measurements**: below (data path).

## SEC-077

- **Cause**: a connection left `Waiting` at its first request and never came back, so a connection
  that had asked once and then kept quiet held its place until `header_read_timeout`, and the
  management host had no idle time-out at all.
- **What changed**, first fixer (`ea1be90`, `listen.rs`, `mgmt/mod.rs`, `data/ingress.rs`): the
  service wrapper (`Answering`) takes a connection out of `Waiting` while a request is under way,
  from its head until its answer's body has been sent (`Answer`, `Answered`), and puts it back as the
  newest when answered; an upgrade (101) stays out for good. `accept` looks again every
  `MAKING_ROOM` while every place has a request under way. `place` checks the client's share before
  making anyone give way. The management host gets `idle_timeout` 30 s (`ANSWER_STALLED`; it had
  none), for answers its client doesn't read. Response bodies on both listeners now need `Unpin`
  (all of them already were).
- **What I added** (`4410997`): the first fix left the cheapest attack open. A request whose body
  never finishes is "under way", so on the management host 16 addresses × 64 connections, each
  sending a POST body a byte at a time, hold all 1,024 places, at one new request per connection
  every 15 s (`REQUEST_TIMEOUT`) or less often, about 68 a second; and an answer read a few bytes
  every 25 s (the 6 MB desktop asset is public) holds a place for hours, under `ANSWER_STALLED`.
  A deadline for each stage can't close this: whatever it is, the attacker re-asks once per
  deadline. Now a side may set `ListenOpts::busy_gives_way_after`; `Waiting` keeps a second map of
  connections with a request under way and when it began, and when places run short and **no**
  connection is idle, the one whose request is oldest, past that time, is closed at once (`cut`,
  where an idle one is shut down gracefully). Upgrades leave that map (`Ticket::upgraded`). Only the
  management host sets it, to 2 s (`mgmt/mod.rs` `BUSY_GIVES_WAY`): its requests are pages and API
  calls (no long polls; `REQUEST_TIMEOUT` is 15 s), and agents, terminals and desktops leave the
  count once upgraded. The tunnels' side and the ACME port leave it `None`: requests to apps may
  last as long as the app takes.
- **The documented number that changed** (the owner's to confirm): none of the settings; a new
  behaviour of `[management]`: when all 1,024 places are taken, a request under way for more than
  2 s may be closed for a newcomer. Nothing smaller works: a deadline only sets the attacker's
  rate (above), and a smaller share per client is no bound against IPv6, where a /48 has 65,536 /64s.
  A legitimate request is cut only while every place is taken and it is the oldest past 2 s (a
  sign-in whose provider is slow, the desktop script on a slow link).
- **Test changed with the fix**: `a_connection_that_has_asked_keeps_its_place` (T07's fixer's)
  asserted what this finding removes; the first fixer replaced it with
  `only_a_connection_without_a_request_under_way_gives_way` (an answered connection gives way, the
  idle longest first; one in the middle of a request keeps its place on a side without a limit; a
  newcomer waits while every one is under way and gets a place when one is answered). I added
  `on_a_side_with_a_limit_requests_that_never_finish_give_way_too` (two places, both in a body that
  never comes: the newcomer waits while both are younger than the limit, then the older is closed
  for it; the younger keeps its place and is answered).
- **What an attacker can still do, at the defaults**:
  - Management host (1,024 places, 64 a client): keeping every place takes starting a request on
    each faster than every 2 s, 512 new requests a second, each closed connection needing a new TLS
    handshake (from 16 /64s; 41 a second before T08). At that rate a legitimate request that takes
    over 2 s may be cut. Not tested at that size (benchmark-sized flood, out of scope).
  - Tunnels' side (10,000 places, 64 a client): idle connections give way, requests under way
    don't. With `body_idle_timeout_secs` unset (the default), 157 /64s each sending 64 request
    bodies that never finish (to any public tunnel, their own included) hold every place for as
    long as they like, at no request rate at all; with it set to N seconds, one byte a connection
    every N seconds does. A request to the attacker's own tunnel whose app answers slowly does the same. See
    "Proposals for the owner".
- **Siblings checked**: the ACME HTTP listener (`data/ingress.rs`, 1,024 places, 64 a client, only
  challenge answers, no idle limit: same rule as the tunnels' side, not changed); the SSH gateway
  and raw ports count connections, not requests (T07, EXC-26's area); the agents' sessions on the
  management host leave the count once upgraded (unchanged).
- **Docs**: ARCHITECTURE.md "Bounded resources" (both fixers), README's `[public]` and
  `[management]` rows.
- **Measurements**: below (data path).

## SEC-082

- **Cause**: above each stream's yamux window, hyper's own buffers: the client connection to the
  agent's application reads ahead up to its default `max_buf_size` (about 400 KiB), and the server
  connection to a visitor who doesn't read queues the answer up to the same, for each of an agent
  connection's 224 public streams.
- **What changed** (`3c1ed58`, `data/proxy.rs`, `listen.rs`): both use 64 KiB (`COPY_BUFFER`):
  `upstream_http()` for the pooled and the upgrade/probe connections to the agent, and
  `max_buf_size(CONN_BUFFER)` on every listener's HTTP/1.1 connections. A request's head must now fit
  in 64 KiB (hyper answers 431 above it), down from about 400 KiB; browsers send a few KiB.
- **The bound now** (by reading, per agent connection): 128 MiB of yamux window, plus for each of
  224 streams whose visitor reads slowly about 256 KiB (hyper's read-ahead upstream and its queue
  toward the visitor, 64 KiB each, rustls' send buffer, 64 KiB, and a piece on its way): about
  184 MiB. Per machine at the default `agents.max_connections` 4: about 736 MiB. Per member at
  `max_agents_per_user` 25: about 18 GiB (EXC-22's figure was 12.8 GiB). These are the figures
  README, both example configurations and ARCHITECTURE.md now give per connection; EXC-22's text
  and the per-member figure are the auditor's to correct.
- **Measured** (the trust test, macOS, debug build, 225 visitors who read nothing): the server grew
  by 142, 123 and 128 MiB in my three runs (136-155 MiB in the first fixer's), against 295-342 MiB
  before the fix; it stayed there 5 s after the visitors closed (allocator retention). The test asserts at
  most 160 (128 + 32) and passes, so I removed its `#[ignore]` (the first fixer had). **The figure by
  reading, 184 MiB, is above the test's 160**: the test passes because 225 visitors don't fill every
  buffer at once. I did not change the test; if the auditor wants it to assert the documented
  figure, its number changes in T09.
- **Throughput**: see Measurements (`no082`, this tree without the two buffer limits).
- **Siblings checked**: the agent's side (`agent/forward.rs`, `agent/serve/`) is the agent's own
  memory, bounded by its windows toward the server; WebSockets and raw ports copy with
  `COPY_BUFFER` already; the management host's listener gets the same 64 KiB.
- **Docs**: README, `magicpipesd.example.toml`, `docker/magicpipesd.toml`, ARCHITECTURE.md (two
  places).

## SEC-081

- **Cause**: one semaphore of 16 code exchanges for every provider (`control/oidc.rs`), so one
  provider that stopped answering held them all for up to 12 s each.
- **What changed** (`5e8e5e6`, `control/oidc.rs`, `control/mod.rs`): `PerProvider`, a count per
  provider id of the exchanges under way, at most 8 (`MAX_EXCHANGES / 2`), taken before the shared
  16; given back on drop. Its map has an entry only for providers with an exchange under way, so it
  is bounded by the providers configured.
- **What remains**: two stalled providers together hold all 16. A third provider's sign-ins are
  then refused as busy, as before, for at most 12 s an attempt; anyone can keep them busy by
  starting attempts (no account needed), as the finding says. Password sign-ins are unaffected.
- **Siblings checked**: GitHub sign-ins go through the same `finish` (same count, keyed by its
  provider id); provider metadata refreshes (`oidc.rs`) are one at a time per provider already; the
  session re-check (`control/sso.rs`) runs one provider at a time on the control threads.
- **Docs**: ARCHITECTURE.md (sign-in providers).

## SEC-079

- **Cause**: `Config::load` returned the `toml` crate's error, whose `Display` quotes the line it
  points at; `main` prints it.
- **What changed** (`98c4a20`; core `secret.rs`, server `config.rs`, CLI `state.rs`): the server
  prints the file, line, column and the parser's message only (`parse_error`), and quoted values are
  dropped from the message (`secret::without_quoted_values`: serde quotes a string of the wrong
  type). I fixed one gap in the first fixer's `without_quoted_values`: it split on every `"`, so a
  value containing an escaped quote (`"ab\"cd"`, as `{:?}` writes it) leaked the part after it; it
  now skips escaped quotes, with a test line for it (`cddffe0`).
- **Siblings checked**: `config.json` and `tunnels.json` on the agent (same function); the
  declared tunnels (`MAGICPIPES_TUNNELS`, its file) name the line and give clap's first line, which
  can quote a stray word (`unexpected argument 'x' found`) but `add` takes no secret; the server's
  other files (`client_secret_file`, certificate files) are read, not parsed with their text in the
  error.
- **Docs**: none (no setting changed).

## SEC-070 (rest)

- **Cause**: `audit.dropped` was written as `anonymous`, the actor anyone inflates with failed
  sign-ins, which the prune trims first (SEC-066's rule).
- **What changed** (`e771444`, `control/ssh.rs`): the server's own actor, `server`, which no user or
  machine id can take (ids have prefixes).
- **The timer's first tick**: left as it is. It fires at start-up, when nothing can have been
  dropped yet, so it writes nothing; the test no longer depends on its order.
- **Siblings checked**: other entries the server writes about itself: `session.ended`
  (`control/sso.rs`) is written as `anonymous` too; it records a provider ending someone's session
  and could be pruned by a flood the same way. Not changed (not on the list; noted for T09).
- **Docs**: ARCHITECTURE.md (audit log).

## SEC-072 (rest)

- **Cause**: `oidc::post_json` wrapped `send` in its own time-out with its own text, "no answer
  within N seconds", so a silent port read differently from a closed or an open one.
- **What changed** (`49a7db2`, `oidc.rs`; the first fixer's uncommitted work, which I checked and
  committed): `send` takes the time-out and gives one text for every failure before an answer, a
  time-out included: "no answer within N seconds from HOST:PORT (refused, timed out or not HTTPS;
  the server's log says which)"; the stage goes to the server's log (`info`). An answer that was
  HTTP is still told as it is.
- **Siblings checked**: `request` (provider metadata, UserInfo, GitHub's API) and the token
  exchange use the same `send` and text. Timing still tells them apart (an instant refusal against
  the whole time-out), as the finding says it may.
- **Docs**: none.

## SEC-074 (rest)

- **Cause**: two places kept text from outside the way the T07 fix didn't: `start_device_login`
  dropped only `is_control` characters from the machine name, and `control/sso.rs` logged a mail
  server's reply with `%`, so a bare line feed in it started a line of the log.
- **What changed** (`9ec86b0`): the device login's name goes through `users::clean_name` (as agents'
  names do); the mail reply is logged with `escape_debug`.
- **Siblings** (the same two shapes elsewhere), fixed in the same commit: a tunnel's `target` from
  an agent (`control/registry.rs`) and a tag's description (`control/tags.rs`) now drop what
  `users::shown` drops; the session re-check's `why` (`control/sso.rs`), the outbound request's
  detail (`oidc.rs` `send`), the provider metadata refresh (`oidc.rs`), sign-in start and finish
  failures (`control/oidc.rs`) and the GitHub lookups (`github.rs`) are logged with `escape_debug`:
  each can carry a provider's or a TLS peer's text. The CLI's `shown` (text from a server written to
  a terminal) now also escapes U+2028, U+2029 and the direction marks U+200E, U+200F and U+061C.
  Checked and left: the other mail warnings (`email.rs`, `notify.rs`) already escape; `%e` on local
  I/O and database errors carries no remote text.
- **Docs**: none.

## SEC-076 (rest)

- **What changed** (`6d85004`, `docs/KUBERNETES.md`): the NetworkPolicy's 443 rule names the
  server's address (`ipBlock`, a /32 placeholder), with a comment saying why a rule without `to`
  allows the cluster's API and everything else; the Ingress paragraph says the API server needs a
  second `ipBlock` rule and how to find its address.
- **Not done**: no cluster here, so the policy was not applied.

## Also in this turn

- **RUSTSEC-2026-0620** (`curve25519-dalek` ≤ 5.0.0, a wrong result from its AVX-512 backend), published
  during the turn, made `cargo deny check` fail on a lock file this turn didn't touch. `8ff71d4`
  updates it to 5.1.0 in `Cargo.lock` (`cargo update -p curve25519-dalek`; no manifest, `deny.toml`
  or new crate). It reaches both binaries through `russh`; the affected backend is built only with
  AVX-512 flags we don't set, so no release was affected as built. A lock-file bump of an existing
  crate, not a policy change, but the owner may want to know.
- `e2e` `rdp_desktops` failed once in my three full runs, at `e2e.rs:1224`: the stand-in RDP server
  binds again the port it just closed (`rdp_stand_in(.., port)`, line 1369), and something else had
  taken it. It passed three times alone and in the next full run. A flaky test, not touched (no
  product code on that path changed); for T09's test author.

## Measurements

Data-path changes this turn: SEC-064 and SEC-077 (`listen.rs`, every connection's accept and every
request), SEC-082 (`listen.rs`, `data/proxy.rs`, hyper's buffers). Release builds with
`scripts/bench`, traffic suite, 3 rounds, builds taking turns:

- `t08base`: `8ad36ce`, this turn's base (the product as T07 left it).
- `t07pre`: `7e14be2`, before T07's accept-path change (SEC-064's first fix), as the fix list asks.
- `new`: `4410997`, every data-path change of this turn (later commits touch no data path).
- `no082`: `new` without SEC-082's two buffer limits (to see what they cost).

**macOS** (this Mac, two runs, the second in the opposite order). req/s unless marked:

| test | t08base | new | t07pre | no082 | second run: t08base / new |
|---|---|---|---|---|---|
| small_c16 | 40,837 | 42,109 | 41,703 | 42,551 | 43,035 / 39,651 |
| small_c64 | 58,993 | 59,300 | 58,665 | 58,045 | 58,386 / 52,047 (±17%) |
| small_c150 | 63,016 | 63,642 | 62,654 | 63,098 | 62,505 / 60,096 |
| small_c400 | 64,164 | 65,098 | 62,161 | 63,750 | 62,766 / 64,007 |
| new_connections_c16 | 12,477 | 12,816 | 12,809 | 12,972 | 12,462 / 12,448 |
| download_1 (MB/s) | 1,119 | 882 (±34%) | 1,268 (±29%) | 950 | 1,036 / 791 (±35%) |
| download_4 (MB/s) | 1,759 | 2,135 | 1,894 | 1,978 | 1,878 / 2,144 |
| small_during_downloads (ms) | 0.27 | 1.06 (±115%) | 1.62 (±124%) | 0.31 | 0.28 / 0.24 |
| small_file_c16 | 16,870 | 15,545 | 15,643 | 15,522 | 16,871 / 14,129 |
| management_c8 | 64,328 | 60,622 | 60,978 | 60,543 | 65,894 / 58,718 |
| cpu_server_small_c16 (µs/req) | 52.2 | 54.6 | 51.9 | 55.6 | 54.5 / 52.4 |
| server memory after all (MB) | 95.3 | 89.5 | 90.2 | 103.1 | 97.2 / 87.1 |
| agent memory after all (MB) | 45.6 | 59.1 (±25%) | 47.9 | 55.9 | 47.3 / 49.7 |

On macOS `small_file_c16` (-8%, -16%) and `management_c8` (-6%, -11%) came out lower for `new` than
`t08base` in both runs, but `t07pre`, which has none of T07's or T08's accept-path code, is as low
as `new`, and `no082` is the same as `new`: the memory note on code layout moving Mac numbers by
about 10% fits this better than a cost in the code. Linux, below, doesn't show either.

**Static Linux** (aarch64 musl, the Lima VM, 4 vCPUs, started 12 minutes before the first round):

| test | t08base | new | no082 | second run: t08base / new |
|---|---|---|---|---|
| small_c16 | 45,998 | 45,054 | 44,267 | 45,381 / 45,635 |
| small_c64 | 68,691 | 67,158 | 64,908 | 69,681 / 69,372 |
| small_c150 | 82,540 | 82,564 | 77,376 (±13%) | 83,779 / 81,294 |
| small_c400 | 94,242 | 95,263 | 87,660 (±17%) | 98,755 / 91,289 (±14%) |
| new_connections_c16 | 9,482 | 9,460 | 8,740 | 9,441 / 9,112 (±10%) |
| 64k_c16 (MB/s) | 791 | 823 | 760 | 778 / 750 (±10%) |
| download_1 (MB/s) | 1,355 | 1,371 | 1,234 | 1,316 / 1,375 |
| download_4 (MB/s) | 2,244 | 2,139 | 2,152 | 2,098 / 2,303 |
| upload_1gib (ms, less is better) | 762 | 851 | 848 | 797 / 954 (±22%) |
| iperf_4 (Gbit/s) | 24.6 | 24.1 | 22.8 | 24.9 / 24.4 |
| small_during_downloads (ms) | 0.50 | 0.47 | 0.52 | 0.40 / 0.47 |
| small_file_c16 | 13,967 | 14,107 | 13,579 | 13,788 / 13,456 |
| management_c8 | 55,421 | 53,747 | 54,837 | 56,086 / 55,286 |
| cpu_server_small_c16 (µs/req) | 21.7 | 22.2 | 22.6 | 22.0 / 21.9 |
| server memory after all (MB) | 55.7 | 36.0 | 59.2 | 60.5 / 37.0 |
| agent memory after all (MB) | 12.0 | 12.1 | 12.2 | 11.9 / 11.9 |

What got worse, and what I make of it:

- **Better**: the server's memory after the whole suite, 36-37 MB against 56-61 MB in both runs,
  and `no082` (59 MB) shows it is SEC-082's buffer limits. Their cost in throughput: none seen;
  `new` is at or above `no082` everywhere on Linux.
- **Worse**: `upload_1gib` took longer with `new` in both Linux runs (851 against 762 ms, ±7%;
  954 against 797 ms, ±22%), and `no082` too (848 ms), so not SEC-082. I found no cause in the
  code: an upload is one request, and the per-request work added (SEC-077's `Answering`, a lock
  and a map entry each way) is the same for a small request, where nothing moved. Overlapping runs
  on a VM, but in the same direction twice: **I can't call it noise**; it needs a run on another
  Linux machine, or a build with SEC-077's wrapper alone.
- Everything else within the runs' spread on Linux, in both directions: small requests at 16, 64,
  150 and 400 in flight, new connections (the accept path T07 measured 4% slower: 9,460 and 9,112
  against 9,482 and 9,441 here), downloads, small requests during downloads, management requests.
- Against `t07pre` (before T07's accept-path change; macOS only): `new_connections_c16` 12,816 and
  12,809, the same. Not built for Linux.
- Not measured: a shaped link (`wan`), and the agent after idling (`memory` suite); the agent's
  code didn't change.

## Proposals for the owner

1. **Confirm SEC-077's new management behaviour** (`4410997`): when every place on the management
   host is taken and none is idle, the request under way longest, past 2 s, is closed for the
   newcomer. Built, because the fix list allows the smallest such change for a High finding; it is
   yours to keep, change (the 2 s) or replace.
2. **The tunnels' side has the same residual** (SEC-077, above): requests that never finish hold
   places there, with no time limit at the default (`body_idle_timeout_secs` off), so 157 /64s hold
   every one. Options: the same rule as the management host with a longer limit (cuts the longest
   download first when places run short, and only then); a default for `body_idle_timeout_secs`
   (breaks quiet long polls); or an exception that states it. I built none.
3. **SEC-082's figure**: about 184 MiB per agent connection, 736 MiB per machine, 18 GiB per member
   at the defaults (EXC-22 says 12.8 GiB). Bringing it to 128 MiB would mean shrinking each stream's
   window or the buffers below 64 KiB, which costs throughput; I didn't try.
4. **SEC-081**: two stalled providers still hold all 16 exchanges. Places per provider of 16 / the
   number of providers (at least 1), or more places, would close it; a provider count is the
   administrator's, so I kept a fixed half.
5. `session.ended` (`control/sso.rs`) is audited as `anonymous`, like `audit.dropped` was (SEC-070's
   sibling); probably the same `server` actor.

## Not run

- **Browser tests**: no sign-in, cookie, redirect or CSP change this turn, so the ignored
  `browser_` tests were not run.
- **The `wan` suite** (a shaped link) and the `memory` suite: not run. The data-path changes are on
  the public listener and hyper's buffers, not the agent's session; the traffic suite's memory after
  load is in the tables.
- **Benchmark-sized floods** (SEC-077 at 1,024 or 10,000 places): out of scope; shown at test size.
- **Kubernetes**: SEC-076's policy was not applied to a cluster.
- **Windows**: out of scope; the CLI's `shown` change is portable code.
- **Before-fix runs**: I did not re-run each fix-list test against the unfixed code (the auditor's
  reproduction on `a8255a0` stands for that). The new SEC-077 unit test fails without
  `busy_gives_way_after` by construction (the newcomer is never answered).

## Gates (final tree)

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo test --locked --workspace`: three full runs. Runs 1 and 3 passed (server unit 320 passed / 2
  ignored, trust 102 / 12, e2e 86 / 8, cli 66, core 51); run 2 failed once on `e2e` `rdp_desktops`
  (above).
- `cargo deny check`: failed at first on RUSTSEC-2026-0620 (above); passes after `8ff71d4`.
