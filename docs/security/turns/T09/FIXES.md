# T09 fixes

Fixer, 2026-11-30, on `claude/magicpipes-security-audit-d49c74` from `78fff6f` (the fix list was
added at `0246eff`). Not pushed. One commit per fix-list row, in the list's order, then this report.
Each fix-list test lost only its `#[ignore]` line, except the SEC-013 browser test (below). Every
fix-list test was seen failing before its fix: by the auditor on `0246eff` (fix list header), and
by me for SEC-077 (both tests fail with the key put back to /64).

| # | Finding | Outcome | Commit | Test |
|---|---|---|---|---|
| 1 | SEC-013 | fixed: the edge rule the owner chose, with its opt-in. **An additive wire and schema change, for the owner to see** (below) | `662bef8` | `trust` `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel` (not ignored now), `the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone` (passes), `browser_a_sibling_cannot_act_on_another_tunnel` (passes in Chrome); new: `e2e` `a_private_tunnel_takes_changes_from_other_origins_only_when_added_with_allow_cross_site`, `gate.rs` `the_edge_rule_counts_unsafe_requests_and_websockets_from_other_origins`, `store` `tunnels_from_before_the_edge_rule_refuse_other_origins`, `ingress.rs` `a_default_backend_needs_a_name_and_annotations_are_checked` (extended), `ipc.rs` `options_an_older_agent_would_drop_need_a_current_one` (extended), proto `old_peers_still_parse` (extended) |
| 2 | SEC-077 (tunnels' side) | fixed; **a documented number's meaning changes, for the owner to confirm**: `max_connections_per_client` counts an IPv6 /48, not a /64 | `ce69665` | `listen.rs` `one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish`, `one_network_cannot_hold_every_tunnel_place_with_upgrades_of_its_own`; `four_networks_within_their_shares_still_hold_every_tunnel_place` unchanged and passing (the record holds); new `forwarded.rs` `a_network_is_an_ipv4_address_or_an_ipv6_slash_48` |
| 3 | SEC-083 | fixed by a small change of the same mechanism; **a changed documented behaviour, for the owner to confirm** (ledger 9m) | `b7aadb0` | `listen.rs` `requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side` |
| 4 | SEC-088 | fixed on macOS; Linux: see "SEC-088" | `cf15620` | `trust` `both_directions_full_on_one_tunnel_do_not_end_its_machines_session` (not ignored now); new core `mux.rs` `a_passing_shortage_of_buffers_is_waited_out`, `nothing_is_written_after_a_write_fails`, `a_session_that_fails_says_why` |
| 5 | SEC-087 | fixed, with its sibling `user.disable` | `7c77570` | `control/sso.rs` `the_record_of_an_ended_session_outlasts_a_flood_of_failed_sign_ins`; new `an_account_disabled_for_going_idle_is_written_as_the_servers_doing` |
| 6 | SEC-089 | fixed: 256, documented | `f3763f7` | `certs/mod.rs` `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates` |
| 7 | SEC-085 | fixed, with a sibling on the server's side | `f7bac77` | `trust` `a_config_json_error_does_not_quote_a_token_written_as_a_number`; new `state.rs` `a_json_files_error_quotes_nothing_from_it`; core `secret.rs` `parse_errors_lose_the_values_they_quote` (extended) |
| 8 | Documentation (LR-51, LR-55, SEC-084, EXC-15) | done, and the 502 page for a response head too large corrected in code | `1e431ab` | `trust` `an_applications_response_head_too_large_is_an_upstream_error` (passes); new `proxy.rs` `a_response_head_too_large_is_told_apart` |

## SEC-013

- **Cause**: every tunnel shares the base domain, so to a browser every tunnel is same-site with
  every other: the tunnel cookie's `SameSite=Lax` goes with a sibling's `POST` (no-cors `fetch` or a
  form) and its WebSocket handshake, and nothing on the data path looked at `Origin` or
  `Sec-Fetch-Site`.
- **What changed**:
  - `data/gate.rs` `from_another_origin`: an unsafe method (anything but `GET`, `HEAD`, `OPTIONS`,
    `TRACE`) or an upgrade, from another origin: `Sec-Fetch-Site: same-site` or `cross-site` when the
    header is there (`same-origin` and `none` pass); without it, an `Origin` that isn't `https://` and
    the request's authority (`null` included; the same comparison as SEC-033's `from_own_page`). A
    request with neither header (not a browser) passes. Fetch Metadata wins over `Origin` when both
    are there, so a tunnel's own form under `Referrer-Policy: no-referrer` (`Origin: null`,
    `same-origin`) still works.
  - `data/proxy.rs` `proxy`: right after `gate::check` admits a request to a private tunnel, unless
    the route's `cross_site` is set, such a request gets `403` `forbidden` ("This tunnel doesn't
    accept changes or WebSockets from pages on other sites or other tunnels."). Public tunnels and
    requests without a cookie (which the gate already refuses or sends to sign in) are untouched.
    It reads two headers and a bool on the route: no lock, no database.
  - The opt-in, carried the smallest additive way:
    - **Wire**: `RegisterTunnel::cross_site: Option<bool>` (`proto.rs`), `#[serde(default)]`,
      skipped when `None`. `None` means no change, and off for a new tunnel; older agents never send
      it, so their tunnels get the rule; an older server ignores it (and has no rule). No
      `PROTOCOL_VERSION` bump: nothing an older peer must understand, since ignoring it gives the
      older peer's own behaviour. `old_peers_still_parse` extended.
    - **Schema**: migration 19, `ALTER TABLE tunnels ADD COLUMN cross_site INTEGER NOT NULL DEFAULT 0`.
      The previous release ignores the column and inserts tunnels with the default (rule on). Test
      `store` `tunnels_from_before_the_edge_rule_refuse_other_origins` migrates a version-18 database
      and inserts as the previous release does.
    - **Agent**: `magicpipes add --allow-cross-site` (HTTP kinds; conflicts with `--tcp`, `--udp`,
      `--ssh`, `--rdp`, `--vnc`); `add` says it again each time (`Some(flag)`), so the same `add`
      without it turns the refusal back on, as `--no-check` works. The agent's restore after a
      reconnect sends `None` (the server keeps it). IPC: `AddRequest::allow_cross_site`,
      `IPC_VERSION` 13, and `needs_current_agent` counts it, so a running older agent that would
      ignore it gets `agent_outdated`. Kubernetes: the annotation `magicpipes.io/cross-site: allow`.
    - **Server**: `TunnelRow::cross_site`, set on register and change (`control/registry.rs`, a
      change bumps the route's version and is audited as `tunnel.change`, its detail saying
      "cross-site allowed"); `Route::cross_site` in the published table; the API's tunnel JSON says
      `"cross_site": true` only when set (`TunnelView`).
  - The SEC-013 browser test: its `#[ignore]` reason changed from "SEC-013 (open, …); needs Chrome
    and Node 22+" to "needs Chrome and Node 22+", as every passing `browser_` test has; nothing else.
- **Siblings checked**: `/.magicpipes/logout` (SEC-021/SEC-033, already same-origin only); the
  callback `POST` (needs the attempt's state cookie, before the rule, unchanged); public tunnels
  (no sign-in to borrow; the test's 21 shapes pass there); browser terminals, desktops and
  `magicpipes connect` (on the management host, with their own `Origin` check, `mgmt/terminal.rs`
  `same_origin`); web terminals served by an agent (`add --shell`) are HTTP tunnels: their page and
  socket are same-origin and pass; SSH, RDP, VNC, TCP and UDP tunnels don't go through `proxy`.
- **Docs**: README "Changes from other sites are refused" (and the paragraph after it rewritten),
  the `add` semantics list; ARCHITECTURE.md "The edge rule"; `docs/KUBERNETES.md` (annotation);
  `skills/magicpipes/SKILL.md`; `scripts/smoke-test.sh` adds a private tunnel with the flag and
  checks the API says so (run: passes on macOS).
- **For the release notes**: "Private tunnels now refuse `POST`, `PUT`, `PATCH`, `DELETE` and
  WebSocket handshakes that a browser sends from a page on another tunnel or another site
  (`403 forbidden`). An app that takes such requests on purpose, and checks `Origin` itself, can
  allow them with `magicpipes add … --allow-cross-site`. Existing tunnels get the new default."

## SEC-077 (the tunnels' side)

- **Cause**: per-client connection shares were counted per IPv6 /64, and on the tunnels' side a
  request under way never gives way (an application may take as long as it takes), so two /64s of
  one /48 each within its share held every place with requests that never finish, or with upgrades
  to a tunnel of their own.
- **What changed**: `forwarded::network_key` (an IPv4 address, or an IPv6 /48); `listen.rs`
  `PerClient::acquire` counts connections by it instead of `client_key` (/64). This is every
  listener built on `listen.rs` (tunnels' side, management host, plain HTTP) and the SSH gateway
  (`data/ssh.rs`, same `PerClient`). Nothing that cuts requests: the control's slow download is
  served to its end. Other per-client counts (streams per client on an agent's session, rate
  limits, device logins, UDP flows) keep `client_key`.
- **Why nothing smaller works, for the owner**: the test needs one /48 to leave room for a
  newcomer while every request under way keeps its place, so a /48 can hold at most what one client
  may. A separate per-/48 limit larger than the per-client one fails at the test's size, and any
  limit that grows with `max_connections` (half the places, say) lets two /48s, which a free tunnel
  broker hands anyone, hold every place. **What changes**: `max_connections_per_client` (public 64,
  management 64, SSH 32) now counts a /48 for IPv6: the /64s of one site share it, as everyone behind
  one IPv4 address already did. A large office or a mobile carrier whose users share a /48 gets 64
  connections in all on the tunnels' side, where it got 64 per /64. Holding every place at the
  defaults now takes 157 /48s instead of 157 /64s.
- **What remains**: `four_networks_within_their_shares_still_hold_every_tunnel_place` passes
  unchanged: as many separate networks as there are places, each within its share, still fill the
  tunnels' side (157 /48s or IPv4 addresses at the defaults), and the newcomer is dropped after its
  handshake. My fix doesn't change what it records.
- **Siblings checked**: the management host (same key now; it also cuts requests past 2 s); the
  SSH gateway (same `PerClient`); **raw TCP ports** (`data/ports.rs`): `[ports] max_connections`
  is one pool for every port tunnel of every agent, with no per-client share at all, so one client
  holding connections to any public port tunnel (`--allow-any`) can use up every other port
  tunnel's connections. Not fixed (a per-client share there would be a new setting or a new
  documented number): **a candidate for the auditor**. UDP flows: per tunnel, `flows_per_client` by
  /64, bounded per tunnel: not changed.
- **Docs**: README settings table (public and SSH rows), `magicpipesd.example.toml` (three
  comments), `config.rs` doc comments, ARCHITECTURE.md "Bounded resources".

## SEC-083

- **Cause**: on the management host a request's age, which decides whether it may be cut for a
  newcomer, started again with each request, so a kept connection that finished one request and
  began the next in one write was never older than 2 s.
- **What changed** (`listen.rs`): a ticket's `Streak`: busy counts from the first of the requests a
  connection made without a pause of at least `busy_gives_way_after` between the end of one answer
  and the next request. The busy list is keyed by (that start, sequence), so the oldest streak is
  first. Only on a side with `busy_gives_way_after` (the management host); the tunnels' side is
  untouched. While idle the connection is still listed among those that give way first, so pausing
  doesn't help an attacker hold a place either.
- **What changes, for the owner** (ledger 9m): under contention (every place taken, none idle) the
  connection closed can be one whose current request just began, if its requests have followed
  each other for over 2 s with no 2 s pause (a browser loading many things on one connection).
  Before, only a request over 2 s old was closed. Holding every place now takes a new connection,
  with its TLS handshake, per place every 2 s (512 a second at 1,024 places), within each client's
  (now /48's) share of 64.
- **Docs**: README `[management]` row; ARCHITECTURE.md "Bounded resources" corrected: the old
  "512 new requests a second … a new TLS handshake" was wrong, and now says what holding takes.
- **Siblings checked**: `serve` and `serve_with_site` both use `Waiting`; upgraded connections are
  still never cut (`upgraded` removes the busy entry).

## SEC-088

- **Cause**: any I/O error from a session's socket ends the yamux session, and ENOBUFS, a passing
  shortage of the kernel's network buffers, is one. tokio-rustls has taken the plaintext of a write
  by the time its socket fails and returns the error anyway, so the error can't be retried above TLS.
- **What changed**:
  - core `mux.rs` `Patient<T>`: directly around a TCP stream, a read or write (or vectored write,
    or flush) that fails with ENOBUFS (`libc::ENOBUFS`; `WSAENOBUFS` on Windows) is pending for 5 ms,
    doubling to 200 ms, and tried again, for up to 10 s (`SHORTAGE_LIMIT`), then the error stands.
    It allocates only during a shortage (one boxed timer). Every connection `listen.rs` serves is
    wrapped (`serve`: after the PROXY header, before TLS; `serve_with_site` the same), and the
    agent's `https::connect` (sessions, kube, probes, connect).
  - `Batched` writes nothing after a failed write or flush (`failed`). Found while testing: the
    stand-in agent of `every_buffer_full_holds_no_more_than_the_documented_bound`, which has no
    `Patient`, failed a write and then sent bytes again mid-stream, and the server's session failed
    with `decode error: unknown version: 120` (`x`, the application's data where a frame header
    belongs). With the change the same run ends with `Connection reset by peer` instead.
  - `MuxHandle::failure` keeps why a session ended on an error; the server logs `agent connection
    failed` (warn, with agent, connection and peer) and the agent `the connection to the server
    failed` (warn).
- **Linux** (Lima VM `default`, aarch64 Ubuntu 24.04, 4 CPUs, 4 GiB; the musl-built `trust`
  binary, server, agent, visitors and application all in the VM, as on the Mac): **with the base's
  server and agent (`78fff6f`, release builds swapped in) it does not happen**: in three of three
  runs all 224 requests reached the application, `next` answered 200 and the session stayed. With
  the fix (debug builds) it passed once too. So SEC-088 is a macOS result (a server on macOS, or an
  agent on a Mac), as the finding suspected. Noticed on Linux: the server's resident size grew by
  238 to 257 MiB in that test (both builds), **above the documented ~184 MiB a connection**
  (EXC-22, SEC-082); the test asserts nothing about it. For the auditor.
- **Result on macOS**: the real-agent test passed in four of four runs (221 to 223 of 224 requests
  reached the application, `next` answered 200 during the flood, server RSS +99 to +107 MiB).
- **Not fixed**: `trust` `every_buffer_full_holds_no_more_than_the_documented_bound` (SEC-082's
  number, candidate T09-2, ignored) still fails: its stand-in agent (`tests/common/hostile.rs`
  `HostileAgent::connect`, `Env::connect`) uses a plain `TcpStream`, so its own side still ends on
  ENOBUFS. That is the harness, not the product; wrapping its stream in `Patient` is the test
  author's change to make.
- **Siblings checked**: the agent's connections to local applications (`agent/forward.rs`) end one
  stream on ENOBUFS, not the session; left as they are. Visitors' connections are wrapped too, as a
  side effect of wrapping every accepted connection.
- **Docs**: ARCHITECTURE.md (after the session's three mechanisms).

## SEC-087

- **Cause**: `control/sso.rs` wrote `session.ended` as `Principal::Anonymous`, the actor failed
  sign-ins share, which the prune trims first; `store/users.rs` `disable_idle` wrote the idle
  `user.disable` as `'anonymous'` the same way.
- **What changed**: `store::SERVER_ACTOR` (`server`, moved from `control/ssh.rs`, where
  `audit.dropped` used it); `end_sso_session` writes through `audit_as(SERVER_ACTOR, …)`, and
  `disable_idle` binds it as the actor. An administrator's own `session.ended` (removing a provider,
  `control/settings.rs`) keeps the administrator as actor.
- **Siblings checked**: every `audit(&Principal::Anonymous, …)`: the rest are failed sign-ins and
  other anonymous requests, which are anyone's doing.
- **Docs**: ARCHITECTURE.md (the prune's actors).

## SEC-089

- **Cause**: `CertManager` forgot a name no tunnel uses only after a week (`maintain`, hourly), and
  with a CA on the server a new name costs no ACME order, so nothing bounded how many it kept.
- **What changed** (`certs/mod.rs`): `MAX_UNWANTED` = 256 and `forget_unwanted`: past 256 names
  given up, those given up longest ago are forgotten at once (resolver, cache files), on every
  publish (`set_wanted`) and in the hourly round, which also still forgets after a week. A name being
  issued is left until it's done.
- **Siblings checked**: ACME names were already bounded by `max_new_certificates_per_day`; the same
  bound now also applies to them (a removed name past the 256 newest costs a new order when added
  again). DNS-01 wildcard names share one entry.
- **Docs**: ARCHITECTURE.md "Certificates" (256, and why).

## SEC-085

- **Cause**: the agent passed serde's message through `without_quoted_values`, which strips only
  `"…"`, and serde writes an integer, float, boolean, character or variant in backticks.
- **What changed**: `state.rs` `json_error` builds the message for `config.json` and `tunnels.json`
  from the error's category, line and column ("it has a value of the wrong type, or one that isn't
  allowed, at line 1, column 74"), naming only a missing setting, never a value. Sibling, the
  server's TOML errors (`config.rs`, which the test author found hold no inline secret): core
  `without_quoted_values` now also drops a backticked value after `integer `, `floating point `,
  `boolean `, `character ` or `variant `; setting names stay.
- **Docs**: none (error wording).

## Documentation (fix-list row 8)

- README `[management]` row: 15 s and 64 KiB for a request's body, and an answer nobody reads is
  closed after 30 s without a byte moving (LR-55).
- README "Limits on headers": a request head over about 110 KiB gets `431` (about 28 cookies of
  4 KiB set for the base domain lock a browser out: SEC-084's edge as the test author measured it),
  a response head over 64 to 100 KiB gets `502 upstream_error`.
- **Code** (LR-51): `proxy::answer` tells a response head too large apart (`is_parse_too_large`):
  the page now says "The local application answered with more headers than can be passed on." and
  it's recorded as `Outcome::Ok`, not under "Couldn't reach app" (an app's own fault, like its 500s).
  Same `ErrorCode::UpstreamError`, same status.
- ARCHITECTURE.md "Known limitations": no device posture check (EXC-15), and the head limits.
- Not changed: `docs/security/README.md`'s wording (LR-55 lists it; it is the auditor's file).

## Measurements (data path: `proxy.rs`, `listen.rs`, `mux.rs`)

`scripts/bench`, `traffic` suite, `base` = `78fff6f` (the commit before this turn's fixes), `new` =
`1e431ab` plus nothing uncommitted on the data path; release builds, 3 alternating rounds each.
The bench's tunnels are public, so the edge rule's check (private tunnels only, after admission)
isn't on its path; `Patient` and the /48 key are.

**macOS** (this Mac, one run): every difference within noise ("runs overlap") except
`small_c16` +1% and `small_file_c16` +2% (better). `upload_1gib` 592.8 → 589.1 ms. Memory after
load: server 71.7 → 73.7 MB, agent 43.2 → 43.8 MB (overlapping).

**Static Linux** (Lima VM, musl, two runs, the second in the other order, the first started 15
minutes after boot):

| test | run 1 base → new | run 2 base → new |
|---|---|---|
| small_c16 (req/s) | 68,976 → 69,990 | 68,612 → 69,655 |
| small_c400 (req/s) | 117,748 → 114,797 (−3%) | 116,196 → 108,487 (−7%) |
| 64k_c16 (MB/s) | 1,040 → 1,018 (−2%, no overlap) | 1,043 → 1,057 |
| upload_1gib (ms) | 732.9 → 734.6 | 746.1 → 759.4 |
| small_during_downloads (ms) | 0.26 → 0.28 | 0.30 → 0.27 |
| downloads_beside_small (MB/s) | 1,722 → 1,589 (−8%, no overlap) | 1,556 → 1,618 (+4%) |
| memory server / agent after (MB) | 37.4 / 12.1 → 37.7 / 12.3 | 37.1 / 12.3 → 38.0 / 12.4 |

What got worse: `small_c400` was lower for the new build in both runs (3% and 7%, runs overlapping
each time); not explained, and worth a third look by whoever measures next. The two non-overlapping
drops of run 1 (`64k_c16`, `downloads_beside_small`) reversed in run 2: noise. `upload_1gib` (LR-50):
no difference between the two builds on Linux (both carry T08's `Answering` wrapper, so this says
nothing about LR-50's cause). **Not done**: a build with T08's `Answering` wrapper alone (LR-50), and
the `wan` suite for `mux.rs` (needs `tc` and sudo in the VM; not attempted).

## Gates (on `1e431ab`, plus this report)

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo test --locked --workspace`: passes, one run: server unit 333 / 2 ignored, `trust` 110 / 16
  ignored, `e2e` 87 / 8, CLI 67, core 54.
- `cargo deny check`: advisories, bans, licenses, sources ok.
- Ignored browser tests (Chrome, Node 26): `e2e` all six pass; `trust` five pass and
  `browser_a_sibling_cannot_plant_or_push_out_cookies` fails, as before (SEC-014, EXC-13).
- `scripts/smoke-test.sh target/debug` on macOS: passes, with the new step.
- `trust` `every_buffer_full_holds_no_more_than_the_documented_bound` (ignored): still fails, the
  stand-in agent's (above).

## Proposals for the owner

1. **SEC-013** (approved; to see): wire field `RegisterTunnel::cross_site` (optional), migration 19
   (`tunnels.cross_site`, default 0), IPC version 13, CLI flag `--allow-cross-site`, annotation
   `magicpipes.io/cross-site`, API field `cross_site`. Default changed: release-notes line above.
2. **SEC-077** (to confirm): `max_connections_per_client` counts an IPv6 /48 instead of a /64 on
   every listener and the SSH gateway.
3. **SEC-083** (to confirm, ledger 9m): on the management host, back-to-back requests on one
   connection count as one busy spell for the 2 s rule.
4. **A candidate, not fixed**: raw TCP ports share one `[ports] max_connections` pool with no
   per-client share (SEC-077's sibling, above).

## Not run

- `wan` suite; a build with T08's `Answering` alone (LR-50).
- Windows (out of scope).
- The UI: no page changed, so no browser look; the API's `cross_site` field shows on no page.
