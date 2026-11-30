# T09 review

Reviewer, 2026-11-30, on `171f677` (fixes `78fff6f..HEAD`, eight commits plus FIXES.md). I changed no code,
tests or other document. The auditor ran the gates in this same checkout while I worked, so I ran only the
fix-list tests and the new ones (below). I did not fetch the ASVS 5.0.0 text; requirement numbers are from
the assignment and the earlier reviews.

**Tests I ran (macOS, debug, all pass)**:
- server unit: `the_edge_rule_counts_unsafe_requests_and_websockets_from_other_origins`,
  `tunnels_from_before_the_edge_rule_refuse_other_origins`, both `one_network_cannot_hold_every_tunnel_place_*`,
  `four_networks_within_their_shares_still_hold_every_tunnel_place`,
  `requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side`,
  `a_network_is_an_ipv4_address_or_an_ipv6_slash_48`, `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates`,
  `the_record_of_an_ended_session_outlasts_a_flood_of_failed_sign_ins`,
  `an_account_disabled_for_going_idle_is_written_as_the_servers_doing`, `a_response_head_too_large_is_told_apart`
  (11 passed)
- core: `a_passing_shortage_of_buffers_is_waited_out`, `nothing_is_written_after_a_write_fails`,
  `a_session_that_fails_says_why`, `parse_errors_lose_the_values_they_quote`, `old_peers_still_parse` (5 passed)
- `trust`: `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel`,
  `the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone`,
  `a_config_json_error_does_not_quote_a_token_written_as_a_number`,
  `both_directions_full_on_one_tunnel_do_not_end_its_machines_session` (4 passed)
- `e2e`: `a_private_tunnel_takes_changes_from_other_origins_only_when_added_with_allow_cross_site` (passed)

I did **not** run the Chrome browser tests, the whole suites, clippy, `cargo deny` or the benchmarks.

**Fixer commits and trust tests**: in `git diff 78fff6f..HEAD`, the only lines removed from any test are
`#[ignore = …]` attributes (five in server unit tests, four in `trust.rs`). No assertion changed. The SEC-013
browser test's ignore reason went from "SEC-013 (open …); needs Chrome" to "needs Chrome", as the fixer said.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-013 (`662bef8`) | **verified, with a concern** | See "SEC-013 in detail" below. The rule cannot be got round by a browser I can name today. It runs after `gate::check` admits a private request, at `data/proxy.rs:113-121`, before the agent is touched. It reads two headers and a bool on the route: no lock, no database. **Methods**: "unsafe" is anything but `GET`/`HEAD`/`OPTIONS`/`TRACE` (`gate.rs:305`), so lowercase or extension methods count as unsafe, and so do `CONNECT` and `PROPFIND`. **Upgrades**: only WebSocket can come from a browser, since `Upgrade`/`Connection` are forbidden request headers, and `is_upgrade` catches every `Upgrade` with `Connection: upgrade`. **HTTP/2**: not served, because every listener builds `hyper::server::conn::http1` (`listen.rs:740`). An extended-CONNECT WebSocket would be `CONNECT`, unsafe anyway. **Redirects**: a cross-site `307` to the tunnel arrives with `Sec-Fetch-Site: cross-site` and `Origin: null`, and both refuse. **Header spellings**: names are case-insensitive in `HeaderMap`, and values are compared ignoring ASCII case. Only the first `Sec-Fetch-Site` is read, but a page cannot set that header. **Old peers**: an older agent sends no `cross_site`, so the server's default applies (`registry.rs:363`, `unwrap_or(false)`): rule on. An older server ignores the field (no `deny_unknown_fields` in `proto.rs`) and has no rule. The agent's restore after a reconnect sends `None`, which keeps the stored value. Migration 19 is appended with `DEFAULT 0` and tested with the previous release's insert. No `PROTOCOL_VERSION` bump is needed: the old peer's own behaviour is what ignoring the field gives. **The concern** (Info, documented as residual, not a bypass): a browser that sends neither header, such as IE11 or Firefox before 70 on a form `POST`, passes as "not a browser". |
| SEC-077 (`ce69665`) | **verified, with a concern** | `PerClient::acquire` keys on `network_key` (/48) for every `listen.rs` listener and both SSH `PerClient`s. I ran both fix tests, and the four-networks record unchanged. **What else changed meaning**: (1) the SSH gateway's `MAX_HANDSHAKES_PER_CLIENT` (8 unauthenticated connections, `data/ssh.rs:47`, `:163`) is now per /48 too. FIXES.md doesn't say so, and README:429 names only `max_connections_per_client`. (2) The management listener's 64 is now per /48, but agents stop counting once signed in (README:428), so a /48 neighbour cannot lock out agents. (3) Other per-client units stay /64 (`client_key`): data streams per client on an agent session (`ports.rs:170`, `proxy.rs:141`), UDP flows, DNS sources. A /48 therefore has 64 connections but each of its /64s has its own stream share. That is consistent, since streams ≤ connections on HTTP/1, but README:1562 doesn't say the two units differ. **The concern, for the owner**: carriers that number many subscribers out of one /48 now share 64 connections on the tunnels' side, so one hostile subscriber denies the rest. This is the IPv4 CGNAT case, which was already accepted, now extended to IPv6. FIXES.md says it, and it's the owner's to confirm. |
| SEC-083 (`b7aadb0`) | **verified** | A `Streak` ages a connection from the first of a run of requests with less than `busy_gives_way_after` between one answer's end and the next request (`listen.rs` `Ticket::busy`). While pausing for ≥ 2 s, the connection sits in `idle` and gives way first. So neither pattern (back-to-back, or with pauses) holds a place without a new connection every 2 s. **Locks**: the order is always `lists`, then `streak`, in `busy`, `done` and `upgraded`; `Drop` uses `get_mut`. Both are std mutexes, never held across an `.await`. The busy map's key `(Instant, seq)` is unique, and each map stays bounded by one entry per place. Pipelined requests take the `busy == 1` branch once. Upgrades still leave the busy list. Only the management side is affected (`busy_after` is `None` on the tunnels' side, `main.rs:421`). The behaviour change (a browser polling every second for > 2 s can be cut under contention) is the owner's, as FIXES.md says. |
| SEC-088 (`cf15620`) | **verified, with a concern** | **Can it spin?** No. The first wait is 5 ms, doubling to 200 ms (`(wait*2).clamp(5 ms, 200 ms)` starts at 5 ms from `ZERO`), and an already-elapsed timer wakes once, not in a loop. **Can it wait forever?** Not without progress. `since` resets only on a non-ENOBUFS result, so a socket that alternates ENOBUFS with successful writes keeps going, but each success moved bytes. A socket stuck on ENOBUFS errors after 10 s. **Reorder or duplicate?** No. An ENOBUFS `send` wrote nothing, so reporting `Pending` is truthful under the `AsyncWrite` contract, and rustls keeps its ciphertext and offers it again. `Patient` sits below TLS (`listen.rs` `handshake`, `https::connect`), which is the only place a retry is safe. `Batched::failed` stops the re-send after a failed write that the stand-in agent showed. Read and write have separate timers. **Runtime**: every runtime is built with `enable_all` (`main.rs:165-170`, agent `agent/mod.rs:110`), so `sleep` cannot panic for lack of a time driver. A peer cannot cause ENOBUFS directly; it is the local kernel's shortage, so the worst it buys is a session stalled ≤ 10 s instead of ended. **The concern (Info)**: `failure()` may be read before it is set. `run_session` breaks on `inbound.recv() == None`, which can happen when the driver's future (holding `inbound_tx`) is dropped before the `failed.set` in the select arm runs (`mux.rs` spawn task, `gateway.rs:121-125`). An error-ended session can then log nothing at warn. That is cosmetic, since `agent disconnected` is still logged, but "a session that fails says why" isn't guaranteed. **Linux**: per FIXES.md it does not reproduce on Linux. My reading agrees that ENOBUFS on a TCP send is a macOS (mbuf) behaviour. |
| SEC-087 (`7c77570`) | **verified** | `session.ended` is written by `end_sso_session` through `audit_as(SERVER_ACTOR, …)`. `disable_idle` binds `SERVER_ACTOR`. An administrator's own `session.ended` keeps the administrator. The remaining `Principal::Anonymous` audits are failed or anonymous requests. Nothing a T1 client can trigger writes as `server` in volume: `server` rows come only from report drops, provider re-checks and idle disables. |
| SEC-089 (`f3763f7`) | **verified, with a concern** | `forget_unwanted` runs on every `set_wanted` (each publish) and in the hourly `maintain`. It evicts the names given up longest ago past 256, skipping names being issued. **Can one machine's churn evict what other tenants need?** Only names no tunnel uses are unwanted. `wanted` is every HTTP tunnel in the table, whether or not its agent is online, plus every registered hostname and the management name (`control/mod.rs:515-521`). So nothing in use, and no registered custom hostname, can be evicted. What can be evicted is another tenant's recently *removed* base-domain name. With a CA on the server, getting it back costs nothing but a fresh issue. With ACME HTTP-01 per name, the churn itself costs orders from the global `max_new_certificates_per_day` (20), so reaching 256 takes about 13 days, longer than the week a name is kept anyway. Eviction of a costly certificate by churn is therefore reachable only in a mixed setup (see Unconfirmed U-3). **The concern (Info)**: `set_wanted` now deletes cache files (`std::fs::remove_file`) while holding `hosts` on every publish. That is the control thread and bounded, but it is file I/O under a lock that the publish path holds. |
| SEC-085 (`f7bac77`) | **verified** | `json_error` builds the message from serde's category, line and column, and names only a missing field. The server's TOML path uses `e.message()` (`config.rs:949`), not the snippet-bearing `Display`, and `without_quoted_values` now also drops backticked values after a kind. No value from the file reaches the message on either path. |
| Docs and LR-51 (`1e431ab`) | **verified** | `is_parse_too_large` tells a response head too large apart. It is recorded `Outcome::Ok`, with the same `UpstreamError` code and status, and its own unit test passes. |

### SEC-013 in detail

- **Siblings**: public tunnels are untouched; they have no sign-in to borrow. The reserved paths
  `/.magicpipes/*` are answered by `gate::reserved` before the rule. Logout is SEC-033's same-origin check;
  the callback `POST` needs the state cookie. TCP, SSH, RDP, VNC and UDP don't go through `proxy`. The
  management host's terminals and desktops have their own `Origin` check.
- **Safe methods with side effects** (a `GET` that deletes) are outside the rule by the owner's choice. The
  README says the rule covers `POST`/`PUT`/`PATCH`/`DELETE` and WebSockets, so an app author can tell.
- **`--allow-cross-site` on a public tunnel** is accepted and stored, and is meaningless there; nothing but
  `add` changes visibility, and `add` re-sends the flag, so no stale opt-in can carry into a private tunnel.
- **The 403 from the rule** isn't counted in `RouteStats` (it returns before `record`). That is fine for
  "Couldn't reach app", but an owner can't see how often it fires on the tunnel's status. Info.

## Tests

| Test | Sound? | Note |
|---|---|---|
| `trust` `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel` | yes | 21 shapes. Its pair `the_edge_rule_leaves_…` (38 allowed cases) is the control, and a rule that refused everything would fail it. |
| `gate.rs` `the_edge_rule_counts_unsafe_requests_and_websockets_from_other_origins` | yes | It covers `null`, `none`, `same-origin` + `Origin: null` (no-referrer), mixed case, an extension method, and safe methods with hostile headers. |
| `e2e` `a_private_tunnel_takes_changes_from_other_origins_only_when_added_with_allow_cross_site` | yes | It covers the opt-in and its removal by the same `add` without the flag. |
| `store` `tunnels_from_before_the_edge_rule_refuse_other_origins` | yes | It migrates v18 and inserts as the previous release does. |
| `listen.rs` SEC-077 pair and `four_networks_…` | yes | Each fails with the key back at /64 (the fixer's check; I didn't repeat it). The control (a slow download served to its end) guards against a fix that cuts requests. |
| `listen.rs` SEC-083 test | yes | Its controls show both connections are really renewing. |
| core `a_passing_shortage_of_buffers_is_waited_out` | yes | It covers order, a single copy, the limit, and the number of tries (< 100, so waits are real). It runs on a paused clock. |
| core `a_session_that_fails_says_why` | partly | It passes, but it doesn't exercise the `gateway.rs` read that can race (SEC-088 concern). |
| `certs` `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates` | yes | It bounds the map. It doesn't check that only unwanted names go. That holds by construction (the `wanted` filter), but no test pins it. |
| `trust` `both_directions_full_on_one_tunnel_do_not_end_its_machines_session` | yes on macOS | It is a no-op as a regression test on Linux, where the failure never happened. |

## Candidates

### T09-R-1 An SSO sign-in finishing while its provider is removed still verifies the email and re-enables the account
Low · **Attacker**: a person with an account at provider P, signing in while an administrator removes P (for
example because P is no longer trusted). The window is milliseconds: two SQLite writes between the
check and the re-check. · **Path**: `control/oidc.rs:217-233`. `has_provider` is checked at
:220. Then `mark_email_verified` at :225 and `finish_sso_login` at :229 commit (`store/users.rs:258-267`: it
clears an idle disable, deletes a must-change password, sets `vouched_at`). Only then does
`create_session_through` re-check the provider inside its transaction and refuse (:238). · **What they
get**: no session, but lasting changes made on the word of a provider the administrator was removing. Their
email counts as verified, so email-domain tag rules now apply to them (SEC-026). An idle-disabled account is
enabled, and the code comment at :218 says the opposite ("not even an account enabled again"). That is
lead LR-43's rest, now traced. · **Breaks**: ASVS 6.8 (assertions from a removed IdP), CWE-367. · **How to
test**: in `control/oidc.rs` tests, a fixture whose `has_provider` succeeds and whose provider row is deleted
before `create_session_through`. Use a store hook, or call `mark_email_verified`/`finish_sso_login` and then
delete the provider the way the code does. Assert that `email_verified` and `disabled` are unchanged when
the sign-in is refused. The fix is to move both writes into the session's transaction.

### T09-R-2 One member's machines can hold every raw-port connection place, shutting out every other tenant's TCP tunnels
Medium · **Attacker**: T3, a member with a few enrolled machines (SEC-080 shows a member may hold several),
or T1 against a member's `--allow-any` port tunnel whose app holds connections. · **Path**: `data/ports.rs:215`.
Every accepted connection on any port takes a permit from `dp.tcp_permits`, one semaphore for the whole
server (`data/mod.rs:352`, `[ports] max_connections` default 10,000, `config.rs:891`). There is no
per-client share. It holds the permit for the connection's life, and `tcp_idle_timeout` is off by default
(README:426). What limits a client is only its stream share on the agent it reaches (`client_key`, a /64,
`ports.rs:170`), and the attacker owns that agent and its application, which never closes. With 4
connections × 224 streams per machine (more with `agents.max_connections` up to 8), about 6 to 12 machines,
or many /64s against one machine, hold all 10,000. · **What they get**: every other agent's TCP port tunnels
are refused at accept ("too many open port connections"), so the denial of service crosses tenants (ISO-Q1).
FIXES.md found this and left it to the auditor. My reading confirms the path and adds that it needs no
second network, only the attacker's own machines. · **Breaks**: ISO-Q1, ASVS 15.2.2 / 2.4.1, API4,
CWE-770. · **How to test**: `trust`, with `[ports] max_connections = 8` and two members. Eve adds a TCP
tunnel whose app accepts and never closes, and holds 8 connections to it from one address. Ann's TCP
tunnel must still accept a connection within a few seconds. Control: Ann connects before Eve's 8. A fix
would be a per-client share and per-agent share of `[ports] max_connections`, and that changes a documented
number, so it is the owner's.

### T09-R-3 An unknown sign-in rule kind is read as an allowed email domain
Info · **Attacker**: none today. The path opens when a later release adds a rule kind and an older
release runs on the same database during an upgrade without downtime, or after a rollback. · **Path**:
`store/settings.rs:157-160`: `_ => rules.email_domains.push(value)`. · **What they get**: a value of a
newer kind (a blocked domain, say) becomes an *allowed* domain, which creates member accounts for that
domain's addresses (`control/oidc.rs:293`). · **Breaks**: CLAUDE.md "Fail closed", ASVS 16.5.3,
CWE-636. · **How to test**: a store test that inserts `kind = 'future'` and asserts that
`sign_in_rules().email_domains` doesn't contain it. This is lead LR-22, still present.

## Unconfirmed

- **U-1 (SEC-088)**: the race between `failed.set` and `run_session`'s `failure()` read
  (`gateway.rs:121-125`). It would be settled by a test that ends a session with an I/O error 100 times
  and counts the `agent connection failed` lines. My reading of the drop order says it can happen; I did
  not run it.
- **U-2 (Linux memory, EXC-22)**: the fixer saw the server's RSS grow 238 to 257 MiB on Linux in
  `both_directions_full_on_one_tunnel_do_not_end_its_machines_session`. My reading: that test uses the real
  agent with its default connections (I believe 4; I didn't confirm that the harness doesn't pin it), and
  it counts 224 visitors' TLS and hyper buffers (`CONN_BUFFER` 64 KiB each, both ways), not one agent
  connection's. So it doesn't contradict "about 184 MiB a connection, 736 MiB a machine". It also doesn't
  confirm 184, and musl's allocator keeps more resident than macOS (CLAUDE.md "Performance rules"). It would
  be settled by the T09-2 harness test (`every_buffer_full_holds_no_more_than_the_documented_bound`) with
  `Patient` around its stand-in agent's stream, run on Linux: one connection, measured. Until then, EXC-22's
  number is unverified on Linux. I would not open a finding on the 257 figure.
- **U-3 (SEC-089)**: in a server with a `[[tls.authorities]]` domain (free names) *and* ACME HTTP-01 for
  base-domain names, a member can churn free names and evict another tenant's recently removed ACME name,
  whose return then costs an order from the global 20 a day. This would be settled by a `certs` test with
  both, checking which keys `forget_unwanted` drops. It needs a removed-but-coming-back tenant, so it's
  narrow.
- **U-4 (SEC-077)**: whether any real carrier numbers many subscribers out of one /48 with the /64 per
  device that this server would see. That is outside the code; the owner's call.

## ASVS

| Requirement | Verdict | Evidence |
|---|---|---|
| 15.3.6 (prototype pollution), first-party page scripts | met | `mgmt/ui.js`: the only `JSON.parse` is the administrator-only `#mp-tags` registry (`ui.js:111`), read by fixed fields; there is no assignment by a computed key from input, no deep merge, and `Object.assign` (`:388`, `:391`) has literal sources. Terminal page (`core/terminal.rs` script): `JSON.parse(e.data)` (`:138`) is read by fixed field names; text goes through `textContent` (`:114-121`). Desktop and VNC `page.mjs`: fixed `dataset` reads, `textContent`. Lead LR-54 closed. |
| 15.3.6, vendored bundles | not assessed | `iron-remote-desktop*.js` (Svelte, ua-parser), noVNC and xterm were not read for it. They take input from the RDP/VNC/SSH stream, not from a URL or JSON keys, as far as the page code shows. |

**OWASP-COVERAGE rows that began "not assessed in full"**. Final status by reading, for the auditor to write in:

| Row | Final status | Evidence, and what was never assessed |
|---|---|---|
| V1 | **met** | Management pages and email: T03 (5.0.0 text). File listings: every name and crumb through `esc`, and hrefs through `url::encode` (`agent/serve/listing.rs:112-121`, `:215`), pinned by `names_are_escaped_everywhere`. Terminal, desktop and VNC pages: values reach the DOM only through `textContent`. Never assessed requirement by requirement: SVG charts (`mgmt/chart.rs`) and the check's request line (`control/checks.rs`), beyond T03's pass. |
| V5 | **met on Unix, not met on Windows (SEC-050, out of scope)** | T05 (5.3.1, 5.3.2, 5.4.1, 5.4.2), T07 (pasted certificates: keys never shown again, `certs/provided.rs`; the upgrade download is verified before use). 5.1 and 5.2 n/a. |
| V11 | **assessed; not met 11.1.1-11.1.4, 11.2.2, 11.4.4, 11.7.1 (EXC-24, EXC-12)** | T03, T04, T07, as the row already says. Nothing in T09 touches cryptography. |
| V12 | **assessed; not met 12.1.4, 12.1.5, 12.3.1, 12.3.3, 12.3.5 (EXC-21, EXC-24)** | T02, T04, T05, T07. T09 adds `Patient` below TLS, which changes no TLS setting. |
| API10 | **met, with SEC-049 (the owner's wire change) open** | Agent consuming the server (T05). Providers and GitHub (T03: SEC-031, SEC-037). ACME and the release source (T07: bounded answers, a signed manifest). Kubernetes (SEC-044). |
| C2 | **met, with V11's not-met items** | T03 and T07 (W7). |

## Info leads settled by reading

| Lead | Settled | Evidence |
|---|---|---|
| LR-05 | dismissed, a rule breach without impact | Every inline `is_admin()` equals `authorize(_, Resource::Org)` (`authz.rs:143`, `(Resource::Org, _) => who.is_admin()`). There are new ones since the lead: `mgmt/picker.rs:55` and `mgmt/extract.rs:102` (`AdminPosted`). There is no path where they differ today. If the Org rule ever changes, these won't follow. Recommend routing them through `authorize` in a later cleanup. |
| LR-09 | dismissed | `take_probe_nonce` runs after the gate (`proxy.rs:142`), so a private tunnel's id goes only to admitted users. Public ids aren't secrets (T01). The server strips `x-magicpipes-*` headers from upstream, so an app can't forge the ack. |
| LR-13 | dismissed, Info | The doc comment is still misplaced (`control/mod.rs:149-154`: `serving`'s comment sits above `run_address`). Refused `name_taken` registrations (`registry.rs:185`, `:191`, `:322`) leave no audit row, so a machine probing names (EXC-06) leaves no trace. Fold that into EXC-06's text. |
| LR-18 | dismissed | `MAX(?1, sessions_valid_after + 1)` (`store/users.rs:13`). Only the account itself or an administrator revokes, and the cost is their own sessions refused for a few seconds. |
| LR-22 | **finding-shaped**, T09-R-3 (Info) | `store/settings.rs:159`. |
| LR-37 | dismissed | Reuse needs the API server to assign the freed cluster IP to another namespace's Service within 60 s. The Ingress author controls neither the IP nor the timing. |
| LR-39 | dismissed | `proxy_header.rs:86`: a command nibble other than 0 is read as PROXY. Only `trusted_proxies` reach the parser. `platform::open_lock` follows a symlink only inside the user's own 0700 `~/.magicpipes`. |
| LR-43, `Holder::of` | dismissed as a security matter; cost unmeasured | `agent/serve/mod.rs:168` builds it for every listing request (folders, not every file: it's after the `index.html` and `!site.list` returns). The cost is one small `Vec` and a hash per request, bounded by the header size. I didn't measure it. |
| LR-43, `mark_email_verified` | **finding-shaped**, T09-R-1 (Low) | `control/oidc.rs:224-233`. |

## Audit-wide change (`2c5803b..HEAD`, product paths), read as one

- **Later fix undoing an earlier one**: none found. `listen.rs` was rewritten five times (SEC-064, SEC-077,
  SEC-083, SEC-088). Each later version keeps the earlier tests, and the one deleted test
  (`a_connection_that_has_asked_keeps_its_place`, `ea1be90`) was deliberately replaced by SEC-077's
  behaviour in T08. Strengthenings only: `from_own_page` (SEC-033), SEC-045's header spellings, SEC-048's
  earlier subscribe.
- **`proto.rs`**: the audit's only wire change is `RegisterTunnel::cross_site` (optional, default,
  skipped when `None`). It is in `old_peers_still_parse` and the mutation tests. `PROTOCOL_VERSION`
  wasn't bumped, which is correct (see SEC-013).
- **`MIGRATIONS`**: two entries were appended (18 `tag_rules.bound_ids`, nullable; 19 `tunnels.cross_site`,
  `NOT NULL DEFAULT 0`). No shipped entry was edited. Each has a migrate-an-old-database test
  (`rules_from_before_github_ids_bind_to_the_first_they_match`,
  `tunnels_from_before_the_edge_rule_refuse_other_origins`). Neither breaks the previous release.
- **`unwrap`/`expect`/slicing on remote input added by a fix**: none. The added ones are on mutexes, a
  semaphore that is never closed, or indices from `position()`. `certs/dns.rs` `&buf[..n]` is checked
  against `MAX_TCP_QUERY` first.
- **Secrets logged or put in a URL**: none added. The new `agent connection failed` line logs an I/O or
  yamux error string, which carries no secret.
- **Unbounded buffers, maps or queues added**: none found. DNS sources are capped at 4,096, TCP DNS at
  32 / per source, `Waiting`'s maps at one entry per place, OIDC per-provider exchanges are capped, and the
  overflow tables are fixed-size.
- **Pages**: the one new UI route (`/tags/rules/{id}/unbind`) takes `Posted<NoFields>`. No `style=`
  attribute and no inline handler were added. The bare `Form<` handlers are the pre-session sign-in and
  invitation pages, which check `cross_site(&headers)`. The tunnel-host sign-out page (`gate.rs:318`) uses
  a `<style>` element under its own CSP, not an attribute.

## Exceptions checked

All 62 tests named under "Pinned by" exist. The ignored ones are the Chrome tests and the four records of
accepted cost (SEC-014, SEC-055, SEC-080, SEC-067).

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| 01 | yes | README:838, CLI help. **Not told**: every member sees a public tunnel's owner email | as listed |
| 02 | yes | CLI `main.rs:1076`, README:1214, :1256 | n/a |
| 03 | yes | README:1049, :1057 (only for the Linux environment case), CLI | as listed |
| 04 | yes | README:1044, CLI | as listed |
| 05 | yes | README:295. **Not told**: the admin token has no second factor | as listed |
| 06 | yes | **Only `docs/USERS.md:1137`**. Machines learning `name_taken` is implicit; no audit row (LR-13) | as listed |
| 07 | yes | README:121 | n/a |
| 08 | yes, but the wording is stale: "the reflection isn't said" is now said at README:1333 | README:1332-1333 | as listed |
| 09 | yes | README:1018, :1099 | as listed |
| 10 | yes | README:1217, :1259, :1133 | as listed |
| 11 | yes, but "not the README" is stale (README:1012 covers the symlink half) | **ARCHITECTURE.md only** for the pipe ACL | none |
| 12 | yes | README:1256, :1286 | as listed |
| 13 | **stale after SEC-013**: its status still says SEC-013 awaits the owner, and "Pinned by" calls the SEC-013 browser test "ignored until fixed". It should now say `--allow-cross-site` reopens SEC-013 for that tunnel (README:875 tells the user). README:101 "a few hundred cookies" vs the 431 at about 28 cookies (README:882) | README:101, :416, :860-882 | as listed |
| 14 | yes | README:499-530 | as listed |
| 15 | yes | **ARCHITECTURE.md:1554 only**, not the README, so administrators aren't told | none |
| 16 | yes | README:1550 | as listed |
| 17 | yes, but "not in the README" is stale (README:920-923) | README:920-923 | as listed |
| 18 | yes (its unit is still the /64 stream share, unchanged by SEC-077) | README:1485, :1561. **Not told**: a sibling tunnel on the same machine can be shut out | ignored record |
| 19 | yes | README:1781. **Not told**: an administrator's webhook can reach any port on the server's machine | as listed |
| 20 | yes | README:378. **Not told**: administrators can't require codes | as listed |
| 21 | yes | Only the `--local-https` alternative (README:1114-1135). **Not told**: plain HTTP to a LAN `--host` can be read on the way | as listed |
| 22 | **number unverified on Linux** (U-2). The entry's test text says "asserts 160 MiB … T09 settles", but the test asserts 184 (`trust.rs:6359`), and its doc comment still says "plus 32 MiB" | README:1568-1570 per connection. **Not told**: the per-member total | as listed |
| 23 | yes | **Only by implication** (README:1599) | partial, as the entry says |
| 24 | yes, but "3.5.x (SEC-013)" is out of date now that SEC-013 is fixed | **Nowhere**: there is no SECURITY.md | n/a |
| 25 | yes, but "not in the README" is stale (README:933-940) | README:933-940 | as listed |
| 26 | yes | README:375 and the limits table | ignored record |

**People taking the risk who aren't told** (or are told only in documents they don't read): EXC-06, EXC-11,
EXC-15, EXC-24 (nowhere or ARCHITECTURE only); the uncovered halves of EXC-01, EXC-05, EXC-18, EXC-19,
EXC-20, EXC-21, EXC-22 and EXC-23 (listed in the table).

## Not reviewed

- The Chrome tests (`browser_*`), Firefox (LR-30), and the whole suites five times (Part B is the test
  author's). Clippy, `cargo deny` and `scripts/smoke-test.sh` were the auditor's and fixer's.
- Benchmarks: I took the fixer's numbers as given. `small_c400` was 3% and 7% lower on Linux in both runs
  and is still unexplained; the `wan` suite and LR-50 (a build with `Answering` alone) were never run.
- Anything on Linux, including U-2.
- The ASVS text itself (not fetched), and requirement-by-requirement V1 for `mgmt/chart.rs` and
  `control/checks.rs`.
- Vendored JavaScript (iron-remote-desktop, noVNC, xterm) for 15.3.6.
- The exception "Told where" check was done by a read-only helper that read README, ARCHITECTURE and the
  CLI text against each entry. I spot-checked EXC-13, EXC-18 and EXC-22 myself, not every line number.
- Windows (out of scope): `WSAENOBUFS` handling in `Patient` was not exercised.
