# T06 review

Reviewer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` at `3bd4470` (fixes `c1375c6..3bd4470`,
turn base `2b0d08d`). macOS only. No code, test or other document changed.

What I ran:

- `cargo test --locked -p magicpipes-server --bin magicpipesd`: 287 passed, 1 ignored (SEC-062's registry test).
- `cargo test --locked -p magicpipes-cli --bin magicpipes`: 65 passed.
- Each fixed `trust` test on its own (`cargo test --locked -p magicpipes-cli --test trust <name>`): all nine pass,
  `an_upgrade_rolled_back_is_not_asked_for_again_at_once` in 84 s. `a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent`
  "passes" in 0.00 s because it returns at once on macOS: it shows nothing here.
- Not run: the whole `trust` and e2e suites, clippy, `cargo deny`, the browser tests, `scripts/bench`, anything on Linux.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-051 (Unix half) | verified | `ipc.rs` `call` reads each line under `take(MAX_ANSWER + 1)` (4 MiB) and the test's endless line is refused. `platform.rs` `ipc_connect` checks the socket file's owner and `peer_cred()` before anything is written. `upgrading.rs` `binary` writes only `upgrade::exe()` (canonicalized), so a canonical `agent.exe` naming the same file still works. The peer check is the one that matters, since the owner check races with `connect`. A second uid was not tested. The connect and read still have no timeout once connected (the agent is the user's own process, so this is not a finding). |
| SEC-049 | **partly fixed** | The host is pinned, but the port is not. Still accepted: `public_url = https://web.<base_domain>:22` with `hostname = web.<base_domain>`. The probe then goes to whatever the base domain's DNS names, on any port the server picks. Against a server whose operator also runs that DNS, which is the T5 case, the result is close to the original. A second input that gets through: `main.rs:802` `enroll` accepts an all-digit base domain such as `0.0.1`, so a server that was hostile at enrollment gets `hostname = 10.0.0.1` through `foreign_address` (`ops.rs:772`, one label `10` under `0.0.1`), and the probe needs no DNS. The fixer states the port remainder and proposes a wire change. The finding's own "should do" says "at the server's own port", so it stays open until then. |
| SEC-048 | verified, with a concern | Subscribing before `gate::check` closes the window the test uses. Remaining gap: `route` comes from `dp.lookup` at `data/proxy.rs:84`, before the `subscribe` at `:104`, and `gate::check` decides with that route's `access` (`may_connect(route, user)`). A publish between `:84` and `:104` that removes the tunnel's tag or makes it a different tunnel is marked seen and never checked. There is no `.await` in between, so the window is microseconds on another thread, but the same fix, subscribing before `lookup`, would close it. Publish stores the table before it sends the generation (`data/mod.rs:500-501`), so the order is right. The `desktop.rs` sibling (`pump` checks after subscribing) is correct but untested. Needs-bench on Linux, as FIXES.md says. |
| SEC-052 | verified, with a concern | The `Holder` table is fixed-size, the digests are keyed, and an untrusted peer's `X-Forwarded-For` is dropped by `forwarded.rs:77-90`, so the chain is the server's own. Three addresses (or IPv6 /64s) still hold all 6 of one tunnel's downloads (`archive.rs:37-38`), and four hold all 8 of the agent's, the same "few addresses" shape as EXC-18. Behind a trusted proxy the per-client share can be evaded, as FIXES.md says. Minor: `Holder::of` builds a `Vec` and hashes it for every static request, not only archives (`serve/mod.rs:168`). Needs-bench. |
| SEC-054 | verified | In-memory back-off from 10 min to 24 h (`upgrades.rs`), and `listen` is started once per process (`agent/mod.rs:186`), so a reconnect doesn't reset it. Failures before the download (an unreachable release source) also count, which is fine. |
| SEC-057 | verified, with a concern | The tested case holds: an innocent client that arrives while `next` has passed gets one try. But the shared slot is itself a lever (T06-R-1): Eve can spend each blocked bucket's attempt as soon as it opens, from addresses the bucket doesn't remember, and keep every client that never failed refused. The fixer's own `fresh_networks_in_a_blocked_bucket_share_one_attempt` shows the step: address `b` is refused because `a` spent the slot. The documentation says "may wait up to 30 s"; an attacker makes that indefinite. |
| SEC-058 | verified, with a concern | Invitations, confirmations and alerts keep 200 an hour. The sign-in links themselves are now easier to use up: 300 links come from 30 addresses × 10 (`email.rs:48`), naming 25 verified accounts × 12 an hour, after which nobody gets a link for up to an hour. Before, every message took about 50 addresses. A link allowance is spent even when `deliver` then refuses on the 500. This is a design choice the owner should see. Proposal: a per-network share of the 300. |
| SEC-060 | verified | `withdraw_provider` takes `settings_lock` then `sign_in`, the same order as `settings_changed` (`settings.rs:275-277`), so no deadlock. A reload that read the database before the delete cannot write after the withdraw, because the read and the write are under one lock. The `delete_smtp` sibling has the same shape and is untested. |
| SEC-023 | verified, with a concern | The test passes, and the rule's edge is as FIXES.md states. The test floods from 40 IPv4 /24s, though (`device.rs:338-339`: `11.0.0.0` + i). The documented residual is not pinned: with about 1,000 networks holding one each, `max_by_key` over ties evicts an arbitrary network's login, possibly the victim's. That takes an IPv6 /38 (1,024 /48s), which is within reach of a hosting customer with a /32, not of a home user. Suggest a test with 1,001 /48s to pin the documented edge. |
| SEC-041 (last string) | verified | `status` escapes `server`, `agent_id` and `started_at`. `enroll` keeps only `[A-Za-z0-9_-]` (plus `.` for the token and the domain), and the server's real base domain is always non-empty with a dot or `localhost` (`config.rs:979`). The charset also allows an all-digit domain (see SEC-049). |
| SEC-053 | verified by reading; **test not run** | `env_remove` in `client::spawn_detached` and `takeover.rs` covers agents the CLI starts. `agent run` in the foreground is documented. On macOS the test proves nothing (0.00 s). Linux is needed. |
| SEC-061 | verified | `has_provider` is checked inside the same transaction or connection lock as each write (`store/users.rs`, `store/email.rs`). The store has one connection under a mutex, so the delete can't interleave. `NoProvider` keeps the invitation. |
| SEC-059 | verified | The `Answering` state is set under the lock. A failed answer returns to `Waiting`. A login pruned while `Answering` (10 min) makes an enrollment no one gets: an edge that already existed. |
| SEC-063 | verified | Reads on within `MAX_REQUEST` and `REQUEST_TIMEOUT`. A header claiming a huge `total_length` waits for the timeout or the size check, both bounded. |
| SEC-056 | verified | 33 characters is 196 bits. Existing keys are kept on re-add. The OIDC state and nonce sibling is fixed. The 20-character temporary password is left, as stated. |
| SEC-062 | verified for the listed locks; registry left (agree) | `unwrap_or_else(PoisonError::into_inner)` costs nothing on the success path. Each listed lock's data survives an interrupted single-map update. In `PerClient` and mux `Group`, a panic between increment and slot creation would leak one count for that client key: bounded, and acceptable. Keeping the registry fail-closed is the right call. One note: `control/sessions.rs:242` `touch` (every ping) and `registry.rs:168` still `unwrap` the registry lock, so one panic there still stops every agent's pings and registrations. That is fail-closed, but it is a whole-server outage of the control plane. |

**Assertions in trust tests**: none changed. `git diff c1375c6..HEAD` on `tests/trust.rs` and `control/tests.rs` removes only
`#[ignore]` lines; the unit modules gained tests and lost `#[ignore]` lines only.

## Tests

| Test | Sound? | Note |
|---|---|---|
| `the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket` | yes | Control included; the 8 MiB assertion would fail without the limit. |
| `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says` | yes | |
| `a_hostile_server_cannot_choose_where_the_add_probe_connects` | partly | Uses `https://localhost:<port>`, which the host check now refuses. It doesn't try a hostname under the base domain with a foreign port, so it passes while the port remains free (SEC-049 above). |
| `the_probe_goes_only_to_the_tunnels_own_hostname` (new unit) | yes for the host | It asserts `:8443` is accepted, which is the open port half by design. |
| `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` | yes | It can't reach the lookup-to-subscribe window. |
| `one_visitor_cannot_hold_every_archive_download_of_an_agent` / `a_client_and_a_tunnel_each_get_a_share_of_the_downloads` | yes | |
| `an_upgrade_rolled_back_is_not_asked_for_again_at_once` | yes | Slow (84 s). |
| `each_failed_upgrade_doubles_the_wait_for_the_next` | yes | |
| `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket` | narrow | Passes because nothing has spent the slot since the bucket blocked (Eve's 11th failure is a remembered client). It does not test an attacker who keeps the slot spent. |
| `fresh_networks_in_a_blocked_bucket_share_one_attempt` | yes | It also demonstrates T06-R-1. |
| `a_few_addresses_cannot_use_up_the_servers_mail` | yes | It checks the invitation, not the links (see SEC-058). |
| `a_removed_provider_is_not_left_on_offer_when_the_settings_reload_fails` | yes | |
| `a_waiting_login_outlasts_clients_with_many_addresses` | narrow | 40 networks, not ≥1,000 (SEC-023 above). |
| `magicpipes_status_shows_no_terminal_controls_from_a_stored_agent_id` | yes | |
| `a_writable_terminal_cannot_read_the_agents_tokens_from_its_parent` | vacuous here | Returns on non-Linux; never run on Linux. |
| `a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind` | yes | It repeats `oidc_finish`'s steps; it can't drive the token exchange. |
| `a_login_approved_twice_at_once_makes_one_enrollment` | yes | |
| `a_request_split_anywhere_reads_as_the_whole_request` | yes | |
| `a_writable_terminals_key_has_at_least_192_bits` | yes | |
| `a_panic_under_the_client_limiters_lock_…`, `…device_logins_lock_…` | yes | `…registry_lock_…` stays ignored. |
| T06 mutation tests (`mutation_tests` modules) | sound, limited | Seeded and reproducible. None covers `gateway.rs` RPC dispatch end to end, `data/ports.rs` UDP datagrams, or `mux.rs` frame headers from a hostile peer (yamux's own parser). |

## Candidates

### T06-R-1 Spending a blocked bucket's one attempt as it opens keeps innocent clients locked out (SEC-057's remainder)

- **Severity**: Low.
- **Attacker and what they need**: T1 Eve. She needs the SEC-022/SEC-057 precondition, the client table kept full of blocked clients (about 333 failures/s, and invalid bearer tokens are cheap, `mgmt/api.rs:67`), plus, per bucket she targets, more than 16 addresses that bucket doesn't remember. One IPv4 /24 is one bucket with 256 digests. An IPv6 /32 covers all 4,096 buckets.
- **Path**: `mgmt/mod.rs:438` `Bucket::refuses`: blocked && (known || now < `next`). `:451` sets `next` = now + 30 s on any failure that was let through. A fresh address's failure is let through and then remembered, and Eve rotates more than 16 of them.
- **What she gets**: by failing once per bucket shortly after each `next` (blind, about one attempt per bucket per second, so about 4,100/s for every bucket), an honest client's attempt lands in the open gap about 1.7% of the time. Password, email-code and provider sign-in stay effectively refused, as before SEC-057, at roughly ten times the cost.
- **Breaks**: ISO-Q4; ASVS 2.4.1; CWE-400.
- **How to test**: unit test in `mgmt/mod.rs`. With `full_of_blocked_clients()` and a blocked bucket, repeat this cycle: a fresh address in the bucket fails as soon as `over_limit` turns false for it. Assert that an innocent address checked at a fixed offset after each cycle is refused every time. To avoid waiting 30 s per cycle, the test can set `next` directly or use a test spacing.

### T06-R-2 Connections still in their TLS handshake share one count, so the management host isn't counted apart

- **Severity**: Medium (one client with many addresses stops every tenant's way in and the management host).
- **Attacker and what they need**: T1 Eve with about 157 addresses or IPv6 /64s (one /56 has 256). She opens 64 connections each (`max_connections_per_client`) to the public HTTPS listener and never finishes the handshake, then reconnects every 10 s (`TLS_HANDSHAKE_TIMEOUT`), about 1,000 connections/s.
- **Path**: `listen.rs:278` `setting_up = Counts::new(&opts)` (10,000 permits, `config.rs:475`). `:283` `accept` waits on `setting_up.permits` before it knows the side. `:291` `admit` and `:292` `handshake` hold the permit for up to 5 s (PROXY) plus 10 s (TLS). Only after `:295` does a connection move to `tunnels` or `site_counts`. Wired for the management host on the public listener by `data/ingress.rs:60`.
- **What she gets**: `accept` stops taking connections, so every tunnel and the management host (and the agent gateway, where it is served on the management host) are unreachable for as long as she keeps it up. `the_site_and_the_tunnels_count_apart` (`listen.rs:604`) tests only established connections.
- **Breaks**: ISO-Q1 ("the management host's places are counted apart"), ISO-Q5; ASVS 15.2.2, 2.4.1; API4; CWE-400.
- **How to test**: unit test in `listen.rs` with `opts(1)` plus `max_connections = 4`, `proxy_protocol` and a trusted `127.0.0.1`. Open 4 connections, each sending a PROXY v1 header naming a different client and then nothing. A fifth connection to the site name (`m.t.test`) must still get its answer within 2 s. It will time out.

### T06-R-3 The DNS responder has one global rate, so one address can starve the CA's validation queries

- **Severity**: Medium (one unauthenticated client degrading every tenant: certificate issuance and renewal under the server's own DNS-01 responder).
- **Attacker and what they need**: T1 Eve from one address, with no need to receive answers (spoofed sources work). About 400 UDP queries, then at least 200/s.
- **Path**: `certs/dns.rs:42-43` (`RATE` 200/s, `BURST` 400, no per-source share). `:143` `allow` is the global bucket, checked for every UDP packet at `serve_udp` (`:323`) and every TCP query. TCP is also global: `:38` `MAX_TCP_CONNECTIONS` 32, taken at `:347` with no per-client limit, each held up to 8 queries × 2 reads × 10 s (`TCP_IDLE`).
- **What she gets**: the CA's resolvers get no answer, so DNS-01 orders fail. Sustained through the renewal window (about 20 KB/s), wildcard and base-domain certificates expire for every tenant. 32 idle TCP connections from one address also shut out TCP DNS.
- **Breaks**: ISO-Q1, ISO-Q5 (lead L31); ASVS 15.2.2, 2.4.1; API4; CWE-770.
- **How to test**: unit test in `certs/dns.rs`. From one UDP socket send 401 queries without reading. A query from a second socket must still be answered within 1 s (it won't be). For TCP: 32 idle connections from 127.0.0.1, then a 33rd connection's query must be answered.

### T06-R-4 Anyone who can write audit rows quickly erases the audit trail (newest 100,000 kept)

- **Severity**: Medium (a member destroys the evidence of what other people, or an intruder using their account, did).
- **Attacker and what they need**:
  - T2 Mallory with one enrolled machine. Registration churn is not rate-limited (TESTS.md L29: about 1.6 ms per register and unregister, so about 600 rows/s on one connection).
  - Alternatively, T1 Eve with many /64s through failed passwords (`control/users.rs:362`, one `login.failed` row each). Argon2 bounds her rate, and she needs about 10,000 /64s for 100,000 rows in 5 minutes.
- **Path**: `control/registry.rs:375` `tunnel.create`, `:518` `tunnel.remove`, `:280` `tunnel.change`, `:253` `tunnel.allow_kept`, each one row through `store/users.rs:632`. Hourly prune at `control/mod.rs:416` reaches `store/users.rs:656`, which deletes everything older than the newest `MAX_AUDIT_ROWS` (`:26`, 100,000).
- **What she gets**: about 50,000 register and unregister cycles (minutes), then the next hourly prune removes every earlier entry: admin actions, sign-ins, `tunnel.sign_in`, `ssh.connect`. Between prunes the table grows with no bound but time (millions of rows an hour, on disk).
- **Breaks**: ASVS 16.4.2 (tamper resistance), 16.4.3; ISO-Q3; CWE-779/CWE-400.
- **How to test**: server unit test with `MAX_AUDIT_ROWS` reachable, or a test-sized constant. Write one admin audit entry, run `MAX_AUDIT_ROWS` register and unregister calls for one agent, call `prune()`, and assert the admin entry is still there. It will be gone.
- **Proposal for the owner**: rows by machines and anonymous sources pruned within their own quota, a per-agent registration rate, or the audit log shipped out (16.4.3).

### T06-R-5 A member reaches about 12.8 GiB of server receive-window memory (EXC-22 times machines)

- **Severity**: Medium if it fills (one tenant degrading all); unconfirmed in practice.
- **Attacker and what they need**: T2 Mallory with the default `max_agents_per_user` (25, `config.rs:812`), `agents.max_connections` 4, her own public tunnel, and her own client that reads slowly.
- **Path**: `mux.rs:380` sets a 128 MiB receive window per connection. 25 × 4 × 128 MiB = 12.8 GiB (25.6 GiB at 8 connections).
- **What she gets**: the server's memory, if the windows fill: her agent sends as fast as the windows allow while her client reads nothing. README (`README.md:1538-1539`) and the example configuration state the 128 MiB per connection but not the per-member product.
- **Breaks**: ISO-Q3; ASVS 15.2.2; API4.
- **How to test**: `HostileAgent` with 4 connections and 224 streams to a client that never reads, measuring the server's RSS. Benchmark-sized: needs the owner's go-ahead.

## Unconfirmed

- **Agent RPCs run blocking SQLite and the registry mutex on async worker threads** (`gateway.rs:149` `control.register`, `:146` `touch` → `sessions.rs:242`). One agent can keep 4 × 256 RPCs in flight. If the control runtime's workers all block on the registry mutex, every other agent's pings and the management UI wait. To settle it: a `HostileAgent` RPC flood (4 connections × 256 Register/Unregister) while timing another agent's ping and a management page.
- **The public HTTPS listener's established-connection cap (10,000) has no per-tunnel share.** 157 addresses also hold every tunnel's place after the handshake, for `header_read_timeout` (30 s) per request. This is a global-cap question for the owner, not a confirmed path.
- **UDP port tunnels' per-source flows (L32)**: not read this turn.
- **The SEC-061 race inside `sso_session`**: `mark_email_verified` between the two checks. FIXES.md says a check now follows. I did not trace it.

## ASVS

ASVS 5.0.0 text fetched from the OWASP repository (v5.0.0 tag) for V2.4, V15 and V16.

| Requirement | Verdict | Evidence |
|---|---|---|
| 2.4.1 anti-automation (L2) | **not met** | Limiters exist for sign-in, mail, device logins and archives. Gaps: the DNS responder has one global rate (T06-R-3), the handshake stage is shared (T06-R-2), registration RPCs have no rate (T06-R-4, L29), and the overflow slot can be kept spent (T06-R-1). |
| 2.4.2 human timing (L3) | n/a | Level 3. |
| 15.1.3 resource-heavy functions documented (L2) | met, partly | ARCHITECTURE "Bounded resources" and the README list per-connection and per-client limits. The per-member product of EXC-22 (T06-R-5) and the DNS rate are not stated. |
| 15.2.2 defenses for resource-heavy functions (L2) | **not met** | T06-R-2, T06-R-3, T06-R-5; SEC-055 (EXC-18). |
| 15.2.3 no test code in production (L2) | met for this scope | `create_sso_user` and `link_identity` became `#[cfg(test)]`. The test release key is EXC-19 (T07). |
| 15.4.1–15.4.4 (L3) | n/a (L3), noted | 15.4.2: the SEC-059 and SEC-061 fixes make check and use atomic; SEC-048's `lookup` before `subscribe` is a small remainder. 15.4.3: lock order for settings is consistent. 15.4.4: T06 Unconfirmed (blocking work on async workers). |
| 16.1.1 logging inventory (L2) | not assessed | T07 (logging content). |
| 16.2.x | not assessed | T07. |
| 16.3.1 authentication attempts logged (L2) | met | `login.failed` and `session.login` audit rows (`control/users.rs:362`, `oidc.rs:153,167`, `totp.rs:217`). Refused-by-limiter attempts are logged only at debug or info level. |
| 16.3.3 anti-automation bypass logged (L2) | met, partly | Limiter refusals go to tracing at info or warn (mail, device). Connection refusals are at debug only (`listen.rs:311,382`), so a flood leaves no trace at the default level. |
| 16.4.1 log encoding (L2) | n/a this turn | T07. SEC-041's strings now escaped in the CLI. |
| 16.4.2 tamper resistance (L2) | **not met** | T06-R-4: rows can be pushed out by volume. |
| 16.4.3 logs to a separate system (L2) | not met (by design) | The audit log lives in the same SQLite file. For the owner (with T06-R-4). |
| 16.5.2 secure operation when external resources fail (L2) | met for what was tested | Mail, provider and settings reload failures (SEC-060). A stalled mail server or provider was not tested (TESTS.md "Could not test"). |
| 16.5.3 fail securely, never open (L2) | met | Registry poison fails closed. SEC-061 refuses. The device login returns to `Waiting` on error. |
| Top 10:2025 A06 insecure design (limits) | **not met** | T06-R-2, T06-R-3, T06-R-4. |
| Top 10:2025 A10 exceptional conditions | met, partly | SEC-062 recovery. The registry lock still turns one panic into a control-plane outage. Mutation tests found no panic. |
| API4:2023 unrestricted resource consumption | **not met** | T06-R-3, T06-R-4, T06-R-5. |
| Proactive Controls C3 (validate input and handle exceptions) | met for parsers in scope | Mutation tests in T06; SEC-063. |

## Exceptions checked

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-18 | Yes. `mux.rs:65-71`: 224 data streams per connection and 64 per client, so 4 addresses fill one connection and 14 fill all four of an agent's (896). Any visitor of a public tunnel with a slow application reaches it. Archives now have the same shape at 3 addresses per tunnel (SEC-052). | README "Connections to the server" (`README.md:1528-1532`) and the `agent_busy` error row (`:1455`) give 224 and 64. That a sibling tunnel is shut out is not said. | `trust` `an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held` (passes); `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` (ignored, SEC-055). |
| EXC-22 | Per connection yes: 256 × 256 KiB × 2 = 128 MiB (`mux.rs:380`), 512 MiB at 4 and 1 GiB at 8 (`proto.rs:111`). Per member it is that times `max_agents_per_user` (25 by default), about 12.8 GiB (T06-R-5). | README `:1538-1539` and `magicpipesd.example.toml` (`agents.max_connections` comment) give the per-connection figure only. | None: no test makes the server hold the memory (TESTS.md L28). |

## Not reviewed

- `data/ports.rs` UDP flows (L32), `control/sessions.rs` beyond `touch`, `data/pool.rs` beyond the SEC-062 diff, and `agent/kube.rs`, `cidr.rs`, `url.rs`, `names.rs`, `proxy_header.rs`, `forwarded.rs` beyond the mutation tests and `rewrite`.
- `agent/shell/` (LR-32, LR-34) and `agent/probe.rs` beyond SEC-049.
- Every lock left `.unwrap()` in the SEC-062 list: not traced for remote input that could panic under them.
- The full `trust` and e2e suites, clippy, `cargo deny`, the browser tests, and benchmarks (SEC-048 and SEC-052 remain needs-bench on Linux).
- SEC-053 and LR-35 on Linux, a second uid for SEC-051, and anything on Windows.
