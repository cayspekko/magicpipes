# T07 fixes

Fixer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` from `7e14be2` (the fix list). Not
pushed. One commit per finding (SEC-064 and SEC-069 share one: the same change fixes both). Each
test lost only its `#[ignore]` line, except the two this report argues are wrong, which stay
ignored. Before-fix failures are the auditor's reproduction on `b8199ab` (fix list header); I did not
re-run each one against the unfixed code.

| # | Finding | Outcome | Commit | Test |
|---|---|---|---|---|
| 1 | SEC-064 | fixed; data path: see Measurements | `9320450` | `listen.rs` `connections_that_never_finish_their_handshake_leave_the_site_its_places`; new `a_connection_that_has_asked_keeps_its_place` |
| 2 | SEC-069 | fixed (same change) | `9320450` | `listen.rs` `a_few_addresses_cannot_hold_every_established_connection` |
| 3 | SEC-065 | fixed | `3f2d528` | `certs/dns.rs` `one_sources_flood_of_udp_queries_leaves_a_resolver_its_answer`, `one_address_with_every_idle_tcp_connection_leaves_another_client_its_answer`; new `each_source_has_a_share_and_challenges_keep_a_reserve` |
| 4 | SEC-066 | fixed; **the trust test is wrong and stays ignored** (below) | `44eafab` | ignored: `control/tests.rs` `one_machines_registrations_cannot_push_an_administrators_entry_out_of_the_audit_log`; new `store::users` `the_audit_log_is_pruned_from_whoever_wrote_the_most` |
| 5 | SEC-049 (base domain) | fixed; the port stays the owner's | `16cebef`, `502a7ab` (clippy) | `trust` `a_hostile_server_cannot_make_an_ip_address_the_tunnels_hostname`; unit `the_probe_goes_only_to_the_tunnels_own_hostname` extended. `the_add_probe_connects_only_at_the_servers_own_port` stays ignored |
| 6 | SEC-067 | **not fixed** (argues an exception or an owner's decision, below) | none | stays ignored: `mgmt/mod.rs` `an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` |
| 7 | SEC-068 | fixed | `f458efa` | `control/email.rs` `an_account_with_no_link_this_hour_gets_one_after_thirty_addresses_used_the_share` |
| 8 | SEC-070 | fixed as the count and the record of the loss; **the test's "loses no entry" can't hold**, stays ignored (as the fix list foresaw) | `ca7f57e` | ignored: `data/ssh.rs` `a_burst_of_reports_while_the_control_threads_are_busy_loses_no_audit_entry`; new `reports_that_dont_fit_are_counted_and_the_count_written_down` |
| 9 | SEC-071 | fixed | `c2b19f4` | core `release.rs` `a_tenth_release_candidate_is_newer_than_the_ninth`; new `pre_releases_order_as_semver_says` |
| 10 | SEC-072 | fixed (webhooks, provider discovery and the GitHub check: one `send`) | `40bd2fc` | `control/notify.rs` `a_failed_webhook_does_not_tell_an_open_port_from_a_closed_one` |
| 11 | SEC-074 | fixed | `cf0d4bd` | new `listen.rs` `refusals_make_a_line_an_interval_with_their_count`, `control/users.rs` `names_lose_what_changes_how_a_line_reads` |
| 12 | SEC-076 | fixed (documentation; **no cluster here**: the manifests were not applied) | `e16e8cb` | none |
| 13 | SEC-048 (rest) | fixed by reading (no test can reach the window); data path | `c0a9c08` | none new; `trust` `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` still passes |
| 14 | SEC-073 | fixed (a warning; nothing refused); **page not looked at in a browser** | `4138471` | new `mail.rs` `mail_in_clear_to_another_host_is_said` |
| 15 | README (EXC-07) | done | `e875dd8` | none |

## SEC-064 and SEC-069

- **Cause**: `listen.rs` counted a connection that had said nothing (PROXY header, TLS handshake,
  or no request yet) like one being served, and `accept` waited for a free place before accepting,
  so silent connections from a few addresses held every place: in the handshake for the management
  host as well as the tunnels (SEC-064), and after it (SEC-069).
- **What changed** (`crates/magicpipes-server/src/listen.rs`): each count (`Counts`: the listener's,
  and on the public listener the setting-up, tunnels and management sides) keeps `Waiting`, an
  ordered map of the connections holding a place without having sent a request, each with a
  `CancellationToken`. `accept` now accepts first and takes a place with `try_acquire`; when none is
  free, the connection that has waited longest gives way (`make_room` cancels its token) and the
  newcomer waits for that place (or, if none is waiting, for any, as it did in the kernel's queue).
  `place` (a side of the public listener) does the same, waiting at most 1 s (`MAKING_ROOM`). The
  task's PROXY header and handshake are raced against the token (`gave_way_or`); `serve_conn` closes
  a connection that gave way before its first request, and lets a request that began at that moment
  finish (`graceful_shutdown`). `FirstRequest` leaves `Waiting` on the first request (one lock per
  connection). The map holds at most one entry per place. No documented number changed.
- **What an attacker can still do**: (1) a connection that has sent one request is never asked to
  give way, so holding places now takes a real request on each, then keeping it alive (bounded by
  `header_read_timeout` between requests, as hyper applies it, and `max_connections_per_client`);
  (2) with the places full of silent connections, a newcomer pushes out the oldest silent one,
  which may be an honest client in the middle of its handshake if the attacker opens
  `max_connections` (10,000) new connections within that client's handshake time; (3) when every
  place is serving a request, newcomers wait, as before.
- **Siblings checked**: every listener built on `listen::serve` / `serve_with_site` gets it (public
  HTTPS with and without the management host, public HTTP, management). The SSH gateway and raw
  ports have their own accept loops (`data/ssh.rs`, `data/ports.rs`) with per-client shares and
  handshake limits; not changed (a raw port has no "first request" to wait for).
- **Docs**: ARCHITECTURE.md "Bounded resources".

## SEC-065

- **Cause**: `certs/dns.rs` had one token bucket for every source and no share of the 32 TCP
  connections per source.
- **What changed**: the total stays 200 answers a second, burst 400. A query for a name with a live
  challenge needs one token of the total; any other query needs one of its source's share (IPv6 by
  /64, `client_key`; an eighth: 25 a second, burst 50) and leaves the last quarter of the burst
  (`RESERVED`, 100) to challenge queries. Sources are kept in a table of at most 4,096; when it is
  full, sources whose share has refilled are forgotten, and if none has, a new source gets only
  challenge answers (fails closed for the rest). TCP: a semaphore became `Connections`, at most 32,
  at most 8 per source; a newcomer whose source holds 8 pushes out that source's oldest, otherwise
  when all 32 are taken the oldest of all gives way. The test's flood and resolver share 127.0.0.1
  on macOS (no 127.0.0.2), so the reserve, not the share, is what passes the UDP test there.
- **What remains**: a flood of queries for the live challenge name itself, from forged sources, can
  still use the whole rate (the names are public); a source with 8 idle TCP connections and 4 such
  sources still push out others' oldest.
- **Docs**: ARCHITECTURE.md (the DNS responder), README ("Answers are rate-limited, with a share per
  source").

## SEC-066

- **Cause**: `store/users.rs` `prune` kept the newest 100,000 rows whoever wrote them.
- **What changed**: `prune_audit`: count rows per `actor`, compute the largest equal share `s` that
  brings the log within 100,000 when each actor keeps `min(count, s)` (`audit_share`, water-filling),
  and delete each actor's rows beyond its newest `s` (one `ROW_NUMBER() OVER (PARTITION BY actor)`
  delete). No schema change, no new limit. Anonymous failed sign-ins are one actor, so T1's
  addresses don't multiply it. Cost: one grouped scan an hour, and the windowed delete only when the
  log is over the limit; it runs on the control threads under the store's lock.
- **Why the trust test stays ignored (test is wrong)**: after `prune()` it asserts both
  `left.iter().all(|a| a.action.starts_with("tunnel."))` ("only the machine's rows are left",
  `control/tests.rs:1641`) and that the administrator's `user.create` is kept (`:1642`). Those can't
  both hold: the first describes the bug. With that one line removed, the test passes on this
  commit (I ran it, then restored the file). The auditor and test author should drop or invert
  line 1641.
- **Proposal for the owner**: a rate for one machine's registrations (lead L29) would bound how fast
  the table grows between prunes (about 600 rows a second now). Not built: a new documented limit.
- **Docs**: ARCHITECTURE.md (the audit log).

## SEC-049 (base domain)

- **Cause**: `login` accepted any base domain of letters, digits and dots (`0.0.1`), and the probe
  check (`agent/ops.rs` `foreign_address`) accepted any one label under it, so `127.0.0.1` was a
  tunnel's own name under `0.0.1`.
- **What changed**: `agent::a_domain_name` (in `agent/ops.rs`): a name whose last label is all
  digits or `0x` hex, or that parses as an IP address, is never a domain name. `login`/enrollment
  refuses such a base domain (`protocol`, nothing saved), and `foreign_address` refuses such a
  hostname even with a base domain already saved (a hand-edited or older `config.json`).
- **What remains (owner)**: the probe's port (`the_add_probe_connects_only_at_the_servers_own_port`,
  still ignored): the additive wire change T06 proposed.
- **Siblings checked**: the TCP probe's host (`ports.public_host`) is the server's setting and can't
  be checked without the same wire change.

## SEC-067: not fixed

The test requires that, in a blocked overflow bucket, Eve's arbitrary fresh network failing at every
opening is let through (`!l.reject(eve)`) and an innocent client 10 s later is also let through some
of the time. So in some periods two fresh clients must get the shared attempt. Every way I found to
allow that either raises what Eve gets too, or rests on something Eve can probe for free:

- A second attempt by keyed draw (`hash(key, client, period)`): a refused try costs Eve nothing but
  one of her networks, so she finds a drawn network within a few tries and spends both.
- Random opening times: refused tries are free, so she polls and spends it as it opens.
- Never refusing a correct password: means hashing every fresh client's password, which is the
  shared resource (`HASH_CONCURRENCY`) the bucket exists to protect; Eve's fresh networks then queue
  ahead of honest sign-ins.
- A larger allowance per bucket: changes the documented rate (10 failures per 5 minutes per bucket).

The one thing the innocent client has that Eve doesn't is its password, and that can be told only by
hashing. A per-account share of the bucket's attempt would make Eve name the victim's address (she
often can), and changes `over_limit`'s signature, which the test calls. **Proposal**: the auditor
proposes an exception with today's edges (while the table stays full of blocked clients, 100,000
failures per 5 minutes, a client in a targeted bucket gets in about one try in sixty; tokens,
sessions and other buckets unaffected), or the owner decides on the per-account share.

## SEC-068

- **Cause**: `control/email.rs`: the links' share (300 an hour) was first-come, and a link's
  allowance was spent even when the server's total then refused the message.
- **What changed**: an account that has had no link this hour (`first_link`, 1 an hour per account)
  may use a reserve of its own (`first_links`, 100 an hour) once the 300 are gone; the share is
  always taken first. Both allowances are given back (`Allowance::give_back`) when the message never
  reaches the mail server (the server's total refused it, or the code couldn't be stored). A message
  the mail server refused counts as sent. Total for links: at most 400 of the server's 500, so
  invitations, confirmations and alerts keep 100 (SEC-058's test still passes).
- **What remains**: someone who knows more than 100 verified accounts' addresses and has 40 more
  addresses (10 requests each) can use the reserve too.
- **Docs**: ARCHITECTURE.md "Bounded resources".

## SEC-070

- **Cause**: every producer dropped a report with `let _ = try_send(...)`, silently.
- **What changed**: `DataPlane::report` (all nine producers in `data/ssh.rs`, `terminal.rs`,
  `desktop.rs`, `connect.rs`): `try_send`, and on failure one relaxed atomic increment. The control
  plane's report task reads and resets the count every 10 s (`DROPPED_EVERY`) and, if any were
  dropped, writes a `warn` line and an audit entry `audit.dropped` ("N connection reports not
  recorded", actor `anonymous`). The data plane still never waits. A dropped `HostKey` is sent again
  at the machine's next terminal or desktop (it is sent while the route has no key kept), and a
  `KeyRefused` again at the next refused attempt.
- **Why the trust test stays ignored**: it sends 300 reports straight into the 256-place channel
  (`f.data.ssh_reports.try_send`, so not through `report`) with the consumer stopped and asserts all
  300 are written. That can only hold with a queue larger than the burst or a data plane that waits;
  as the fix list says, the assertion is the auditor's to change with the test author (T09). The new
  test shows the count reaching the audit log.

## SEC-071

- **Cause**: `release.rs` compared pre-release text with `str::cmp`.
- **What changed**: `pre_release_cmp`: SemVer 11.4 (dot by dot, numeric identifiers as numbers of
  any length, numbers below words, a prefix below the longer list), then the text as a tie-break so
  the order stays total and agrees with `Eq`.
- **Old agents**: an agent built before this compares as text: on `-rc.9` it isn't offered `-rc.10`
  (it stays until the release, or a manual upgrade), and on `-rc.10` or later it takes a signed
  `-rc.9` from a release source that offers one as newer. Only pre-release builds are affected; the
  default `latest` source skips pre-releases.

## SEC-072

- **Cause**: `oidc::send` named the stage that failed (`connecting to …`, `TLS with …`), and that
  text reached the administrator.
- **What changed**: everything before an HTTP answer (connect, TLS, the HTTP handshake and request)
  now fails with one text, "`<host:port>` didn't answer with HTTPS (the server's log says why)"; the
  detail goes to the log at `info`. An error after an answer (reading a too-long body, `Answered`)
  keeps its text, which `an_answer_is_read_up_to_its_limit_and_no_further` relies on.
- **Siblings**: provider discovery (`oidc::discover`, shown on the Settings page) and the GitHub
  check share `send`, so they changed too. The release source client (`core/upgrade.rs`) isn't an
  administrator's address shown back; not changed.
- **What remains**: timing (a filtered port takes the 10 s timeout); refusing private addresses for
  HTTPS is the owner's.

## SEC-074

- **Cause**: `warn!` once per refused connection on raw ports and the SSH gateway.
- **What changed**: `listen::Refusals` (lock-free: two atomics) gives a line at most every 10 s with
  the count since the last (`refused = N`, `last = <peer>`): raw ports (`data/ports.rs`), the SSH
  gateway (`data/ssh.rs`), and a sibling, invalid agent credentials (`gateway.rs`, which logged a
  `warn` per attempt from anyone). Mail server replies in `warn` lines are logged with
  `escape_debug` (`control/email.rs` twice, `control/notify.rs`). Names (`clean_name`, used for
  agent and user names, and the enrollment name) now also drop direction marks and overrides
  (U+200E/F, U+061C, U+202A-E, U+2066-9) and U+2028/2029.
- **Siblings checked**: `listen.rs` and the data plane's other refusals are at `debug`; the
  browser terminal's and desktop's changed-key `warn` lines need an authenticated user and a changed
  key each.

## SEC-048 (rest)

- **What changed** (`data/proxy.rs`): for a private tunnel, after subscribing to publishes the route
  is looked up again (and its network allow-list checked again) and that route is the one admitted.
  `publish` stores the table before bumping the generation, so a publish after the first lookup is
  either in the second lookup or counted as unseen by the receiver. Public tunnels pay nothing; a
  private one pays one more lookup. If the second lookup finds the tunnel gone, outside the network
  allow-list, or now public, it answers as for that.
- **Test**: none can reach the window (no `.await` in it); `trust`
  `a_revocation_while_a_private_tunnels_answer_is_on_its_way_ends_it` still passes.

## SEC-073

- `SmtpConfig::in_clear_elsewhere` (`tls = "none"` and a host that isn't `localhost`, `*.localhost`
  or a loopback address). `Mailer::new` (start-up, reload, saving on the Settings page) logs a `warn`;
  the Settings page's Email section says "Not encrypted" (the `status warn` class already in use),
  and the form's note says links can be read on the way. Nothing is refused. README and
  `magicpipesd.example.toml` say so. The page was **not looked at in a browser** (UI rules ask for
  it); the change is one sentence in an existing class.

## SEC-076

`docs/KUBERNETES.md`: the gateway pod gets `seccompProfile: RuntimeDefault` and
`automountServiceAccountToken: false` (Ingress mode turns it back on, said there); the sidecar
container gets resources and a full `securityContext`; a NetworkPolicy example for the gateway pod
(egress to the server, DNS and labelled apps; the API server too in Ingress mode); the namespaced
Role is recommended first. `docker-compose.yml`: commented `mem_limit` and `pids_limit` (commented
so the live deployment that uses this file doesn't change on pull). **No cluster was available**:
none of the manifests was applied; the YAML was not validated by a tool.

## README (EXC-07)

"Names in public logs" under TLS modes: per-name ACME certificates publish every tunnel's hostname,
private ones too, in Certificate Transparency logs; a wildcard for `*.<base_domain>` (DNS-01, your
own, or a private authority) avoids it.

## Proposals for the owner

- SEC-067: an exception with today's edges, or a per-account share of the bucket's attempt (above).
- SEC-066: a rate for one machine's registrations (lead L29).
- SEC-049: the probe's port in the enrollment answer or the handshake (from T06, unchanged).
- SEC-072: refusing private and loopback addresses for HTTPS webhooks and providers.
- SEC-065: nothing further without answering challenge queries from a known resolver list, which
  the CAs don't publish.

## Measurements

`scripts/bench/compare.sh t07base t07new` (traffic suite, 3 alternating rounds, release builds,
macOS only): base `7e14be2`, new = every data-path change of this turn (SEC-064/069, -065's file is
not on the traffic path, -070, -074, -048). Raw: `target/bench/results/traffic-20261122-073255`.

| test | base | new | change |
|---|---|---|---|
| small_c16 (req/s) | 50,235 ±1% | 50,150 ±1% | -0% (overlap) |
| small_c400 (req/s) | 53,910 ±0% | 54,260 ±0% | +1% |
| **new_connections_c16 (req/s)** | 14,862 ±1% | 14,314 ±3% | **-4% worse** |
| 64k_c16 (MB/s) | 1,562 ±0% | 1,548 ±2% | -1% (overlap) |
| small_during_downloads (ms median) | 1.23 ±79% | 2.51 ±110% | +104% (overlap, too noisy to read) |
| small_file_c16 (req/s) | 24,303 ±0% | 24,112 ±1% | -1% (overlap) |
| management_c8 (req/s) | 101,887 ±7% | 103,294 ±4% | +1% (overlap) |
| memory_server_after_all_of_it (MB) | 91.8 ±13% | 101.7 ±21% | +11% (overlap) |
| memory_agent_after_all_of_it (MB) | 41.7 ±3% | 42.9 ±1% | +3% (overlap) |

The rest overlapped within noise. What got worse: **new connections, -4%**, the accept path SEC-064's
fix touches (a `Waiting` insert and a `CancellationToken` per connection, and its removal at the
first request). Not re-run to rule out noise (its spread is ±3%). Server memory after load
overlaps (±21%). **needs-bench**: not run on static Linux (musl), not with `one-port` (copies
`t07base-1p` and `t07new-1p` are built in `target/bench/`), not over a shaped link.

## Not run

- `scripts/bench` on static Linux, the `one-port` and `wan` suites (above).
- The ignored browser tests: nothing in sign-in, cookies, redirects or CSPs changed.
- The Settings page change (SEC-073) was not looked at in a browser.
- No Kubernetes cluster (SEC-076).
- Windows: nothing Windows-only changed.

## Gates

On `502a7ab` (macOS): `cargo clippy --locked --workspace --all-targets -- -D warnings` clean;
`cargo deny check` ok; `cargo test --locked --workspace`: every binary passed (cli unit 66, e2e 86 +
8 ignored, trust 93 + 11 ignored, core 50, server 311 + 4 ignored, bench 1 + 2). The test run
started before the clippy fix-up `502a7ab` (a test-only change), after which the cli unit tests were
run again (66 passed). Server ignored: SEC-066's and SEC-070's tests (argued above), SEC-067's,
and the owner's SEC-062.
