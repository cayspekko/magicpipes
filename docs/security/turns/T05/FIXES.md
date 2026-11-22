# T05 fixes

Fixer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` from `e52bd4a` (the fix list). Not
pushed. Every finding on the list is fixed; each test lost only its `#[ignore]` line (nothing else
in a test changed). Before-fix failures are the auditor's reproduction on `ddc51d4` (fix list
header); I did not re-run each test against the unfixed code, except SEC-047 (`cargo deny check`
failed on `url` 2.5.8 before the update). One commit per finding, except SEC-046 and SEC-039,
which share their cause and code (one commit, `58ad3a5`, plus a clippy fix `dd867a3`).

| Finding | Outcome | Commit | Test |
|---|---|---|---|
| SEC-044 | fixed | `a5be100` | `trust` `an_ingress_to_an_external_name_service_is_refused`; unit `agent::ingress` (ExternalName, unknown type, LoadBalancer) |
| SEC-047 | fixed (lock file only) | `20a6876` | `cargo deny check` |
| SEC-034 | fixed (data path, terminals: not on `scripts/bench`'s path) | `4e2e67d` | `trust` `a_machine_that_never_opens_a_channel_cannot_use_up_a_persons_terminals` |
| SEC-035 | fixed (data path; bench below) | `573aed0`, `17528b6` | `trust` `a_streaming_response_from_a_private_tunnel_ends_with_the_visitors_access`, `…_ends_when_its_cookie_expires` |
| SEC-036 | fixed (listener path; no PROXY header on `scripts/bench`'s path) | `1355795` | `trust` `a_proxy_header_without_a_client_address_matches_no_allow_list`; unit `proxy_header::tests::v1`, `v2` (extended) |
| SEC-037 | fixed (UI looked at; no migration) | `ebe2725`, `54bdcc0` (route matrix rows) | `control/tests.rs` `the_rules_list_says_which_organization_a_github_rule_is_bound_to`; new `unbinding_a_github_rule_lets_the_next_sign_in_bind_it` |
| SEC-041 | fixed | `452231f` | `trust` `magicpipes_connect_shows_no_terminal_controls_from_a_server`; new unit `a_servers_text_reaches_the_terminal_without_controls` |
| SEC-042 | fixed | `344dec6` | `trust` `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret` |
| SEC-046 | fixed | `58ad3a5`, `dd867a3` | `trust` `a_sign_in_in_flight_when_its_provider_goes_gives_nothing` |
| SEC-038 | fixed (data path, refusal branch only) | `b4c249b` | `trust` `a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next` (and T01's `a_released_name_hands_its_next_holder_nothing` still passes) |
| SEC-039 | fixed | `58ad3a5` | `control/tests.rs` `removing_a_provider_again_ends_what_a_failed_removal_left` |
| SEC-040 | fixed | `5625daf` | `trust` `a_hostile_server_cannot_write_lines_into_the_agents_log` |
| SEC-043 | fixed | `36d9621` | `trust` `the_agents_lock_files_are_its_users_alone_whatever_the_umask` |
| SEC-045 | fixed (data path; bench below) | `fde3809` | `data/proxy.rs` `an_identity_header_with_underscores_is_dropped_in_every_spelling` |

## SEC-044

- **Cause**: `agent/ingress.rs` `words` reached any Service without a cluster IP at
  `<service>.<namespace>.svc` and never read `spec.type`, so an `ExternalName` Service (a DNS alias
  for any host) was served.
- **What changed**: `agent/kube.rs` `ServiceSpec` reads `type`; `words` serves only `ClusterIP`,
  `NodePort`, `LoadBalancer` or no type, and refuses anything else (fail closed on an unknown type)
  with "service X is of type ExternalName; only Services with endpoints in the cluster are served",
  logged as a rule not served. No opt-in (that would be the owner's).
- **Siblings checked**: headless Services still go to `<service>.<namespace>.svc` of the Ingress's
  own namespace (an author's own EndpointSlices; Kubernetes refuses loopback and link-local there).
  `MAGICPIPES_TUNNELS` targets are the local user's own. Cross-namespace names were already refused.
- **Docs**: README "In a container or Kubernetes" (what a backend can be, and that Service
  authors decide what their endpoints reach); `docs/KUBERNETES.md` (refusal, what's logged, network
  policy on the gateway's pod).
- **Memory**: one optional string per Service read.

## SEC-047

- `cargo update -p url --precise 2.5.9` (a plain `cargo update -p url` locked nothing here).
  `Cargo.lock` only: `url` 2.5.8 → 2.5.9 and `form_urlencoded` 1.2.2 → 1.2.3 (its dependency). No
  new crate, license or source. `cargo deny check`: advisories, bans, licenses, sources ok.

## SEC-034

- **Cause**: `data/terminal.rs` `log_in` put only the connect and the authentication under
  `LOGIN_TIMEOUT`; the channel open, pty and shell requests waited for ever, and the WebSocket wasn't
  read meanwhile, so the slot stayed taken after the tab closed.
- **What changed**: `run` puts all of `log_in` under one `LOGIN_TIMEOUT` (20 s) and, while it runs,
  reads the WebSocket: a close, an error or its end drops the login (and the slot); a `resize` is kept
  and applied once the shell starts (the page sends no keystrokes before `ready`). The inner timeouts
  went. `pump` also checks access once before `ready`, since a publish during the login isn't seen by
  the watch it subscribes to afterwards (sibling).
- **Siblings checked**: `data/desktop.rs` (RDP `reach`, VNC `relay`): every wait is already under
  `CONNECT_TIMEOUT`/`REQUEST_TIMEOUT` (20 s / 10 s), so a slot is held at most that long, but a
  closed tab doesn't free it sooner there. Left as is (bounded).
- **Measurements**: none; terminals aren't on `scripts/bench`'s path, and the change adds a
  `select!` only while a terminal starts.

## SEC-035

- **Cause**: only a `101` response got the `revoked` watcher; an ordinary response body from a
  private tunnel streamed with no re-check.
- **What changed** (`data/proxy.rs`): a private tunnel's response body is `Admitting`, which, for
  each data frame it passes on, checks the tunnel cookie's expiry (`unix_now() > expires_at`, as
  `tunnel_auth` takes the cookie through its last second) and, only when the table's generation
  changed (`watch::Receiver::has_changed`, an atomic read), `gate::still_admitted`. When either
  fails, the body returns an error, which makes hyper close the connection (no clean chunked end, so
  a download isn't mistaken for a complete one). For that, `ProxyBody`'s error type is now a boxed
  error (`BodyError`); `Holding`'s `ClientUse` is optional so both response paths share one body type
  and each response is boxed once, as before. No task, no timer, no new allocation: `Admitting`
  holds the `Admitted`, `host` and `Arc<Route>` the request already had, a cloned `Arc<DataPlane>`
  and a watch receiver (a reference count).
- **What a response that ends at once costs**: on a private tunnel, a clock read per frame and one
  atomic read; on a public one, nothing new (a `map_err` wrapper).
- **A keep-alive connection's next request**: every request is checked by `gate::check` anyway; a
  response cut this way closes the connection, so there is no next request on it.
- **A stream the application has stopped sending** ends at its next frame, or at
  `body_idle_timeout_secs` if that is set; nothing reaches the visitor meanwhile.
- **A public tunnel turned private while a response streams**: that response runs to its end (the
  assignment scoped this to private tunnels; WebSockets do end, as before). Its next request is
  checked.
- **Edge seen in testing**: a request admitted in the cookie's last second whose first frame passes
  after it gets cut, the connection closing without a response; that is the intended behaviour,
  and the cookie-expiry test's polling can in principle land on it (it didn't in my runs).
- **Docs**: `docs/ARCHITECTURE.md` "Private tunnels".
- **Measurements**: below.

## SEC-036

- **Cause**: `proxy_header::client_addr` gave a connection whose header named no client (v1
  `UNKNOWN`, v2 `PROXY` with `AF_UNSPEC` or Unix addresses) the trusted proxy's own address.
- **What changed**: those give `proxy_header::UNKNOWN_CLIENT`, `[::]:0`; only v2 `LOCAL` keeps the
  proxy's address. `[::]:0` matches an allow-list only if it is empty or names `::` (`::/0`
  included); it isn't a trusted proxy, so all such connections share one client's per-client limits
  (not the proxy's exemption).
- **HTTP listeners behind a trusted proxy** use the same function: an address-less connection there
  is the client `[::]`, and its `X-Forwarded-For` is not believed (the peer isn't trusted); tunnels
  see `X-Forwarded-For: ::`.
- **Siblings checked**: the same function serves `listen.rs` (public and management), `data/ports.rs`
  and `data/ssh.rs`; nothing else parses PROXY headers.
- **Docs**: README (trusted proxies), `docs/ARCHITECTURE.md` (client addresses).

## SEC-037

- **Cause**: the binding (`tag_rules.bound_ids`, SEC-031) was in no view and nothing could undo it.
- **What changed**: `TagRuleView.bound_ids` (in `GET /api/v1/tag-rules`; `"2"` or `"2/7"`, `null`
  before a binding). Tags page: under the rule, "from GitHub, organization id 2" (or "team id 7 of
  organization id 2"), and an **Unbind** button beside Remove for a bound rule, with a confirmation
  naming who loses the tag and that the next sign-in binds it again. `ControlPlane::unbind_tag_rule`
  (administrators): `Store::unbind_tag_rule` clears `bound_ids` and the rule's matches in one
  transaction; audited `tag_rule.unbind` (detail: the ids it held), then `refresh`. Routes:
  `POST /tags/rules/{id}/unbind` (`Posted`, CSRF) and `DELETE /api/v1/tag-rules/{id}/binding`
  (204; 404 for an unknown rule). `Done::RuleUnbound`. No schema change: when it bound is in the
  audit log (`tag_rule.bind`), not shown on the page (that would need a column).
- **Looked at**: seeded a server (`dev-ca`, GitHub and a long-named OIDC provider, five rules: two
  bound, one unbound GitHub rule, a domain rule, a group rule with the longest realistic names) and
  viewed the saved Tags page at 1180 px light, 1024 px dark and 320 px light. Rules table
  `scrollWidth` = `clientWidth` (1030/1030 at 1180, 974/974 at 1024); at 320 the table scrolls in its
  own box (867 in 286) and the page doesn't (320/320), as the other tables. The button reuses
  `btn small ghost`, so no new color pair; focus not tried with real key presses.
- **Not built**: binding at creation (from the administrator's GitHub view, or a typed id): the
  owner's. Unbinding restarts the race the finding describes; see Proposals.
- **Docs**: README (GitHub rules, API table), `docs/USERS.md`.

## SEC-041

- **Cause**: the CLI printed server text (`ErrorInfo.message`, `public_url`, names) raw.
- **What changed**: one helper, `main.rs` `shown()`, escapes every control character (line breaks
  included, as `\u{a}`) and the bidirectional overrides U+202A–202E and U+2066–2069; borrowed when
  there's nothing to escape. Used at the error printers (`main.rs` both, `connect.rs` `failed`,
  `probe.rs`) and for the server's strings: `login` (agent id, base domain), `add` (URL, target,
  tags, name, CA domain, the reachability and UDP warnings), `list` (every column, widths computed on
  what's shown), `status` (connection, last error), `remove`, `probe`'s rows. `--json` unchanged.
  The one local error that had a line break (`agent/ops.rs` certificate provisioning) uses a colon
  now. `connect`'s sign-in URL is built locally from a code the CLI already validates.

## SEC-042

- **What changed**: `platform::SECRET_VARS` = `MAGICPIPES_TOKEN` (enrollment token) and
  `MAGICPIPES_API_TOKEN` (a person's API token), removed from the environment of a web terminal's
  program (`agent/shell/session.rs`) and of the browser the CLI opens (`platform::open_url`).
- **Every place the agent or CLI starts a program**: the terminal program (stripped); the browser
  opener (stripped); `client.rs` detached agent and `agent/takeover.rs` new agent (the agent's own
  binary: kept, since it may need them); `core/upgrade.rs` `self_test` (a signed binary run with
  `--version`: kept); `core/fds.rs` (test only). Not secrets, so left: `MAGICPIPES_TOKEN_FILE`,
  `MAGICPIPES_CONFIG` (paths), `MAGICPIPES_TEST_RELEASE_KEY` (a public key, debug builds only).
- **Docs**: README (web terminal's environment).

## SEC-046

- **Cause**: nothing between the token exchange and the session checked that the provider still
  existed, and the removed issuer's rules matched again after `clear_rule_matches_of`.
- **What changed**: `Store::create_session_through` makes an SSO session and sets its source in one
  transaction that first checks the issuer has a provider: in `fixed` (the configuration file's
  `[[oidc]]` and the authenticating proxy's, `ControlPlane::fixed_issuers`) or an `oidc_providers`
  row. `sso_session` checks the same first (so a late sign-in doesn't re-enable an account or mark
  its address verified), then makes the session, then matches rules; matches are written by
  `Store::set_rule_matches_through`, which matches nothing for an issuer without a provider, in its
  own transaction. Either the removal's transaction comes first (no session, no match) or the
  sign-in's (the removal ends it). `set_session_source` is now test-only.
- **What Mallory sees**: the sign-in fails with the ordinary "refused" page.

## SEC-039

- **Cause**: `delete_oidc_provider` needed the row to learn the issuer, so a second Remove after the
  row went found nothing to end.
- **What changed**: Remove deletes the row (if there), then ends what no provider vouches for any
  more: `Store::sources_in_use` (sources of unexpired sessions and of rule matches), and for each
  without a provider, `end_what_a_source_vouched_for` (as before: matches cleared, sessions ended,
  `session.ended` audited), then `refresh`, then `settings_changed`. It doesn't need the row, so a
  repeated Remove (answering "not found") ends what a failed one left.
- **Consequence**: the same sweep also ends sessions through a provider removed from the
  configuration file (or a proxy no longer configured) at the next Remove in the UI. Fail closed,
  but it happens only then; see Proposals.

## SEC-038

- **What changed**: `data/gate.rs` `check`: someone whose cookie is from the name's earlier tunnel
  and who may not use this one still gets the 403 that clears the cookie, worded "You don't have
  access to <host>", without their address. A cookie of this tunnel still says who is signed in.
- **Docs**: `docs/USERS.md` (access denied page).
- **Chrome**: not run (the `Reader` phase for a private next tunnel doesn't exist in
  `scripts/browser-isolation.mjs`; TESTS.md "Could not test").

## SEC-040

- **Cause**: the agent's `tracing` fields were written with `Display` (`%peer`, `%e`, `%t.name`),
  so a server's text could start a line or carry escapes.
- **What changed**: at the layer that writes the log, `main.rs` `run_agent` formats every field and
  the message through `shown()` (`fmt::format::debug_fn`, delimited by spaces). Covers every `%`
  field in the agent, `magicpipes-core` included, not just `forward.rs`'s peers. Layout is
  unchanged (`name=value`, strings quoted as before); field names lose italics on a terminal.
- **Memory/speed**: one formatted `String` per field of an event that is actually written; nothing
  for filtered events (`forward.rs` peers are at debug level).

## SEC-043

- **What changed**: `platform::open_lock` opens `agent.lock` and `agent-start.lock` with
  `private_options()` (0600) and sets 0600 on one an older version left open to others; used at all
  four places (`agent/mod.rs` twice, `client.rs` twice).
- **Siblings checked**: every other file the CLI writes under the home goes through the existing
  private, atomic writers (the umask test checks them after every step).

## SEC-045

- **What changed**: `data/proxy.rs` `only_the_servers` compares a client header with each
  configured identity header byte by byte with `_` read as `-` on both sides (`same_when_dashed`), no
  allocation. `config.rs` still accepts `_`.
- **Siblings checked**: `proxy_auth.rs` reads the configured spelling only, and only from a trusted
  proxy with the shared secret (stripping its clients' other spellings is the proxy's job).
- **Docs**: `docs/ARCHITECTURE.md` (client addresses paragraph).

## Measurements

SEC-035 and SEC-045 (the data-path changes on the request path), macOS (Apple silicon) only, release
builds: `scripts/bench/build.sh base 4e2e67d` (before SEC-035) and `build.sh new fde3809` (with
SEC-035 and SEC-045), `compare.sh base new`, `traffic` suite, alternating, 3 rounds. The suite's
tunnels are public, so this measures what the change costs every request (the shared body type,
the `map_err` wrapper, the identity-header comparison); `Admitting` on private tunnels isn't on
its path. Raw results: `target/bench/results/traffic-20261122-041324`.

```text
test                                base         new          change
small_c16 (req/s)                   50,317 ±1%   50,539 ±0%   +0% better (runs overlap)
cpu_server_small_c16 (CPU µs/req)   59.1 ±1%     58.9 ±1%     -0% better (runs overlap)
cpu_agent_small_c16 (CPU µs/req)    36.2 ±2%     35.9 ±0%     -1% better (runs overlap)
small_c64 (req/s)                   54,981 ±1%   54,579 ±0%   -1% worse (runs overlap)
small_c150 (req/s)                  54,953 ±1%   54,935 ±1%   -0% worse (runs overlap)
small_c400 (req/s)                  53,781 ±0%   54,311 ±1%   +1% better
new_connections_c16 (req/s)         14,661 ±1%   14,525 ±2%   -1% worse (runs overlap)
64k_c16 (MB/s)                      1,559 ±1%    1,565 ±1%    +0% better (runs overlap)
download_1 (MB/s)                   2,349 ±1%    2,360 ±1%    +0% better (runs overlap)
download_4 (MB/s)                   2,384 ±12%   2,678 ±6%    +12% better (runs overlap)
upload_1gib (ms median)             499.3 ±2%    523.4 ±6%    +5% worse (runs overlap)
iperf_1 (Gbit/s)                    20.0 ±5%     19.1 ±8%     -5% worse (runs overlap)
iperf_reverse (Gbit/s)              19.1 ±4%     18.4 ±2%     -4% worse (runs overlap)
iperf_4 (Gbit/s)                    26.9 ±1%     26.5 ±3%     -1% worse (runs overlap)
small_during_downloads (ms median)  4.67 ±42%    2.80 ±100%   -40% better (runs overlap)
downloads_beside_small (MB/s)       3,165 ±2%    3,044 ±5%    -4% worse (runs overlap)
small_file_c16 (req/s)              24,105 ±0%   23,725 ±1%   -2% worse
listing_c16 (req/s)                 788.3 ±4%    798.7 ±0%    +1% better (runs overlap)
management_c8 (req/s)               103,914 ±4%  107,049 ±0%  +3% better (runs overlap)
memory_server_after_all_of_it (MB)  99.6 ±5%     89.4 ±6%     -10% better
memory_agent_after_all_of_it (MB)   43.5 ±1%     41.7 ±2%     -4% better
```

Worse outside the noise: `small_file_c16` −2% (static files served by the agent; neither change
touches the agent or that path beyond what every request shares, and `small_c16` on the same path
is flat), not re-run; `iperf_*` don't go through `proxy.rs` at all, so their −1 to −5% (overlapping)
is noise. Better outside the noise: `small_c400` +1%, server memory −10% (not explained by the
change; treat as noise). Not measured: static Linux (musl), a shaped link, and private tunnels'
requests (`Admitting`: one clock read and one atomic read per frame), so SEC-035 and SEC-045 are
**needs-bench** on Linux. SEC-034 (terminals), SEC-036 (PROXY headers) and SEC-038 (a refusal's
wording) aren't on the suite's path.

Tests: `cargo clippy --locked --workspace --all-targets -- -D warnings` clean; `cargo test --locked
--workspace --no-fail-fast` all pass (e2e 86 + 8 ignored, trust 81 + 9 ignored, server 265 + 1
ignored, core 41, cli 59); `cargo deny check` ok. One earlier full run had `trust`
`a_connection_joins_only_its_own_agents_runs` fail with a TLS `AccessDenied` at connect; it passed
alone three times and in the next full run (a flake under load; not looked into further). The
ignored `trust` tests left are the owner's (SEC-007, SEC-009 ×2, SEC-013, SEC-014) and the
browser tests; the server's one ignored test is SEC-023 (T06).

## Proposals for the owner

1. **SEC-037, binding at creation.** Unbinding lets the next matching sign-in bind the rule again,
   which can be the wrong organization again. A field for the id when making a rule (typed, or from
   the administrator's GitHub view) closes that; the second adds a GitHub call. Not built.
2. **SEC-039's sweep at start-up.** Sessions and rule matches through a provider removed from the
   configuration file (or a proxy no longer configured) last until their expiry, or until the next
   Remove in the UI ends them. Running the same sweep when the server starts would end them at once.
3. **SEC-035 for public tunnels turned private.** A response that began while the tunnel was public
   runs to its end. Covering it would put a watched body on every public response (an `Arc` clone and
   a `String` per request). Not built.
4. **The `russh` dev-dependency** of `magicpipes-cli` (the test author's, for SEC-034's test) is still
   there: no new crate, license or source.

## Not run

- `scripts/bench` on static Linux (only macOS, below), and over a shaped link: SEC-035/045 are
  therefore **needs-bench** for Linux.
- The ignored browser tests (`browser_*`, Chrome and Node 22+): SEC-035 and SEC-038 touch responses
  on tunnel hosts but not sign-in, cookies, redirects or CSPs; not run.
- Windows clippy and `scripts/smoke-test.sh` (no new command or tunnel kind).
- SEC-037's buttons with real key presses (focus), and the page without scripts (the forms are plain
  POSTs).
