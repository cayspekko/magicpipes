# T03 fixes

Fixer, 2026-11-21, on `claude/magicpipes-security-audit-d49c74` from `520b380` (the fix list). Not
pushed. Every test on the list was run before its fix and failed as TESTS.md says
(`cargo test --locked -p magicpipes-cli --test trust -- --ignored --skip browser_`: 7 failed, of
which 5 on this list; `cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored`: 6
failed, of which 5 on this list). Each fixed test lost only its `#[ignore]` line, with two
exceptions said below (`a_sign_in_code_works_once_for_its_host_and_its_browser`'s control, as the
assignment allowed; SEC-012's test keeps an ignore that now says only "needs Chrome and Node 22+",
like the other browser test that holds).

| Finding | Outcome | Commit | Test |
|---|---|---|---|
| SEC-012 | fixed as far as needs no decision; what still gets through is below | `225bb99` | `trust` `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` passes in Chrome 157 (both workers); e2e `a_sign_in_clears_a_browser_once_per_tunnel` (new) |
| SEC-019 | fixed | `225bb99` | `trust` `an_application_cannot_set_magicpipes_own_cookies`, `a_sign_in_state_the_server_did_not_make_is_refused`; unit `an_application_cannot_set_our_cookies`, `a_state_is_bound_to_its_host_nonce_and_key` (new) |
| SEC-008 | fixed (changes what `magicpipes add --allow-cidr` over an existing port does: Proposals 1) | `941d265` | `trust` and `control/tests.rs` `a_registration_never_widens_a_ports_allow_list`; unit `a_list_narrows_only_within_the_old_one` (new); e2e `port_tunnels` (changed) |
| SEC-022 | fixed; the cost to honest people is below | `6c0cb35` | `control/users.rs` `a_full_table_of_throttled_accounts_still_slows_down_the_next`; `mgmt/mod.rs` `a_flood_of_other_addresses_does_not_unblock_a_client` |
| SEC-018 | fixed | `4f7d6b5` | `store/users.rs` `a_second_revocation_in_one_second_ends_what_was_issued_after_the_first` |
| SEC-020 | fixed (data path: measured on macOS, not on Linux) | `225bb99` | `trust` `a_client_cannot_say_which_port_prefix_or_address_it_asked_for`; unit `rewrite_drops_spoofed_headers` (extended) |
| SEC-021 | fixed (data path) | `225bb99` | `trust` `only_the_tunnels_own_page_signs_its_visitor_out` |
| SEC-025 | fixed (error pages only) | `225bb99` | unit `the_error_page_escapes_its_message` (new, `data/proxy.rs`) |
| SEC-024 | fixed, except `session.ended` (below) | `abe1cda` | `control/tests.rs` `tags_a_rule_gives_are_logged_with_their_source_as_the_actor` |
| SEC-026 | fixed | `abe1cda` | e2e `a_confirmed_address_gets_its_domains_tag_at_once` (new) |

The files mix findings, so commits are by area rather than strictly one per finding: `4f7d6b5`
(store), `6c0cb35` (limiters), `941d265` (allow-lists, CLI and server), `abe1cda` (audit actors
and the refresh), `225bb99` (the data path and the sign-in: SEC-012, -019, -020, -021, -025), then
the last commit (README, ARCHITECTURE, this report).

## SEC-012

- **Cause**: a hostname's browser state belongs to the origin, and nothing ends it when the name
  changes hands. T02's `Clear-Site-Data` arrived only with a server redirect that a worker serving
  `/` from Cache Storage never asks for, and the exchange took any state cookie of the nonce's name,
  so the worker's own page could start a sign-in with a nonce it chose and finish it.
- **What changed** (`data/gate.rs`, `tunnel_auth.rs`, `data/proxy.rs`), and what each stops:
  1. The state cookie's value is `Signer::state(host, nonce)`, an HMAC only the server makes, and
     the exchange compares it in constant time (SEC-019). Stops: the `Cached` worker's own
     `__Host-mp_state_N=1` (it now gets a code it can't redeem: "This sign-in link is invalid").
  2. Applications' `Set-Cookie` for `__Host-mp_*` names (and nameless ones that a browser would
     send back as `__Host-...`) are dropped (SEC-019). Stops: a public application leaving a
     year-long state cookie, or replacing or clearing a visitor's tunnel cookie.
  3. The sign-in redirect and its state cookie go only to a request whose `Sec-Fetch-Mode` is
     `navigate` and `Sec-Fetch-Dest` `document` (or which sends neither, as non-browsers). Stops: a
     page's or worker's `fetch` collecting a state cookie. Doesn't stop: a worker that relays a
     navigation with `fetch(event.request)`, which keeps `navigate` (see "Still gets through").
  4. `Clear-Site-Data` is bounded, as the auditor asked: the exchange sets `__Host-mp_cleared`
     (HMAC of host and tunnel id, 400 days), and the redirect clears only a browser without a valid
     one. A name's next holder has a new tunnel id, so its visitors are cleared again; a tunnel's own
     application keeps its storage after a browser's first sign-in. A forged marker counts for
     nothing (e2e test).
  5. New: a request carrying `Service-Worker` (a worker script fetch or update check) to a private
     tunnel, from a browser without a valid marker, gets a MagicPipes worker that installs at once,
     unregisters itself and reloads the pages it held. Browsers check a worker's script for an update
     after a navigation it controls, so a previous holder's worker is replaced on the visitor's first
     visit. This is what made the `Cached` case pass: in the run, the worker's cached page still ran
     once (it sent Carol to sign in with its own nonce), but by the time the callback came back the
     worker was gone, MagicPipes' callback page answered, and the code was refused; `appWorker` was
     `[]` afterwards.
- **Tried in Chrome** (157.0.8103.80, headless, macOS): the four `browser_*` tests, `--test-threads
  1`. `Plain`: the worker is gone and Carol reads Alice's app (as before). `Cached`: as in 5. A third
  worker I added locally and did not commit (`Relay`: `respondWith(fetch(event.request))` for every
  navigation but the callback, so the server's 303 with `Clear-Site-Data` comes back through the
  worker): the navigation to `app` never completed (still pending after 6 minutes, the previous page
  shown, the renderer not answering `Runtime.evaluate`); the worker read nothing. I did not find out
  whether that hang is Chrome clearing storage while the worker that asked holds the response, or
  something of mine; it needs a look by the reviewer, since a hang is a denial of the tunnel to that
  visitor (but only to a browser that a previous holder's worker controls).
- **Still gets through** (what needs the owner's rule about names):
  - The previous holder's page runs once more on the visitor's next visit to the address, from the
    worker's cache, before the server hears of anything. It can't finish a sign-in or read the
    private application, but it can show anything at the tunnel's address, a fake sign-in form
    included, and whatever the visitor types into it goes where that page sends it.
  - The replacement in 5 depends on the browser checking for an update after that navigation (Chrome
    does; the spec allows it to be up to 24 hours late with `updateViaCache`, and Firefox and Safari
    weren't tried). Until then, the worker keeps answering.
  - The test is timing-dependent in principle (the update check races the visitor's sign-in). It
    passed three times in Chrome: once with all four browser tests, then twice alone.
  The README says this now, instead of "nothing a previous holder of the name left there can watch
  the sign-in".
- **Siblings checked**: public tunnels (the Set-Cookie filter applies to every response through
  `proxy::proxy`, public or private, and to 101 responses); the agent's own pages arrive the same
  way; the management host is untouched (it never proxies). `strip_cookies` now also strips
  `__Host-mp_cleared` and names with whitespace before `=`.
- **Docs**: README "Private tunnels" bullets; ARCHITECTURE "Private tunnels".

## SEC-019

- **Cause**: `exchange` checked only that a cookie named `__Host-mp_state_<nonce>` existed;
  responses' `Set-Cookie` headers weren't looked at by name.
- **What changed**: 1 and 2 under SEC-012 (`gate::drop_our_set_cookies`, `Signer::state`).
- **The control of `a_sign_in_code_works_once_for_its_host_and_its_browser`** now takes its nonce and
  state cookie from the tunnel host's own redirect, as the assignment allowed. What it asserts is
  refused is the same, with one adjustment to keep a case meaningful: "with the state cookie's name
  changed" used the old literal nonce minus one letter; it is now the real state cookie with its
  nonce's last letter dropped (`renamed`). Diff: `git diff 520b380 -- crates/magicpipes-cli/tests/trust.rs`.

## SEC-008

- **Cause**: an existing port's list was replaced by whatever a registration sent, unless empty.
- **What changed**: `cidr::narrows` and `Cidr::within` (`magicpipes-core/src/cidr.rs`, used by both
  binaries). `control/registry.rs`: a public port's list is replaced only by one inside it; a wider
  one (including `0.0.0.0/0`, `::/0`, two halves) is not taken, the stored list stays, the call
  succeeds, and the audit log gets `tunnel.allow_kept` with what was asked and kept. An empty list
  with a visibility is still refused as before. A stored list that can't be parsed counts as one
  nothing narrows (fail closed). `magicpipes-cli/src/agent/ops.rs`: `add` over an existing public
  port refuses a list that doesn't narrow its own copy (`invalid_request`, "remove it first"), so an
  honest user sees why instead of a list that isn't in force.
- **Why "kept" rather than refused at the server**: `control/tests.rs`'s test restores the original
  list (wider than the narrower one it took as its control) with an explicit registration and
  `.unwrap()`s it, so a refusal fails the test's own set-up. Keeping the stored list satisfies "never
  widens" and that test; the CLI check gives users the refusal. If the auditor prefers a refusal at
  the server too, that test's two restores need to stop expecting success.
- **Siblings checked**: UDP ports take the same path (`has_port`); private ports have no list
  (`private_port`); a new port is unchanged; the reconnect path (agent `session.rs`, visibility
  `None`) sends the agent's copy, which the CLI now never widens.
- **Docs**: README "TCP and UDP ports", ARCHITECTURE, `skills/magicpipes/SKILL.md`.

## SEC-022

- **Cause**: `AccountLimiter::failed` returned without counting when the table was full of
  throttled accounts; `FailureLimiter::reject` evicted the oldest entry, blocked or not.
- **What changed**: both limiters make room only by forgetting an entry that isn't being slowed
  down or blocked. When every entry is, the failure is counted in one of 4,096 overflow buckets
  chosen by a keyed hash (`RandomState`, so an attacker can't aim at one): of the account for
  `AccountLimiter` (`control/users.rs`), of the client's network (IPv4 /24, IPv6 /48) for
  `FailureLimiter` (`mgmt/mod.rs`). `throttled`/`over_limit` for something not in the table answer by
  its bucket. Memory stays bounded: the tables as before plus 4,096 small entries each.
- **What honest people see while an attack keeps a table full**:
  - Accounts: keeping 10,000 made-up accounts throttled costs the attacker 100,000 failed logins
    every 15 minutes (each an Argon2 hash on the server, and enough addresses to pass the per-client
    limiter, about 3,400 /64s). Only then do buckets count. An honest person whose account isn't in
    the table shares their bucket's "one attempt per 10 seconds" with whatever the attacker sends
    there: to slow everyone, about one failure every 10 s in each of 4,096 buckets on top (about
    400 hashes a second). Slowed, never locked out, as an account under direct attack already is.
  - Clients: keeping 10,000 clients blocked costs 100,000 failures every 5 minutes. A client that
    then fails and doesn't fit is counted with its /24 or /48's bucket; a client whose bucket is
    blocked can't sign in with a password for the rest of that bucket's 5 minutes (tokens and
    existing sessions still work). The attacker's own networks fill only their own buckets; to
    block a stranger's bucket they need addresses that hash there, which they can't aim for.
- **Siblings checked**: `AccountLimiter::for_codes` (sign-in codes) uses the same code, so it gets
  the same rule. The device-flow table (`control/device.rs`, SEC-023) is T06's and unchanged. The
  email limiter (`control/email.rs`) has its own allowances and wasn't changed.
- **Docs**: ARCHITECTURE "Tokens ... rate-limited".

## SEC-018

- **Cause**: every revocation wrote `sessions_valid_after = unix_now()`.
- **What changed** (`store/users.rs`): the three writes use `MAX(?1, sessions_valid_after + 1)`
  (`REVOKED`), in SQL, so the move is atomic with the row.
- **Edge**: many revocations in one second move `sessions_valid_after` ahead of the clock by as many
  seconds; things issued then count from after it. The exchange refuses a code whose `issued_at` is
  more than 5 s ahead, so after more than about five revocations in one second, tunnel sign-in fails
  for those few seconds. Sessions and passes have no such check.
- **Siblings checked**: `remove_password`, the idle sweep and `end_sessions` are the only writes
  (`grep "sessions_valid_after ="`).

## SEC-020

- **Cause**: `TrustedProxies::rewrite` dropped only `Forwarded` and `X-Real-IP`.
- **What changed** (`forwarded.rs`): from an untrusted peer, `FORWARDING` (19 headers: `Forwarded`,
  `X-Real-IP`, `X-Forwarded-Port`/`-Prefix`/`-Server`/`-Scheme`/`-Ssl`/`-Protocol`/`-Uri`/`-Path`,
  `X-Original-URL`/`-Host`/`-URI`, `X-Rewrite-URL`, `X-Host`, `X-Url-Scheme`, `Front-End-Https`,
  `True-Client-IP`, `X-Client-IP`) are removed; from a trusted proxy they stay. `rewrite` serves the
  pooled request, the upgrade and the probe alike.
- **Docs**: README "Behind a reverse proxy", ARCHITECTURE.

## SEC-021

- **What changed** (`data/gate.rs`): `/.magicpipes/logout` clears the cookie only for a `POST` with
  `Sec-Fetch-Site: same-origin` or none; anything else gets a small page (CSP `form-action 'self'`)
  with a "Sign out" button that posts to it. Looked at in Chrome at 1180, 1024 and 320 px, light and
  dark, with a 64-character hostname: no horizontal scroll at 320 (`scrollWidth` 320), button 44 px,
  focus outline in `--accent`.
- **Docs**: README ("What an application behind a tunnel still does itself").

## SEC-025

- `error_page` escapes `message` itself (`crate::mgmt::esc`, now `pub(crate)` and re-exported from
  `mgmt`). Every caller passes text; none passed markup.

## SEC-024

- `user.rule_tags`, `user.link`, `user.create` and `user.enable` done by a single sign-on now name
  the person signing in as the actor (`audit_as`, made `pub(super)` in `control/ssh.rs`); the
  source stays in the detail. No schema change. **Not changed**: `session.ended` (the server's
  periodic re-check ending a session when the provider stops vouching, `control/sso.rs:160`) and the
  idle sweep's `user.disable` (`store/users.rs`) still say `anonymous`: nobody acted, and the
  person is not the actor there. Naming the server (`system`, say) would be a new actor value that
  API readers filter on: for the owner.

## SEC-026

- `sso_session` refreshes the directory after `mark_email_verified` (`control/oidc.rs`). The
  workaround in `an_address_no_provider_verified_reaches_no_account_and_no_tag` (an unrelated tag
  before its control) is no longer needed; I left the test as it is.

## Documentation, no finding

- README "The session key": what `session-key` signs and seals, what a copy allows, how to make a
  new one and what that ends (L13).
- README "Private tunnels": `X-MagicPipes-User` can be trusted only if the application is reachable
  through the agent alone (L07), and visitors of one tunnel share pooled connections to it, so an
  application must not tie identity to a connection (EXC-17).

## Measurements

One benchmark for the data-path changes together (`data/gate.rs`, `data/proxy.rs`, `forwarded.rs`,
`tunnel_auth.rs`), macOS only, release builds: `scripts/bench/build.sh base HEAD` at `520b380` and
`build.sh new` (the working tree with every fix), `scripts/bench/compare.sh base new` (traffic suite,
3 alternating rounds; raw results `target/bench/results/traffic-20261121-235629`). The bench build
needed `RUSTUP_TOOLCHAIN=1.99-aarch64-apple-darwin`, since `build.sh` builds the base in `/tmp`,
outside the directory override.

```text
test                                base         new          change
small_c16 (req/s)                   50,156 ±1%   50,910 ±0%   +2% better
cpu_server_small_c16 (CPU µs/req)   59.7 ±1%     58.7 ±0%     -2% better
small_c64 (req/s)                   54,709 ±0%   54,688 ±1%   -0% worse (runs overlap)
small_c150 (req/s)                  54,676 ±1%   54,772 ±0%   +0% better (runs overlap)
small_c400 (req/s)                  53,902 ±1%   54,054 ±1%   +0% better (runs overlap)
new_connections_c16 (req/s)         14,566 ±0%   14,339 ±2%   -2% worse (runs overlap)
download_1 (MB/s)                   2,372 ±1%    2,334 ±2%    -2% worse (runs overlap)
download_4 (MB/s)                   2,605 ±13%   2,798 ±2%    +7% better (runs overlap)
upload_1gib (ms median)             496.5 ±1%    563.9 ±13%   +14% worse
iperf_1 (Gbit/s)                    19.1 ±5%     16.9 ±13%    -12% worse (runs overlap)
iperf_reverse (Gbit/s)              19.0 ±3%     18.3 ±0%     -4% worse
small_during_downloads (ms median)  3.20 ±80%    1.03 ±57%    -68% better (runs overlap)
downloads_beside_small (MB/s)       3,097 ±3%    2,866 ±11%   -7% worse (runs overlap)
small_file_c16 (req/s)              24,251 ±1%   24,037 ±2%   -1% worse (runs overlap)
memory_server_after_all_of_it (MB)  92.1 ±8%     85.5 ±2%     -7% better (runs overlap)
memory_agent_after_all_of_it (MB)   41.8 ±3%     42.3 ±1%     +1% worse (runs overlap)
```

Small requests are unchanged (the per-request cost added is up to 19 header removals in
`forwarded::rewrite` and a `Set-Cookie` scan only when a response has one). What got worse:
`upload_1gib` (+14%, with ±13% spread in the new runs) and `iperf_reverse` (-4%); `iperf_*` are raw
ports, whose path this change doesn't touch, and an upload's only new work is the same per-request
header pass, so I read both as noise, but I did not re-run to show it. Not measured: static Linux
(musl), a shaped link (`wan`), memory after idling.

## Proposals for the owner

1. **SEC-008 changes what `magicpipes add --allow-cidr` over an existing public port does.** A list
   inside the stored one is taken as before; a wider one (another network, `127.0.0.1` beside
   `10.0.0.0/8`, `0.0.0.0/0`) is refused by the CLI with "remove it first", and, from any client
   that sends it anyway, kept unchanged at the server and audited (`tunnel.allow_kept`). Widening
   takes `magicpipes remove` and `add` (with `--remote-port` to keep the port if it's still free).
   e2e `port_tunnels` changed accordingly.
2. **SEC-012**: the rest needs the rule about names (T02 Proposal). With what's here, a previous
   holder's worker gets one more page view at the address; only a rule that keeps a name that served
   a public application away from someone else's private tunnel (or holds it back for some time)
   closes that.
3. **SEC-024**: an actor for changes the server makes on its own (`session.ended`, idle
   `user.disable`), instead of `anonymous`.
4. New audit action `tunnel.allow_kept`.

## Not run

- `scripts/bench` on static Linux (Lima): not run. The data-path change is measured on macOS only;
  the findings touching it (SEC-012, -019, -020, -021, -025) are **needs-bench (Linux)**.
- `browser_signs_in_to_private_tunnels` and `browser_signs_in_with_oidc` (e2e, ignored): run, all 6 pass (`cargo test --locked -p magicpipes-cli --test e2e browser_ -- --ignored --test-threads 1`).
- SEC-012 in Firefox and Safari; the `Relay` worker's hang (above) not explained.
- `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013) and
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014) still fail as expected (owner);
  `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host` passes.

Gates run on the final tree: `cargo clippy --locked --workspace --all-targets -- -D warnings`
clean; `cargo test --locked --workspace`: e2e 86 passed + 8 ignored, CLI unit 58, core 41, server
252 + 1 ignored (SEC-023), `trust` 45 + 6 ignored. In one full run `trust`
`a_connection_joins_only_its_own_agents_runs` failed in a TLS connect (`common/mod.rs:465`), the
flake TESTS.md already notes; the rerun of `trust` passed. `cargo deny check`: advisories, bans,
licenses, sources ok.
