# T02 fixes

Fixer, 2026-11-21, on `claude/magicpipes-security-audit-d49c74` from `bbd8b8c` (the fix list).
Not pushed. Every ignored test on the list was run with `--ignored` before the fix and failed as
TESTS.md says (`cargo test --locked -p magicpipes-cli --test trust -- --ignored --skip browser_`:
8 failed; `cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored`: 3 failed).
Each fixed test lost only its `#[ignore]` line; no assertion was changed.

| Finding | Outcome | Commit | Test |
|---|---|---|---|
| SEC-012 | fixed as far as needs no decision; the rest needs owner | `282462c` | `trust` `browser_keeps_tunnels_apart` line `ISO-B5 (T02-6)` now holds (the test stays ignored: B3, B4); e2e `sign_in_paths_belong_to_magicpipes_on_every_tunnel_host` (new) |
| SEC-013 | needs owner (edge rule, logout); documentation done | `964e8e2` | `browser_keeps_tunnels_apart` lines `ISO-B3 (T02-4)` still fail; `a_sibling_can_sign_a_visitor_out_of_a_tunnel` unchanged and passing |
| SEC-014 | argues exception (EXC-13); documentation done | `964e8e2` | `browser_keeps_tunnels_apart` lines `ISO-B4 (T02-5)` still fail |
| SEC-015 | fixed | `1bad952` | `trust` `a_cookie_from_the_second_of_a_sign_out_ends_with_it`; unit `a_revocation_ends_what_its_own_second_issued_before_it` (new) |
| SEC-007 | audit half fixed; the name half needs owner | `bb58d20`, `43c5c33` | `trust` `an_agents_removals_and_new_tunnels_are_in_the_audit_log`; `a_private_name_stays_private_through_remove_and_add` stays ignored |
| SEC-008 | fixed (changes what `add --allow-any` does over a listed port; see Proposals) | `c0e7be3` | unit `a_registration_never_empties_a_ports_allow_list`; `trust` `a_registration_never_opens_a_ports_allow_list`; e2e `port_tunnels` (changed) |
| SEC-009 | not fixed: needs owner. Enrollments' use is now audited | `503cd92` | `trust` `a_password_reset_ends_what_an_intruder_added` stays ignored |
| SEC-006 | fixed | `5caadb7` | `trust` `the_management_session_never_reaches_an_application`; unit `cookies_and_query_values` (extended) |
| SEC-010 | fixed | `ba3f31b` | unit `a_failed_directory_reload_keeps_no_revoked_access` |
| SEC-011 | fixed | `d607876` | unit `the_management_hosts_label_is_not_a_tunnel_name` |
| SEC-016 | fixed | `4e0746a` | `trust` `pages_magicpipes_serves_on_tunnel_hosts_send_hsts` |
| SEC-017 | fixed | `dd331b6` | `trust` `an_applications_cookie_never_reaches_a_hostname_below_its_own`; unit `cookies_stay_on_their_tunnel` (extended) |

`fdc713c` removes an unused `mut` from the new e2e test (clippy).

## SEC-012

- **Cause**: a hostname's browser state (service workers, Cache Storage, HTTP cache, storage)
  belongs to the origin, and nothing ended it when the name changed hands or turned private. The
  sign-in callback is a navigation on that origin, so a worker the previous holder registered
  answered it. Public tunnels' applications could also serve anything under `/.magicpipes/`.
- **What changed** (`crates/magicpipes-server/src/data/proxy.rs`, `data/gate.rs`,
  `tunnel_auth.rs`):
  1. `/.magicpipes/` is answered by MagicPipes on every tunnel host, public ones too
     (`proxy::proxy` no longer checks `!public`). Stops: a public application leaving a page at
     `/.magicpipes/callback` in the HTTP cache (or a worker script with that scope) for when the
     name is private. Doesn't stop: a worker at `/sw.js` with scope `/`.
  2. `gate::reserved` answers any request carrying `Service-Worker` (a worker script fetch) with
     404. Stops: registering anything under `/.magicpipes/` as a worker, including our own
     `callback.js`. Defence in depth; our script would fail as a worker anyway.
  3. The private sign-in redirect (`gate::redirect`, the 303 to the management host) sends
     `Clear-Site-Data: "cache", "storage"`. In Chrome this unregistered Mallory's worker before the
     callback navigation: the browser test's `ISO-B5` line now holds, and Carol reaches Alice's
     application through MagicPipes' own callback page (seen in the test's output: `appDocuments`
     shows `/.magicpipes/callback` with 200 and `app.text` `alice-secret-content`).
- **What it doesn't stop** (for the owner's decision, Proposals 1):
  - A worker that answers navigations itself (`respondWith(fetch(e.request))`, or from its own
    cache) instead of letting them through: whether Chrome applies `Clear-Site-Data` to a response
    a worker fetched is not verified here, and other browsers' support for `"storage"` varies.
  - A visitor whose tunnel cookie for the name is still valid is never redirected, so nothing is
    cleared: a cookie for a released name admits its holder to the next private tunnel of that name
    if they may connect (L11), and a worker from before reads what they see.
  - Anything once the visitor is signed in, if the worker survived.
  - The cost: a private application loses its browser storage (local storage, IndexedDB, caches,
    its own service worker) each time its visitor is sent to sign in again. Cookies stay.
- **Siblings checked**: the management host's sign-in pages (on its own origin, which no tunnel
  can hold); web terminals and desktops (management host); public tunnels (no sign-in to steal;
  what they gain is (1)).
- **Docs updated**: `README.md` ("Public and private" bullets: reserved on every tunnel, what
  `Clear-Site-Data` clears), `docs/USERS.md` (sign-in flow steps 1 and 5).
- **Measurements**: see "Benchmark" below (one run covers SEC-006, -012, -015, -016, -017).
- **What remains**: the names decision (Proposals 1). `browser_keeps_tunnels_apart` stays ignored
  because its B3 and B4 lines fail.

## SEC-013

- **Cause**: every tunnel is same-site with every other, so the `SameSite=Lax` tunnel cookie goes
  along with a sibling page's requests; nothing on the data path looks at `Origin` or
  `Sec-Fetch-Site`.
- **What changed**: documentation only (`README.md`: "What an application behind a tunnel still
  does itself" under "Public and private": CSRF protection, `Origin` on WebSockets, cookies it
  didn't set, `/.magicpipes/logout`; and "Choosing the names" under "Configure and start").
- **Not changed, and why**: the logout path. Any fix that stops a sibling's request signing a
  visitor out (method, `Sec-Fetch-Site` or `Origin`) changes what
  `a_sibling_can_sign_a_visitor_out_of_a_tunnel` asserts (200 and a cleared cookie for GET, POST,
  PUT, DELETE from another tunnel's origin), and I may not change a trust test's assertions. The
  change is ready to make once the auditor turns that pin round (Proposals 2).
- **Siblings checked**: WebSocket upgrades and pooled requests take the same path; ports, SSH,
  terminals and desktops are T04's.
- **What remains**: the edge rule or an exception (Proposals 2).

## SEC-014

- **Cause**: the browser. Cookies a script sets for the base domain never pass through the
  server.
- **What changed**: documentation (`README.md` "Choosing the names": the management host on
  another registrable domain keeps it out of reach of cookie tossing and eviction; only a Public
  Suffix List entry separates tunnels from each other. "Public and private": an application may
  receive cookies it didn't set). `docs/ARCHITECTURE.md` ("Cookies don't cross tunnels") says
  script-set cookies are outside the server's reach.
- **What remains**: argued as EXC-13 (Proposals 3).

## SEC-015

- **Cause**: whole seconds on both sides and `>=`: something issued in the second of a
  revocation, before it, still counted.
- **What changed**:
  - `crates/magicpipes-server/src/tunnel_auth.rs`: `outlives(issued, valid_after)` is
    `issued > valid_after`; `issued_after(valid_after)` is `max(now, valid_after + 1)`, so what is
    issued in the revocation's second, after it, counts from the next second. `code_after`,
    `cookie_after` and `pass_after` issue with it (the old `code`, `cookie`, `pass` and `issue`
    are test-only now, so the trust tests in this file compile unchanged).
  - Every comparison with `sessions_valid_after` uses `outlives`: tunnel cookies and open
    WebSockets (`data/gate.rs`), connect passes (`data/connect.rs`, both places), terminals
    (`data/terminal.rs`) and desktops (`data/desktop.rs`) by their session's start, management
    sessions (`control/users.rs`), pending sign-ins with a code (`control/totp.rs`).
  - Every issuer counts from `issued_after`: codes (`control/registry.rs` `tunnel_sign_in`, from
    the directory's `sessions_valid_after`; someone not in the directory is denied), tunnel cookies
    (`gate::exchange`, from the route table), connect passes (`control/device.rs`), pending
    sign-ins (`control/totp.rs`), management sessions (`store/users.rs` `create_session`, in the
    same statement's closure, which also gives terminals and desktops their start).
  - Sibling found and fixed: `gate::exchange` didn't compare the code with `sessions_valid_after`
    at all, so a code minted before "sign out everywhere" (60 s) could be redeemed after it for a
    fresh cookie. It now refuses such a code like an expired one.
- **Wire and storage**: no change. Token formats and columns are the same; a previous release on
  the same database writes and compares as before (it admits what was issued in the revocation's
  second, as today).
- **Docs updated**: `docs/ARCHITECTURE.md` (Management UI sessions paragraph).

## SEC-007

- **Cause**: `register` and `unregister` wrote nothing to the audit log.
- **What changed**: `control/registry.rs`: `tunnel.create` (new tunnel), `tunnel.change` (an
  existing tunnel's stored settings changed) and `tunnel.remove` (an agent's `Unregister`), with
  the agent as actor, the tunnel id as resource, and a detail naming the tunnel, where it is
  reached, who may reach it, and the IP address of the agent's connection (`State::run_address`,
  `control/mod.rs`). `unregister` takes the connection id (`gateway.rs` passes it). A reconnect
  that changes nothing writes nothing.
- **Siblings checked**: an administrator's `delete_tunnel` and `revoke_agent` were audited
  already; enrollment use wasn't (done with SEC-009).
- **Docs updated**: `README.md` ("Audit log" bullet).
- **What remains**: the name half (Proposals 4). `a_private_name_stays_private_through_remove_and_add`
  stays ignored.

## SEC-008

- **Cause**: `register`'s existing-tunnel path did `row.allow = allow` whatever the list.
- **What changed**:
  - `control/registry.rs`: for an existing public port with a stored list, an empty list never
    replaces it. Without a visibility (a reconnect, an old agent) the stored list is kept; with
    one (`--allow-any`) the registration is refused with `invalid_request`: "... admits only
    <list>; to open it to anyone, remove it first (`magicpipes remove db`) and add it again with
    --allow-any". A new non-empty list still replaces the old one; public to private still empties
    it.
  - `crates/magicpipes-cli/src/agent/ops.rs`: `add --allow-any` (or `--allow-cidr`) over an
    existing public port now says `public`, as it did for a new one, so the user gets the refusal
    instead of a silent no-op.
  - `crates/magicpipes-cli/tests/e2e.rs` `port_tunnels`: it asserted that `--allow-any` opens a
    listed port in place; it now asserts the refusal, then removes and adds.
- **Siblings checked**: UDP takes the same path (`kind.has_port()`); a new port already refused an
  empty list without `--allow-any`; no other code path writes `allow` (`update_tunnel` has one
  caller). Old agents send no visibility on re-add, so they get the kept list.
- **Docs updated**: `README.md` (TCP and UDP ports), `skills/magicpipes/SKILL.md`.
- **What remains**: the behaviour change is the owner's to confirm (Proposals 5).

## SEC-009

- **Not fixed.** What a reset removes is the owner's decision (assignment).
- **What changed**: `control/mod.rs` `enroll` writes `agent.enroll` (actor and resource the new
  agent, detail its name and owner), so an administrator taking an account back can see machines
  enrolled under it, beside `enrollment.create` (who made the token) and `ssh_key.add`, which
  existed. `README.md` "Audit log" says so.
- **Siblings checked**: an *unused* enrollment token the intruder made also outlives the reset and
  enrolls a machine later; not changed (Proposals 6).
- **What remains**: Proposals 6. The test stays ignored.

## SEC-006

- **Cause**: `gate::strip_cookies` knew only the tunnel and state cookies.
- **What changed**: `tunnel_auth.rs` names the management host's cookies once
  (`SESSION_COOKIE`, `CODE_COOKIE`, `OIDC_COOKIE`, `MANAGEMENT_COOKIES`), which `mgmt/mod.rs`,
  `mgmt/codes.rs` and `mgmt/oidc.rs` now use; `strip_cookies` removes them by exact name, as it
  does the tunnel cookie (`__Host-mp_sessionx` stays, as `__Host-mp_tunnel_x` did).
- **Siblings checked**: pooled, upgraded and probe requests all pass `strip_cookies` before the
  paths divide (`proxy::proxy`); the agent's file server and terminals get requests only through
  it. No other cookie is set by the server (`SET_COOKIE` grep: `mgmt/codes.rs`, `ui.rs`,
  `oidc.rs`, `email.rs`, `proxy_auth.rs`, `data/gate.rs`).
- **Docs updated**: `README.md` ("Public and private" bullets), `docs/USERS.md` (step 5).

## SEC-010

- **Cause**: `ControlPlane::refresh` kept the previous directory when `Directory::load` failed.
- **What changed**: `control/directory.rs`: on a failed load, `Directory::fail_closed` drops
  everyone's assigned, rule and agent tags (personal tags included) and marks the copy stale, so
  the published table and sessions grant nothing; `retry_directory`, on the control plane's
  5-second tick (`control/mod.rs`), reloads until one succeeds. Who owns which machine and who is
  disabled stay as last read, so public tunnels keep running (a disable whose reload failed is
  still enforced for sessions, which read the user row, but that user's public tunnels keep
  serving until the retry succeeds).
- **Siblings checked**: start-up fails on an unreadable directory (`?`); `user_principal` and
  other per-request reads deny on a database error (`or_log().flatten()`).
- **Docs updated**: `docs/ARCHITECTURE.md` (`control/directory.rs` bullet).
- **What remains**: the change itself still reports success (the test accepts either); making
  every `refresh` caller report failure touches some 30 call sites.

## SEC-011

- **What changed**: `control/registry.rs` `reserved_name`: `SIGN_IN_NAMES` plus the management
  hostname's first label, for new tunnels only (named, or named from a custom hostname's label).
  Existing tunnels re-register through the existing-tunnel path and keep their name.
- **Docs updated**: `README.md` (reserved names).
- **What remains**: lookalikes in general (T01's Proposal 3).

## SEC-016

- **What changed**: `data/proxy.rs` `handle`: every response MagicPipes writes itself on a tunnel
  host (the `Err` branch: redirects, `/.magicpipes/` pages, the exchange, error pages) gets
  `Strict-Transport-Security: max-age=31536000` (`proxy::HSTS`, which `mgmt/mod.rs` now uses too).
  Applications' responses are untouched (the owner's choice).
- **Siblings checked**: port 80's redirect (browsers ignore HSTS over HTTP); hyper's own 400s
  can't carry it; the agent's file server is an application's response.
- **Docs updated**: `docs/ARCHITECTURE.md`.

## SEC-017

- **What changed**: `data/mod.rs` `RouteTable::below` counts, for every domain, the hostnames
  below it: web tunnels' hostnames, registered hostnames and wildcards (`*.<domain>` counts under
  `<domain>`), built once per publish (`control/mod.rs`). `gate::keep_cookies_to_the_tunnel`
  takes `Domain` off a cookie when another hostname than the tunnel's own lies below the named
  domain. `proxy.rs` reads the table only for a response with a `Set-Cookie` (and not with
  `allow_cookie_domain`).
- **Siblings checked**: a custom hostname's own domain (`shop.example.org`, `Domain=example.org`)
  is still kept when nothing else is below it; with `blog.example.org` registered it's taken off.
- **Docs updated**: `docs/ARCHITECTURE.md` ("Cookies don't cross tunnels").
- **What remains**: a cookie set before a hostname below was added still reaches it.

## Benchmark

`scripts/bench/build.sh base bbd8b8c` (the fix list, before any fix) and `build.sh new` (the
working tree at `fdc713c`, every fix), then `scripts/bench/compare.sh base new` (traffic suite,
alternating, 3 rounds), release builds on macOS (Apple silicon). Raw results:
`target/bench/results/traffic-20261121-221108`.

```text
test                                base         new          change
small_c16 (req/s)                   50,688 ±1%   50,482 ±1%   -0% worse (runs overlap)
cpu_server_small_c16 (CPU µs/req)   59.3 ±1%     59.3 ±1%     +0% worse (runs overlap)
cpu_agent_small_c16 (CPU µs/req)    36.1 ±2%     35.9 ±1%     -1% better (runs overlap)
small_c64 (req/s)                   54,534 ±1%   54,465 ±1%   -0% worse (runs overlap)
small_c150 (req/s)                  54,881 ±0%   54,711 ±1%   -0% worse (runs overlap)
small_c400 (req/s)                  53,682 ±1%   53,620 ±1%   -0% worse (runs overlap)
new_connections_c16 (req/s)         14,546 ±1%   14,563 ±1%   +0% better (runs overlap)
64k_c16 (MB/s)                      1,560 ±1%    1,544 ±1%    -1% worse (runs overlap)
download_1 (MB/s)                   2,337 ±2%    2,348 ±2%    +0% better (runs overlap)
download_4 (MB/s)                   2,700 ±3%    2,802 ±2%    +4% better (runs overlap)
upload_1gib (ms median)             510.3 ±2%    507.5 ±1%    -1% better (runs overlap)
iperf_1 (Gbit/s)                    18.0 ±1%     18.2 ±1%     +1% better (runs overlap)
iperf_reverse (Gbit/s)              18.7 ±2%     18.4 ±2%     -1% worse (runs overlap)
iperf_4 (Gbit/s)                    27.2 ±1%     26.8 ±3%     -2% worse (runs overlap)
small_during_downloads (ms median)  3.15 ±95%    1.66 ±73%    -47% better (runs overlap)
downloads_beside_small (MB/s)       2,771 ±19%   2,985 ±2%    +8% better (runs overlap)
small_file_c16 (req/s)              23,656 ±1%   23,807 ±1%   +1% better (runs overlap)
listing_c16 (req/s)                 803.7 ±0%    804.7 ±1%    +0% better (runs overlap)
management_c8 (req/s)               105,975 ±1%  104,975 ±1%  -1% worse (runs overlap)
memory_server_after_all_of_it (MB)  83.6 ±5%     94.4 ±13%    +13% worse (runs overlap)
memory_agent_after_all_of_it (MB)   41.4 ±3%     40.9 ±2%     -1% better (runs overlap)
```

Every difference is within the runs' spread. Worse, as measured: server memory after the suite
(+13%, ±13% on the new side; the only new server state is `RouteTable::below`, a few entries per
tunnel, so I read it as noise, not shown), `iperf_4` -2%, `management_c8` -1%. The bench's
requests carry no cookies and get no `Set-Cookie`, so the per-request cost of SEC-006 and SEC-017
(a few byte comparisons per cookie; one map lookup per response with a `Set-Cookie`) isn't
exercised by it; SEC-016 touches only MagicPipes' own error and sign-in responses. **Not run**:
static Linux (musl), the `memory` and `wan` suites; so by `CLAUDE.md`'s rule these data-path fixes
(SEC-006, -012, -015, -016, -017) are `needs-bench` on Linux.

## Proposals for the owner

1. **SEC-012, names.** What closes it is a rule about names: a released name stays with its
   account (or is held back from other owners for a while, or an administrator releases it), and a
   public tunnel turned private keeps its origin's past. Until then, the measures above and their
   limits stand. Also to decide: whether the `Clear-Site-Data` cost to private applications (their
   browser storage goes at each sign-in) is acceptable, or should be limited (for example only the
   first sign-in after the tunnel's hostname was registered).
2. **SEC-013, the edge rule.** For private tunnels: refuse unsafe methods (`POST`, `PUT`, `PATCH`,
   `DELETE`) and WebSocket handshakes whose `Sec-Fetch-Site` is `same-site` or `cross-site` (or,
   without it, whose `Origin` isn't the tunnel's own), unless the tunnel opts in. It would break: a
   front end on one tunnel calling an API on another with CORS; form-post callbacks from an
   identity provider (SAML POST binding, `response_mode=form_post`) into a private application;
   cross-origin WebSockets between tunnels. Clients that aren't browsers send neither header and
   aren't affected. The alternative is an exception (application owners check `Origin`, now in
   the README). Either way, `/.magicpipes/logout` should accept only `POST` with
   `Sec-Fetch-Site: same-origin` (or none) and answer a page with a sign-out button otherwise; this
   needs `a_sibling_can_sign_a_visitor_out_of_a_tunnel` turned round first.
3. **SEC-014, EXC-13.** I argue for the exception, bounded: script-set cookies reach every tunnel
   and, unless it is on another registrable domain, the management host; a flood evicts sessions
   (sign-in again, no access gained). Told: README "Choosing the names" and "Public and private".
   Edges held by `browser_keeps_tunnels_apart` (B1, B2 hold; B4 lines show the rest) and
   `our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host` (the server's part).
   Considered and not proposed: stripping cookies an application never set (the server would have
   to remember names per tunnel and visitor, and would break cookies set by an application's own
   scripts).
4. **SEC-007, names.** T01's proposal 2 stands: a name that was private stays private for new
   registrations until its owner or an administrator releases it.
5. **SEC-008, behaviour change to confirm.** `magicpipes add --allow-any` over a port that has an
   allow-list now fails with `invalid_request` and asks for `remove` then `add` (it opened the
   port in place in 0.2.0). The new tunnel may get another port.
6. **SEC-009, what a reset ends.** Options: (a) a reset also deletes the account's SSH keys and
   unused enrollment tokens and revokes machines enrolled since the account's last sign-in that
   wasn't through an API token; (b) the reset's result lists the account's SSH keys and machines
   with their dates and a way to remove each; (c) both. I'd do (b) and delete unused enrollment
   tokens in any case: an unused token is a credential the intruder may still hold.

## Not run

- Ran, clean, on `fdc713c`: `cargo clippy --locked --workspace --all-targets -- -D warnings`;
  `cargo test --locked --workspace` (server unit 239 passed; `e2e` 84 passed, 8 ignored; `trust`
  34 passed, 3 ignored: `browser_keeps_tunnels_apart`, `a_private_name_stays_private_through_remove_and_add`,
  `a_password_reset_ends_what_an_intruder_added`); `cargo deny check` (advisories, bans,
  licenses, sources ok).
- Browser tests (sign-in redirects and cookies changed): the six ignored `browser_` e2e tests
  pass (`cargo test --locked -p magicpipes-cli --test e2e browser_ -- --ignored`, Chrome and
  Node 26). `trust` `browser_keeps_tunnels_apart -- --ignored --nocapture` on `282462c` fails only
  on its B3 and B4 lines (`ISO-B3 (T02-4)` twice, `ISO-B4 (T02-5)` twice); `ISO-B5 (T02-6)` holds.
- Not run: static Linux benchmarks and the `memory` and `wan` suites (above); Windows clippy
  (CI's); `scripts/smoke-test.sh` (no tunnel kind or CLI command added); a worker that answers
  navigations itself in the browser test (SEC-012's first limit).
- `crates/magicpipes-cli/src/agent/ops.rs` (T05's area) changed by one line for SEC-008, so that
  `add --allow-any` over a listed port reaches the server's refusal.
