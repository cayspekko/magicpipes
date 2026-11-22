# T02 trust tests

Workstream W2, tunnel-to-tunnel isolation on the data plane. Written by the trust test author on
`claude/magicpipes-security-audit-d49c74` from base `4b72d19` (with `1edf813`, the assignment, on
top). No product code changed: only tests, the harness under `crates/magicpipes-cli/tests/`, one
browser script, and `#[cfg(test)]` code in `crates/magicpipes-server/src/control/tests.rs` and
`crates/magicpipes-server/src/tunnel_auth.rs`.

Run them:

```bash
cargo test --locked -p magicpipes-cli --test trust                          # the passing ones
cargo test --locked -p magicpipes-cli --test trust -- --ignored             # findings and candidates (and the browser test)
cargo test --locked -p magicpipes-cli --test trust browser_keeps_tunnels_apart -- --ignored --nocapture   # Chrome and Node 22+
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored     # SEC-008, SEC-010, SEC-011 unit tests
```

## Added

`trust.rs` is `crates/magicpipes-cli/tests/trust.rs`; `control/tests.rs` and `tunnel_auth.rs` are
under `crates/magicpipes-server/src/`.

### The open findings (written first)

| Test | Where | Covers | Result |
|---|---|---|---|
| `an_agents_removals_and_new_tunnels_are_in_the_audit_log` | trust.rs | SEC-007, LR-04, ISO-C1, S5: a thief on laptop-a's token sends `Unregister` for Alice's private `wiki`, then `Register { name: "wiki", visibility: Public }`; the audit log is searched for the old id, the new id and the hostname | fails: SEC-007 (nothing in the log: `[]` for both) |
| `a_private_name_stays_private_through_remove_and_add` | trust.rs | SEC-007 (the owner's decision), ISO-C1, S5: the same, then Eve asks `wiki.t.test` | fails: SEC-007 (Eve gets `200 "thief"`) |
| `a_registration_never_empties_a_ports_allow_list` | control/tests.rs | SEC-008, ISO-C2: `Register { id, allow: [] }` with no visibility and with `Public`; the published route's allow-list is checked for 203.0.113.9 | fails: SEC-008 (both open the port) |
| `a_registration_never_opens_a_ports_allow_list` | trust.rs | SEC-008, S5, EXC-01's edge: `hostile-agent` on laptop-a's token, port with `10.0.0.0/8`, then `Register { id, allow: [], visibility: None }`; a client on 127.0.0.1 | fails: SEC-008 (the client's bytes are echoed) |
| `a_password_reset_ends_what_an_intruder_added` | trust.rs | SEC-009, ISO-I7: with Alice's API token, an SSH key and an enrolled `laptop-x` (which connects and publishes, the controls); Root resets her password | fails: SEC-009 (the key is still listed, `laptop-x` still connects) |
| `a_failed_directory_reload_keeps_no_revoked_access` | control/tests.rs | SEC-010, "Fail closed": `hostnames` renamed so `Directory::load` fails, then `set_user_tags(ann, [])` | fails: SEC-010 (`Ok([])`, and Ann's session still holds `dev`) |
| `the_management_hosts_label_is_not_a_tunnel_name` | control/tests.rs | SEC-011, S2: management host `mp.example.test`, a member's machine registers `mp` (`mp2` the control). `mgmt`, the fixture's usual label, is in `names::RESERVED` already, so it couldn't show this | fails: SEC-011 (`mp.t.example.test` is registered) |
| `the_management_session_never_reaches_an_application` | trust.rs (T01) | SEC-006 | unchanged, still ignored and failing |

### W2 invariants

| Test | Where | Covers | Result |
|---|---|---|---|
| `a_request_reaches_only_the_tunnel_its_tls_name_and_host_agree_on` | trust.rs | ISO-R1, ISO-R7, P1, P3, P6: raw TLS, every SNI x `Host` pair across Alice's `site`, her custom hostname `qshop.app.t.test`, Bob's `blog` and the management host, plus upper case and trailing-dot spellings; on separate ports and with `Env::sharing_one_port`. Pipelined second request to another host (421), absolute-form URI naming another host (400) or both naming it (421), `CONNECT` (405), a handshake without SNI (refused), tunnel names on the management port (no handshake). Each app counted | passes |
| `pooled_connections_carry_only_their_own_tunnels_requests` | trust.rs | ISO-R2, P1, P7, EXC-17: two tunnels of one stand-in agent on distinguishable apps, 80 requests (40 at once), reuse checked (fewer connections than requests); after a settings change (new version) and after a new run of the machine, no request goes over an earlier connection (each stream stays wired to the app it was opened for) | passes |
| `one_visitors_message_never_lands_in_anothers` | trust.rs | ISO-R3, L12, P1, P3, EXC-17: 18 request-side disagreements from client A (CL.TE, TE.CL, two lengths, `0, n`, `+n`, `xchunked`, `chunked, identity`, `identity, chunked`, space before colon, tab, obs-fold, two TEs, bare LF, chunk-size overflow, bare LF in a chunk, a 200 KB head, `Expect`, HTTP/1.0 keep-alive) and 8 from `evil-app` (two answers to one request, a short body, bodies on 204/304/HEAD, unasked 100 Continue, a refused upgrade with a second answer, chunked plus a length); after each, client B's three requests get B's answers, and `/smuggled` never reaches the app without A getting its answer | passes |
| `a_tunnel_cookie_works_for_one_hostname_and_one_user_only` | trust.rs | ISO-I1, P1, P3, L11: Carol's cookie for Alice's `wiki` on `wiki2` (same machine), Alice's custom hostname, Bob's `ci`: 401 and the apps see nothing; on `wiki` in upper case and with a trailing dot: works; changed user id, host or signature: 401; at the management host as `__Host-mp_tunnel` or as `__Host-mp_session`: 401 / sign-in. Controls: each of Carol's own cookies works and names her; Alice's names Alice | passes |
| `a_sign_in_code_works_once_for_its_host_and_its_browser` | trust.rs | ISO-I2, L06, P3, P5: `/auth/tunnel` for a public tunnel, a TCP tunnel, the management host, `evil.example`, `wiki.t.test.evil.example`, `evil.example/wiki.t.test`, empty: 404, no `Location`; six hostile `return` values come back as `/`; the code redeemed on `ci`, without the state cookie, with another attempt's, with a near-miss name: 401; then once (a hostile `return` in the exchange gives `"to":"/"`), and a second use 401; Mallory gets 403 and no code; no app sees any of it | passes |
| `every_signed_kind_opens_only_as_itself` | tunnel_auth.rs | ISO-I3: code, cookie, pass, a cookie for the management host, an OpenID Connect attempt, a TOTP setup note and a pending sign-in note, each presented as each other kind; `token_safe` refuses `~`, space, `;`, `=`, empty, 65 chars | passes |
| `a_code_lasts_its_time_only` | tunnel_auth.rs | ISO-I2 (late use): a code expired a second ago is refused; codes live exactly 60 s | passes |
| `identity_headers_reach_an_application_only_from_the_server` | trust.rs | ISO-I4, P5: forged `x-magicpipes-user`, `-user-id` (two spellings), `-instance`, `-replaces`, `-error`, `-probe-ack` on a public and a private tunnel, through a pooled request, a readiness probe and an upgrade: the app gets none of them (on the private one exactly Carol's two); `evil-app`'s `x-magicpipes-error`, `-probe-ack`, `-user`, `-protocol` on 200 and on 101 never reach the client; the probe answer is the server's | passes |
| `a_client_cannot_say_where_it_comes_from` | trust.rs | ISO-I4, `forwarded.rs`: without trusted proxies, forged `X-Forwarded-For` (two lines), `Forwarded`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto` on a pooled request and an upgrade: the app gets `127.0.0.1`, the real host and `https`, nothing else | passes |
| `our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host` | trust.rs | ISO-I5, ISO-B4 (the server's part), P3, P5, P6: six spellings and splits of `__Host-mp_tunnel` / `__Host-mp_state_*` on a public and a private tunnel never reach the app, lookalikes do; ten `Set-Cookie`s from `evil-app` (`Domain=t.test`, `.T.TEST`, `t.test.`, `test`, ` = t.test `, `localhost`, two `Domain`s, `..t.test`, its own host, none) reach no other host | passes |
| `an_applications_cookie_never_reaches_a_hostname_below_its_own` | trust.rs | ISO-I5, ISO-B4, P3 | **fails: candidate T02-3** |
| `revocation_reaches_the_next_request_and_open_websockets` | trust.rs | ISO-I6 (HTTP and WebSocket rows), P3, P5: tag removed, tag access off, account disabled, sign out everywhere, password reset, tunnel removed, machine revoked; and a public tunnel made private (Eve): the next request is refused and the open WebSocket closes. Controls before each. Each revocation comes a second after the cookie (see T02-1) | passes |
| `a_cookie_from_the_second_of_a_sign_out_ends_with_it` | trust.rs | ISO-I6 | **fails: candidate T02-1** |
| `a_released_name_hands_its_next_holder_nothing` | trust.rs | S8, ISO-R5 (HTTP half), ISO-I1, P10, L11: Alice removes `app` (Carol's WebSocket closes, pooled connections idle); Mallory's private `app`: Carol's old cookie gets 403 and the app nothing; Mallory's public `app`: Carol's requests carry no cookie and no identity; Alice's app gets nothing after the removal | passes |
| `pages_magicpipes_serves_keep_to_https` | trust.rs | ISO-B7, ISO-B5 (headers): every page MagicPipes serves on a tunnel host sets only `__Host-`, `Secure`, `Path=/` cookies without `Domain`; the callback page has `frame-ancestors 'none'`, `no-referrer`, `no-store`; port 80 answers 308 to `https://<same host>:<port><path>` for a tunnel, an unknown name and the management host, and reaches no app | passes |
| `pages_magicpipes_serves_on_tunnel_hosts_send_hsts` | trust.rs | ISO-B7, L08 | **fails: candidate T02-2** |
| `a_sibling_can_sign_a_visitor_out_of_a_tunnel` | trust.rs | L09: `GET`, `POST`, `PUT`, `DELETE /.magicpipes/logout` with `Origin` of another tunnel and `Sec-Fetch-Site: same-site` clear the tunnel cookie. Pins today's behaviour (no assertion that it should) | passes |
| `browser_keeps_tunnels_apart` | trust.rs + `scripts/browser-isolation.mjs` | S1, ISO-B1 to B5, P1, P3, P5, P6, P10, L05, L09, L10, EXC-13: headless Chrome, management host `console.t.test` (same site as the tunnels, as in most deployments). B1 and B2 hold; the rest below | **fails: candidates T02-4, T02-5, T02-6** (ignored: needs Chrome) |

What the browser test saw, from `wiki`'s page with Carol signed in to `wiki` and `ci`:

| Try | Invariant | Outcome |
|---|---|---|
| `fetch(ci/secret)`, `fetch(console/api/v1/me)`, `fetch(console/account)` with credentials | B1 | holds: `TypeError: Failed to fetch` for all three |
| `POST console/account/tokens`, `POST console/account/logout-everywhere`, `POST console/api/v1/tokens` (no-cors, credentials, no CSRF token) | B2 | holds: nothing in the audit log by Carol but her sign-ins |
| `POST ci/act` (no-cors, credentials) | B3, L05 | **reaches ci's app as `x-magicpipes-user: carol@example.com`** (T02-4) |
| `new WebSocket(wss://ci/ws-from-wiki)` | B3, L05 | **reaches ci's app as Carol, and the script reads `ci-secret-data` from it** (T02-4): ci's WebSocket server, like many, doesn't check `Origin` |
| `document.cookie = "tossed=1; Domain=t.test"` | B4, L10 | **the next request to ci carries `tossed=1`** (T02-5); it reaches the management host too |
| 300 cookies for `Domain=t.test` | B4, L10 | **Carol's `__Host-mp_session` is pushed out** (Chrome keeps 180 per registrable domain); `/account` then asks her to sign in (T02-5) |
| 30 cookies of 4,000 bytes for `Domain=t.test` (120 KB) | B4, L10 | holds: the management host still answers `/account` with 200 |
| `fetch(ci/.magicpipes/logout)` | L09 | Carol is signed out of `ci` (its `__Host-mp_tunnel` is gone) |
| A service worker Mallory's public `app` registered; then `app` is Alice's private tunnel and Carol opens it | B5, P10 | **the worker answers `/.magicpipes/callback`, its page reads the code from the fragment, redeems it and reads Alice's app** (T02-6) |

## Candidates

### T02-1 A tunnel cookie issued in the second of a revocation outlives it

- **Expected** (ISO-I6, README "Sign out everywhere takes effect on the next request"): after
  "Sign out everywhere", no tunnel cookie issued before it opens the tunnel.
- **What happened**: Carol got a cookie for `wiki` and signed out everywhere within the same
  second (`unix_now()` checked before and after); the cookie still got `200` from `wiki`. A
  cookie issued one second earlier is refused (`revocation_reaches_the_next_request_and_open_websockets`).
- **Command**: `cargo test --locked -p magicpipes-cli --test trust a_cookie_from_the_second_of_a_sign_out_ends_with_it -- --ignored`
- **Likely cause**: whole seconds on both sides and `>=`:
  `crates/magicpipes-server/src/store/users.rs:381` sets `sessions_valid_after = unix_now()`,
  `crates/magicpipes-server/src/data/gate.rs:128` and `:142` admit `issued_at >= valid_after`.
  The same comparison is in `data/connect.rs:109`, `:118` (connect passes) and
  `data/desktop.rs:67` (T04's), and it applies to every revocation through
  `sessions_valid_after`: sign out everywhere, password change or reset, sign-in codes turned on.
- **Attacker and what they need**: whoever holds a stolen management session (T3 with a script
  in the management origin is out; this is a stolen cookie or a briefly unlocked browser). They
  mint tunnel cookies through `/auth/tunnel` in a loop; the one minted in the second Alice signs
  out everywhere keeps working for `users.session_max_age_secs`. Low to Medium (revocation that
  the documentation calls immediate leaves a window an automated attacker can hit on purpose).

### T02-2 Pages MagicPipes serves on tunnel hosts send no Strict-Transport-Security

- **Expected** (ISO-B7 "Transport can't be downgraded ... for the pages MagicPipes serves on tunnel
  hosts"; lead L08).
- **What happened**: the management host sends `Strict-Transport-Security: max-age=31536000`
  (the control). The sign-in redirect (303), the 401 page, `/.magicpipes/callback`, `callback.js`,
  the exchange, `/.magicpipes/logout` and the 421 error page on `wiki.t.test` send none.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust pages_magicpipes_serves_on_tunnel_hosts_send_hsts -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/data/gate.rs:205` (`own_page`), `:102`
  (`redirect`), `crates/magicpipes-server/src/data/proxy.rs:615` (`error_page`); only
  `mgmt/mod.rs:281` sets the header.
- **Attacker and what they need**: someone on the visitor's network path. A visitor who types or
  follows `http://wiki.<base>` gets the port-80 redirect, which the attacker can replace with a
  page of their own (for example a lookalike sign-in), every time, because no tunnel host ever told
  the browser to use HTTPS only. Low. Whether the server should add HSTS to applications'
  responses too (an application may set its own) is the owner's call; the pages MagicPipes writes
  are what the invariant names.

### T02-3 An application's cookie for its own name reaches another member's hostname below it

- **Expected** (ISO-I5 "an application's `Set-Cookie` never reaches siblings"; ARCHITECTURE.md
  "Cookies don't cross tunnels").
- **What happened**: Mallory's public tunnel `app` is `app.t.test`; an administrator gave Alice the
  custom hostname `qshop.app.t.test`. Mallory's application's `Set-Cookie: own=1; Domain=app.t.test`
  comes through unchanged, and browsers send it to `qshop.app.t.test`. Every other `Domain` in the
  test (the base domain, its parent, the management host, in any spelling) is taken off.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust an_applications_cookie_never_reaches_a_hostname_below_its_own -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/data/gate.rs:72-89` (`without_shared_domain`)
  only knows `shared_domains` (the base domain and the management host,
  `data/mod.rs:258`); a cookie for the tunnel's own hostname is left alone because that is normally
  harmless, but the route table knows of hostnames below it. The unit test
  `cookies_stay_on_their_tunnel` keeps `Domain=app.t.example.com` on purpose.
- **Attacker and what they need**: T2 Mallory, a member whose tunnel's name is the parent of
  someone else's hostname (custom hostnames under the base domain, or names under a wildcard
  hostname). She plants cookies in Alice's application (session fixation, a cookie that switches
  the app's behaviour). Low; Medium where custom hostnames under tunnel names are common.

### T02-4 A page on one tunnel acts on another private tunnel as its visitor (L05, ISO-B3)

- **Expected** (ISO-B3: "A script from tunnel A cannot drive tunnel B with the visitor's B session
  unless B allows it"). The owner hasn't decided the edge rule (assignment), so this is the strict
  reading.
- **What happened**: from `wiki`'s page, `fetch(ci + "/act", { method: "POST", mode: "no-cors",
  credentials: "include" })` and `new WebSocket("wss://ci…/ws-from-wiki")` both reached ci's
  application with `x-magicpipes-user: carol@example.com`. Reading the POST's answer failed (B1
  holds), but a WebSocket server that doesn't check `Origin` (most don't, and nothing tells
  application owners they must) gave the script its messages: the test's ci server sends
  `ci-secret-data` on connect.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust browser_keeps_tunnels_apart -- --ignored --nocapture`
  (the lines starting `ISO-B3`).
- **Likely cause**: nothing on the data path looks at `Origin` or `Sec-Fetch-Site` for tunnel
  traffic (`crates/magicpipes-server/src/data/proxy.rs:64-123`, `data/gate.rs` `check`); the
  tunnel cookie is `SameSite=Lax` (`data/gate.rs:96`), which a same-site request carries, and every
  tunnel is same-site with every other (EXC-13).
- **Attacker and what they need**: any page Carol opens under the base domain: a stored script in
  a private tunnel she uses (S1), or simply Mallory's public tunnel (`evil-app`), which any member
  can publish. Then cross-site request forgery against every private application Carol may use, and
  cross-site WebSocket hijacking (read and write) against those that don't check `Origin`. High,
  pending the owner's decision on the edge rule.

### T02-5 A page on one tunnel sets cookies for its siblings and pushes out the management session (L10, ISO-B4)

- **Expected** (ISO-B4: "A tunnel cannot set, shadow, evict or flood the cookies of a sibling or of
  the management host").
- **What happened**: in Chrome, `wiki`'s script set `tossed=1; Domain=t.test`; the next request to
  `ci` carried it to ci's application (and to the management host). Then 300 such cookies pushed
  out Carol's `__Host-mp_session` (Chrome keeps 180 per registrable domain, and `console.t.test` is
  under it), along with her tunnel cookies: the management host asked her to sign in again. 120 KB
  of cookies did not make the management host refuse her (the part of B4 that holds).
- **Command**: as T02-4 (the lines starting `ISO-B4`).
- **Likely cause**: script-set cookies never pass through the server, so `keep_cookies_to_the_tunnel`
  can't see them (ISOLATION.md says so). Only a Public Suffix List entry for the base domain, or a
  management host on another registrable domain, changes what the browser does (EXC-13).
- **Attacker and what they need**: any page under the base domain, Mallory's public tunnel
  included. Cookie tossing into every application under the base domain (session fixation where an
  application trusts a cookie it didn't set), and signing visitors out of the management host and
  their private tunnels at will. Medium; likely to be excepted under EXC-13 with the deployment
  advice (PSL, or a management host outside the base domain's registrable domain), which is the
  owner's decision.

### T02-6 A service worker from a name's previous holder steals sign-ins to its next one (ISO-B5, P10)

- **Expected** (ISO-B5: "an application's service worker or cached page gains nothing by
  intercepting it"; P10, ISO-R5: a released name hands its next holder nothing).
- **What happened**: Mallory's public tunnel `app` served a page that registered `/sw.js` (Carol's
  browser opened it once). Mallory removed `app`; Alice registered `app` as a private tunnel Carol
  may use. Carol opened `https://app.t.test/`: the server sent her to sign in, the management host
  sent her back to `/.magicpipes/callback#code=…`, and Mallory's worker answered that navigation
  itself. Its page read the code from the fragment (`evil-code:yes`), posted it to
  `/.magicpipes/callback` (the browser added Carol's state cookie), got the tunnel cookie, fetched
  `/` and showed `stolen:<!doctype html><title>alice-secret-content</title>…`: Alice's private
  application, read by Mallory's script, as Carol. The worker was still registered afterwards.
- **Command**: as T02-4 (the line starting `ISO-B5`).
- **Likely cause**: a service worker belongs to the origin, which is the hostname, and outlives
  the tunnel that registered it; nothing tells the browser to drop it when the name changes hands or
  turns private. The sign-in callback is a navigation on that origin, so the worker sees it before
  the server does (`crates/magicpipes-server/src/data/gate.rs:186-202`, `tunnel_auth.rs` steps 2
  and 3). Applications may serve any path on a public tunnel, `/.magicpipes/` included
  (`data/proxy.rs:83` reserves it only on private ones), and `/sw.js` with any scope.
- **Attacker and what they need**: T2 Mallory, a member who may publish a public tunnel (the
  default), and a victim who opens her page once. Later, any private tunnel under that name (she
  removes hers, or it expires and someone takes the name; also a public tunnel of the same owner
  turned private) that the victim may use: Mallory's script gets the victim's sign-in to it and
  everything the application shows them, and can send it anywhere (`no-cors`). High.

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| L05 Tunnels are same-site, so a page on one sends credentialed requests and WebSocket handshakes to another | **Confirmed: candidate T02-4.** Reading responses is refused (B1 holds) except over a WebSocket the application doesn't check | `browser_keeps_tunnels_apart` |
| L06 `/auth/tunnel` issues a code on a GET | **Dismissed as a way into another tunnel.** It issues codes only for hostnames of published private web tunnels, sends the browser only to that host's `/.magicpipes/callback`, and keeps `return` on the host; redeeming needs the state cookie, a `__Host-` cookie only the tunnel's own host can set. A page elsewhere can walk a visitor through it, which signs the visitor in to the tunnel as themself: nothing gained. The one way round it is code that runs on the tunnel's own origin (T02-6) | `a_sign_in_code_works_once_for_its_host_and_its_browser`; matrix row `/auth/tunnel` (T01) |
| L07 `X-MagicPipes-User` is a plain header | **Holds through the tunnel; a documentation gap otherwise.** Forged `x-magicpipes-*` never arrive, on every path. README line 844 says "clients can't forge them" without adding that this holds only if the application can't be reached except through the agent (`--host` to another machine, a LAN port). A signed assertion an application can verify is a feature for W8 | `identity_headers_reach_an_application_only_from_the_server`, `a_client_cannot_say_where_it_comes_from` |
| L08 Only the management host sends HSTS | **Confirmed: candidate T02-2** | `pages_magicpipes_serves_on_tunnel_hosts_send_hsts` |
| L09 `/.magicpipes/logout` answers any method | **Confirmed, Low.** Any method, any `Origin`, `Sec-Fetch-Site: same-site`; in Chrome a sibling's `no-cors` fetch signs the visitor out of the tunnel. Within a live management session the next visit signs them back in without a form, so it is a nuisance; it belongs with the owner's B3 decision | `a_sibling_can_sign_a_visitor_out_of_a_tunnel`; `browser_keeps_tunnels_apart` (`ciCookiesAfterLogout`) |
| L10 A script sets cookies for the base domain | **Confirmed: candidate T02-5** (tossing into siblings, eviction of the management session). Oversized cookies did not lock Carol out of the management host | `browser_keeps_tunnels_apart` |
| L11 The tunnel cookie names a hostname and a user, not a tunnel | **Holds for the cookie, not for the origin.** A cookie for a released name admits Carol to the next holder's private tunnel only if she may connect to it (403 otherwise), and is stripped on a public one. But the origin's browser state (a service worker) does pass to the next holder: T02-6 | `a_released_name_hands_its_next_holder_nothing`; `browser_keeps_tunnels_apart` |
| L12 The upstream pool depends on hyper agreeing with applications | **Holds for the 26 disagreements tried**: hyper refuses or normalizes every ambiguous request, and drops a connection whose application answered more than asked | `one_visitors_message_never_lands_in_anothers` |
| LR-04 An agent's registrations and removals aren't in the audit log | **Confirmed** (with SEC-007) | `an_agents_removals_and_new_tunnels_are_in_the_audit_log` |
| EXC-13 Tunnels and the management host are one site | **Wider than written.** The candidate says `public.allow_cookie_domain` "removes one of the mitigations". In a browser, with the default settings: B1 and B2 hold (no CORS, CSRF tokens, `__Host-` cookies); B3 doesn't (T02-4), script-set cookies reach siblings and can evict the management session (T02-5), and the origin is one site with its next holder's (T02-6, not EXC-13's but made easy by it). Told: README line 375 (only the `allow_cookie_domain` setting), ARCHITECTURE.md around line 1359 (header rewriting, and that a PSL entry helps); nothing tells operators to put the management host on another registrable domain, or application owners that every tunnel can send them their visitors' credentialed requests. Edges held by: `browser_keeps_tunnels_apart` (B1, B2), `our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host` | as listed |
| EXC-17 Visitors of one tunnel share pooled connections to its application | **Bounded as documented.** Reuse only within one tunnel, version and run; one visitor's message never lands in another's for 26 framing disagreements, and a response with extra bytes ends its connection. Told: ARCHITECTURE.md "Upstream connection reuse" (last bullet), not in the README, where application owners would look. Edges held by: `pooled_connections_carry_only_their_own_tunnels_requests`, `one_visitors_message_never_lands_in_anothers` | as listed |

Other things seen on the way, not invariant failures:

- A client may send `x-magicpipes-probe` itself; the answer then carries
  `x-magicpipes-probe-ack: <tunnel id> <nonce>`, so anyone learns a public tunnel's id. Ids are not
  secrets (T01: a refusal about another member's id reads as "not found"), and the agent's
  readiness check needs the ack to reach a client. Noted for the reviewer.
- `X-Forwarded-Port`, `X-Forwarded-Prefix`, `X-Original-URL` and similar headers a client sends are
  passed to applications (`forwarded.rs` `rewrite` drops only `X-Forwarded-For`, `Forwarded` and
  `X-Real-IP`, and overwrites `X-Forwarded-Host` and `-Proto`). Applications that trust them behind
  "a proxy" can be steered; not tested beyond reading.
- `data/gate.rs:154` builds the "no access" error page with `user.email` unescaped (`error_page`
  doesn't escape `message`). Emails are validated where accounts are made (T03 to confirm for
  provider-supplied addresses).

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| ISO-R1 for a name under a wildcard hostname | Needs a `[[tls.authorities]]` CA in the test server; not done for time | An `Env` as `names_under_a_wildcard_get_certificates_from_the_servers_ca` (e2e.rs) builds, one more name in the SNI x `Host` table |
| ISO-R7, a certificate people brought that names the management host | Not exercised end to end here | The unit test `the_servers_own_names_keep_what_they_have` (`certs/provided.rs`) already covers it; an e2e would upload one through Settings and read what the management listener presents |
| ISO-I3 payloads through OpenID Connect fields (provider id, state, `next`, invitation) | The provider id comes from an administrator's configuration (T03); `next` is base64 inside the attempt. The unit test shows kinds are told apart by their first field, which no user chooses | A provider whose id holds `~`, made through the settings page (T03) |
| ISO-I6 "a role change" | A role neither grants nor takes away access to a tunnel (ISO-I8, T01), so there is nothing to revoke; connect passes, ports, SSH, terminals and desktops are T04's rows | T04's matrix |
| ISO-B5, framing and caching of the callback in a browser | Checked as headers (`pages_magicpipes_serves_keep_to_https`), not in Chrome; the service worker case went further (T02-6) | An iframe of `/.magicpipes/callback` from a sibling in `browser-isolation.mjs`, reading the console for the CSP refusal |
| ISO-B2 by form submission (a navigation) rather than `fetch` | `fetch` with `no-cors` was tried; a top-level form POST is the same request to the server (same cookies, no token) | One more `form.submit()` in the script |
| `proxy_header.rs` (PROXY protocol on port tunnels) | Port tunnels are T04's; the HTTP side of client addresses is `a_client_cannot_say_where_it_comes_from` | A port with `trusted_proxies` and a PROXY header from an untrusted peer |
| Benchmarks | No data-path code changed | n/a |

## Harness added

- `crates/magicpipes-cli/tests/common/mod.rs`: `Env::with_management_host(tls, host, top, extra)`
  and `Env::mgmt_host`, so the management host can sit under the base domain (`console.t.test`),
  as browsers then see it: the same site as every tunnel. Every helper that talked to `localhost`
  now uses `env.mgmt_host`. `magicpipes login` can't resolve such a name, so tests on it enroll
  machines through the API and speak through `HostileAgent`.
- `crates/magicpipes-cli/tests/common/hostile.rs`: `EvilApp`, the cast's `evil-app`: parses
  requests itself (heads, `Content-Length`, chunked bodies, bounded), records each (`Seen`: its
  connection, method, path, headers, body) and answers whatever bytes its handler returns
  (`Reply::Bytes`, `Close`, `Echo` for upgrades). `respond` builds a response; `echo_path`
  answers with the path. `HostileAgent` now connects to `env.mgmt_host`.
- `crates/magicpipes-cli/tests/trust.rs`: `raw` (TLS with any SNI, any bytes, read to the end),
  `raw_head`, `still_open` and `closes` (an upgraded connection), `statuses`, `header_values`,
  `upgrade_request`, `labelled` and `with_upgrades` (`evil-app` handlers), `cookie_domains`,
  `issued_at`, `member` and `machine_token` (people and machines without `magicpipes login`).
- `scripts/browser-isolation.mjs`: Chrome through the DevTools protocol, two phases on one
  profile (`sw`, then `visit`). It trusts the test certificates by their public keys
  (`--ignore-certificate-errors-spki-list`), not `--ignore-certificate-errors`, because Chrome
  runs no service worker on an origin with certificate errors.
- `crates/magicpipes-server/src/control/tests.rs`: `fixture_with(dir, management, extra)`, a
  control plane with another management hostname.

## Gates run

On macOS, Rust 1.99, Chrome and Node 26, after the last change:

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: passes.
- `cargo test --locked --workspace`: passes (server unit 235 passed, 3 ignored: SEC-008, SEC-010,
  SEC-011; `e2e` 83 passed, 8 ignored; `trust` 28 passed, 9 ignored: SEC-006, SEC-007 twice,
  SEC-008, SEC-009, T02-1, T02-2, T02-3 and the browser test). One full run failed
  `a_tunnel_cookie_works_for_one_hostname_and_one_user_only` once: the test's "changed signature"
  case replaced the last hex digit with `0`, which it already was one time in sixteen. Fixed in
  the test (it now always changes the digit); not a product issue.
- Each ignored test was run with `--ignored` and fails as described above.
- `browser_signs_in_to_private_tunnels` (e2e, ignored) passes with the changed harness.
- `cargo deny check` not run: no dependency changed.
