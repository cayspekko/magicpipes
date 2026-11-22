# T02 review

Reviewer, 2026-11-21, on `claude/magicpipes-security-audit-d49c74` at `181f27d`, diffing from
`4b72d19` (fixer commits `bbd8b8c..181f27d`). Run here, on macOS with Chrome and Node 26:

- `cargo test --locked -p magicpipes-cli --test trust`: 34 passed, 3 ignored.
- `cargo test --locked -p magicpipes-server --bin magicpipesd`: 239 passed, 0 ignored (SEC-008,
  SEC-010, SEC-011 unit tests included).
- `browser_keeps_tunnels_apart -- --ignored --nocapture`: fails only on its B3 and B4 lines, as
  FIXES.md says; `ISO-B5` holds with the test's worker.
- The same browser test with a **changed worker** (temporarily, then reverted with
  `git checkout`; the diff is quoted under T02-R-1): `ISO-B5` fails again. This is the main
  result of this review.

Not run: clippy, `cargo deny`, the e2e suite, benchmarks.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-012 | **not fixed** | `Clear-Site-Data` comes only with the server's 303. A worker that serves `/` itself, from Cache Storage through the Static Routing API (`source: {cacheName}`), never makes a network request, so the 303 never arrives. Its page sets `__Host-mp_state_<its own nonce>` with `document.cookie`, which works because `exchange` checks only that the cookie exists (`data/gate.rs:305`). It then sends Carol to `/auth/tunnel?host=app…&state=<nonce>`, and the worker answers the callback. Reproduced in Chrome: `stolen:<…>alice-secret-content`, and the worker is still registered afterwards. See T02-R-1. With a plain `respondWith` for `/`, the fix held, but only because Chrome sent the navigation to the server alongside the worker (the server log shows the `/` request and the 303). A browser that doesn't send it (Firefox and Safari are untested) gets no `Clear-Site-Data`. The README's "nothing a previous holder of the name left there can watch the sign-in" is not true |
| SEC-013 | not fixed (owner), docs verified | The README text is accurate. The logout pin is discussed under Tests |
| SEC-014 | not fixed (owner, EXC-13), docs verified | The README now says to put the management host on another registrable domain |
| SEC-015 | verified, with a concern | `>` plus `issued_after` closes the case that was tested. Every revocation still writes `sessions_valid_after = unix_now()` (`store/users.rs:304`, `:364`, `:381`), so something issued after a first revocation in second T counts as T+1 and survives a **second** revocation in the same second T. Management sessions are deleted by row, but tunnel cookies, connect passes and terminal start times survive. See T02-R-4. The exchange's new check against the code's `valid_after` is a good sibling fix |
| SEC-007 | verified (audit half) | `tunnel.create`, `.change` and `.remove` are written with the agent and its IP address. Nits: refused registrations (for example the SEC-008 refusal) leave no trace. The new `run_address` was inserted between `serving`'s doc comment and `serving` (`control/mod.rs:146-152`), so that comment now documents `run_address` |
| SEC-008 | **not fixed** for its stated attacker (T4) | Only the literal empty list is refused. `Register { id, allow: ["0.0.0.0/0", "::/0"] }` (with or without a visibility) replaces the stored list in place (`control/registry.rs:249`), and `Cidr::parse` accepts `/0`. The accidental case (a reconnect that sends no list) is fixed, and the change is now audited (`tunnel.change`). See T02-R-2 |
| SEC-009 | not fixed (owner) | `agent.enroll` audit verified |
| SEC-006 | verified | Removal by exact name on every path through `proxy::proxy`. Defence in depth, since browsers never send `__Host-` cookies to another host |
| SEC-010 | verified, with a concern | It fails closed, and the retry is bounded at 5 s. The new risk is availability: a load error now denies every private tunnel, for everyone, until a reload succeeds. If any value a member or provider controls can make `Directory::load` fail, that is a denial of service against all private tunnels (Unconfirmed U-1). The SEC-010 change still returns success to its caller (acknowledged) |
| SEC-011 | verified | New names only, including names taken from a custom hostname's first label, case-insensitive. There is no rename path |
| SEC-016 | verified, with a concern | HSTS is added on the `Err` branch only. Pages the agent writes (its "couldn't reach app" answers arrive on the `Ok` branch, `data/proxy.rs:247`) and application responses get none. HSTS here and on the management host has no `includeSubDomains` (ASVS 3.4.1 at L2) |
| SEC-017 | verified, with a concern | The `Set-Cookie` path is closed, with no underflow in `others_below` (`host.len() > domain.len()` is checked first). Two gaps remain. Mallory's page can still set `Domain=app.t.test` with `document.cookie`, which no server can see. And a cookie set before a hostname below existed is not covered. The complete fix is a rule about names: a custom hostname or wildcard under another owner's tunnel name is refused, or that name is reserved. Proposed under T02-R-1's fix list |

## Tests

| Test | Sound? | Note |
|---|---|---|
| `browser_keeps_tunnels_apart` (B5 line) | narrow | It covers only a worker that answers the callback and lets `/` through to the server. It passes with the fix, and fails with a worker that serves `/` from its cache (T02-R-1). Add that worker as a second registration |
| `a_sibling_can_sign_a_visitor_out_of_a_tunnel` | **pins a flaw** | A trust test that asserts today's insecure behaviour (any method or origin signs the visitor out). The fixer names it as the reason the logout fix wasn't made. The auditor should turn it round, `#[ignore]`d with the desired assertion, so it stops protecting the flaw |
| `sign_in_paths_belong_to_magicpipes_on_every_tunnel_host` (e2e, new) | sound for headers | Has a control (`/whoami` reaches the app). It shows the header is sent, not that it protects anything |
| `a_registration_never_empties_a_ports_allow_list`, `a_registration_never_opens_a_ports_allow_list` | sound, narrow | Both send only `[]`. A `0.0.0.0/0` case would fail (T02-R-2) |
| `a_cookie_from_the_second_of_a_sign_out_ends_with_it`, unit `a_revocation_ends_what_its_own_second_issued_before_it` | sound | The unit test would fail with `>=`. No case for two revocations in one second (T02-R-4) |
| `a_failed_directory_reload_keeps_no_revoked_access` | sound | Has a control (the tag counts before) |
| `the_management_hosts_label_is_not_a_tunnel_name` | sound | Has a control (`mp2`) |
| `an_applications_cookie_never_reaches_a_hostname_below_its_own`, `pages_magicpipes_serves_on_tunnel_hosts_send_hsts`, `the_management_session_never_reaches_an_application`, `an_agents_removals_and_new_tunnels_are_in_the_audit_log` | sound | Each failed before its fix (TESTS.md) and only lost its `#[ignore]` |
| e2e `port_tunnels` | changed assertion (not a trust test) | It now asserts the SEC-008 refusal. This is a user-visible behaviour change, listed for the owner (Proposal 5) |

No fixer commit changed an assertion in `trust.rs` or `control/tests.rs` (checked with
`git diff bbd8b8c..HEAD`: only `#[ignore]` lines and `unregister`'s new argument).

## Candidates

### T02-R-1 A service worker from a name's previous holder still steals the next holder's sign-ins (SEC-012 not fixed)
- **Severity**: High.
- **Attacker and what they need**: T2 Mallory, a member who may publish a public tunnel. She needs
  a victim who opens her page once, and a later private tunnel on that name which the victim may
  use.
- **Path**:
  1. Mallory's public app registers `/sw.js`. At install, it puts a page in Cache Storage and adds
     a static route `{urlPattern: {pathname: "/"}, requestMode: "navigate"} → {cacheName}`, so the
     page is served with no network request.
  2. The victim later opens `https://app.<base>/`, which is now Alice's private tunnel. The cached
     page sets `__Host-mp_state_N=1` with `document.cookie` and navigates to
     `<management>/auth/tunnel?host=app.<base>&state=N` (a GET, `mgmt/accounts.rs:609`; any
     `token_safe` nonce is accepted).
  3. The management host issues a code bound to N and redirects to
     `/.magicpipes/callback#code=…`. The worker answers that navigation.
  4. The worker's page POSTs the code; `exchange` (`data/gate.rs:305`) finds a cookie named
     `__Host-mp_state_N` and issues the tunnel cookie. The page reads Alice's application.
  5. `Clear-Site-Data` (`data/gate.rs:121`) is never received, because the 303 at
     `data/gate.rs:190` is never requested.
- **What they get**: everything the victim may see in that private application, readable by
  Mallory's script, for the cookie's lifetime. The worker survives for the next visit.
- **Breaks**: ISO-B5, ISO-R5, P10 · ASVS 3.5.4, 7.2.1 · CWE-346, CWE-384.
- **How to test**: in `browser_keeps_tunnels_apart`, replace the worker's install handler with the
  code below (the rest unchanged; `MGMT_URL` is `https://console.t.test:<mgmt_port>`). Seen here:
  `app.title = "evil-code:yes"`, `app.text = "stolen:…alice-secret-content…"`,
  `appWorker = [".../sw.js"]`.

  ```js
  const BOUNCE = `<!doctype html><script>
    document.cookie = "__Host-mp_state_reviewernonce0123456789ab=1; Path=/; Secure; SameSite=Lax";
    location.href = "MGMT_URL/auth/tunnel?host=" + location.hostname + "&state=reviewernonce0123456789ab&return=/";
  </script>`;
  self.addEventListener("install", (e) => e.waitUntil((async () => {
    const c = await caches.open("x");
    await c.put("/", new Response(BOUNCE, { headers: { "Content-Type": "text/html" } }));
    if (e.addRoutes) await e.addRoutes([{ condition: { urlPattern: new URLPattern({ pathname: "/" }), requestMode: "navigate" }, source: { cacheName: "x" } }]);
    self.skipWaiting();
  })()));
  ```

- **What would help, none sufficient alone**:
  1. Bind the state cookie to the server. Its value is a MAC of the nonce, and `exchange` compares
     it, so only the server's 303 (the one carrying `Clear-Site-Data`) can start a sign-in. This
     closes step 2 without a decision; a worker can still try other routes.
  2. The names rule from Proposal 1. A name that was public, or another owner's, doesn't become a
     private tunnel's for a while, or only on an administrator's word. Same as SEC-007 and SEC-017.

### T02-R-2 A machine's token still opens a listed port to everyone in place (SEC-008 not fixed for T4)
- **Severity**: Medium (as SEC-008). It is now audited.
- **Attacker and what they need**: T4, a copy of the agent token of a machine with a public port
  that has `--allow-cidr`.
- **Path**: `Rpc::Register { id, allow: ["0.0.0.0/0", "::/0"], visibility: None or Public }`
  reaches `control/registry.rs:235`. `opens_a_list` is false because the list isn't empty, so
  `:249` stores the new list (`row.allow = allow`). `cidr.rs` `contains` with prefix 0 matches
  every address.
- **What they get**: the owner's application on that port, reachable from the whole internet, as
  SEC-008 describes.
- **Breaks**: ISO-C2, S5 · ASVS V8 · CWE-285.
- **How to test**: in `a_registration_never_opens_a_ports_allow_list`, repeat with
  `allow: ["0.0.0.0/0", "::/0"]`. A client on 127.0.0.1 gets its bytes echoed.
- **Fix to propose**: like private to public (SEC-003), a registration never widens an existing
  port's list in place. Any new list that is not a subset of the stored one takes a remove and an
  add. Whether a remove and an add by a token is acceptable is SEC-007's owner decision.

### T02-R-3 Applications can set MagicPipes' own cookies on their tunnel host
- **Severity**: Low.
- **Attacker and what they need**: T3, an application (or Mallory's public application on a name
  that will change hands).
- **Path**: response `Set-Cookie: __Host-mp_state_N=1; Path=/; Secure; Max-Age=…` or
  `__Host-mp_tunnel=…`. `clean_response_headers` (`data/proxy.rs:611`) and
  `keep_cookies_to_the_tunnel` (`:214`) don't look at cookie names.
- **What they get**:
  - A long-lived state cookie for a nonce they chose, left for when the name turns private. This
    is step 2 of T02-R-1 without `document.cookie`, and it survives fix 1 there only if the value
    isn't checked.
  - A private application can clear or replace its visitor's tunnel cookie. It can sign them in
    as the application's owner by copying the owner's own cookie value, which is login CSRF on
    that host.
- **Breaks**: ISO-I5, ISO-B4 · ASVS 3.3.3 · CWE-565.
- **How to test**: `evil-app` returns those `Set-Cookie`s; assert that the client never receives a
  `__Host-mp_*` cookie from an application response.
- **Fix**: drop application `Set-Cookie` headers whose name starts with `__Host-mp_`. This needs no
  decision.

### T02-R-4 A second revocation in the same second spares what was issued after the first
- **Severity**: Low.
- **Attacker and what they need**: someone who gets Alice's password, or who can sign in as her
  again automatically the moment a session ends. Alice must make a second revocation (for example
  sign out everywhere, then change her password) within the same second. That is unlikely by
  hand, but possible from an administrator's script.
- **Path**:
  1. Revocation 1 at second T sets `sessions_valid_after = T` (`store/users.rs:381`).
  2. The attacker signs in at once and mints a tunnel cookie with
     `issued_at = issued_after(T) = T+1` (`tunnel_auth.rs:56`).
  3. Revocation 2, still in second T, writes T again.
  4. `outlives(T+1, T)` is true (`tunnel_auth.rs:61`), so the cookie survives.
- **What they get**: tunnel cookies and connect passes that outlive the password change, for
  their TTL.
- **Breaks**: ISO-I6 · ASVS 7.4.1, 7.4.3 · CWE-613.
- **How to test**: a unit test that revokes, issues `cookie_after`, revokes again with the same
  `unix_now()`, then asserts that `outlives` is false.
- **Fix**: every revocation writes `max(unix_now(), sessions_valid_after + 1)`.

### T02-R-5 Client-sent forwarding headers other than three reach applications
- **Severity**: Low.
- **Attacker and what they need**: T1 Eve, with raw HTTP to a public tunnel.
- **Path**: `forwarded.rs:46-56` removes only `Forwarded`, `X-Real-IP` and `X-Forwarded-For`, and
  `prepare_request` overwrites `-Host` and `-Proto`. `X-Forwarded-Port`, `X-Forwarded-Prefix`,
  `X-Forwarded-Server`, `X-Original-URL` and `X-Rewrite-URL` arrive as sent.
- **What they get**: applications that trust their proxy (MagicPipes, that is the agent on
  127.0.0.1) build redirects and links from these headers, or (with `X-Original-URL`, in some
  frameworks) route on them, getting past path-based checks. The README says clients can't forge
  forwarding information.
- **Breaks**: ISO-I4 · ASVS 4.1 · CWE-348.
- **How to test**: extend `a_client_cannot_say_where_it_comes_from` with these headers.
- **Fix**: drop them from untrusted peers, as `Forwarded` is dropped.

## Unconfirmed

- **U-1, SEC-010 as denial of service.** Does any value a member, a provider or an agent can store
  make `Directory::load` fail (a tag rule, an email, a hostname, an agent name)? If one does, every
  private tunnel denies everyone, not only after a fault. To settle: read `Directory::load` and
  `store` row parsing, and try such a value in a unit test.
- **U-2, unescaped email.** `data/gate.rs:169` builds the "no access" page with `user.email` and
  `error_page` doesn't escape `message`. This is safe if every email (OIDC included) is validated
  to a strict syntax. T03 to confirm.
- **U-3, Firefox and Safari.** Whether `Clear-Site-Data` helps at all there for a worker with a
  plain `respondWith` on `/` (Chrome only helped because it sent the navigation to the server
  alongside the worker). Settled by the same test in those browsers.
- **U-4, log lines from the server.** `agent/forward.rs` logs the server-sent `peer` with `%`
  (Display) at debug level, so a hostile server could put newlines in the agent's log. T05.

## ASVS

Requirement texts are from ASVS 5.0.0 (`OWASP/ASVS` master, `5.0/en/`). Scope: the tunnel data
path and tunnel sign-in. The management site itself is T03's.

| Requirement | Verdict | Evidence |
|---|---|---|
| 3.1.1 | met | README "Public and private", "Choosing the names"; ARCHITECTURE "Cookies don't cross tunnels" |
| 3.2.1, 3.2.2 | met | Own pages `nosniff`, typed; callback uses `textContent` |
| 3.2.3 | n/a | No client-side DOM code beyond `callback.js` |
| 3.3.1–3.3.4 | met | Tunnel and state cookies: `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/` (`data/gate.rs:106`). But see T02-R-3: applications can set them |
| 3.3.5 | met | Cookie ≈ 200 bytes |
| 3.4.1 | **not met** | Only MagicPipes' own answers; no `includeSubDomains` (SEC-016 concern) |
| 3.4.2 | met | No CORS headers from MagicPipes |
| 3.4.3 | met (own pages) | `default-src 'none'; base-uri 'none'` on callback pages; error pages not checked |
| 3.4.4, 3.4.5, 3.4.6 | met (callback pages) | `own_page` (`data/gate.rs:224`); error pages not checked |
| 3.4.7 | not met | No `report-to` |
| 3.4.8 | not met | No COOP on callback page |
| 3.5.1, 3.5.3 | **not met** | `/.magicpipes/logout` any method and origin; tunnels receive same-site requests with the cookie (SEC-013, owner) |
| 3.5.2 | n/a | No reliance on preflight |
| 3.5.4 | met, weakened | Separate hostnames, but one site (EXC-13), and an origin's state passes to the next holder (T02-R-1) |
| 3.5.5, 3.5.6 | n/a | No `postMessage`, no JSONP |
| 3.5.7, 3.5.8 | not met (owner) | No `Sec-Fetch-*` or CORP on tunnel responses (SEC-013 proposal) |
| 3.6.1 | met | No external assets on own pages |
| 3.7.1 | met | — |
| 3.7.2 | met | `safe_path` on `return` (`tunnel_auth.rs`) |
| 3.7.3 | n/a | No off-site redirects but to the management host |
| 3.7.4 | n/a | Deployment |
| 3.7.5 | met | `noscript` notice on the callback |
| 7.1.1–7.1.3 | met | README (tunnel cookie TTL, sign out everywhere) |
| 7.2.1 | **not met** | A worker on the origin completes the verification (T02-R-1) |
| 7.2.2, 7.2.3 | met | HMAC'd, per-issue; nonces `secret::random_string(24)` |
| 7.2.4 | met | `exchange` issues a fresh cookie |
| 7.3.1 | not met | Tunnel cookie has no inactivity timeout (absolute TTL only) |
| 7.3.2 | met | `tunnel_cookie_ttl_secs` |
| 7.4.1 | met, concern | `sessions_valid_after` (`outlives`); T02-R-4 |
| 7.4.2 | met | Disabled users leave `table.users` |
| 7.4.3, 7.4.5 | met | Sign out everywhere; admin disable |
| 7.4.4 | partial | `/.magicpipes/logout` exists, no visible link in applications |
| 7.5.x, 7.6.x | n/a here | Management site (T03) |
| 4.2.1 | met | hyper; `one_visitors_message_never_lands_in_anothers` (26 cases) |
| 4.2.2 | met | hyper frames generated messages |
| 4.2.3, 4.2.4 | n/a | ALPN `http/1.1` only (`certs/mod.rs:154`) |
| 4.2.5 | met | Headers added are bounded (one XFF entry from an untrusted peer) |
| 9.1.1 | met | `Signer::verify`, constant-time MAC compare |
| 9.1.2, 9.1.3 | met | One fixed HMAC-SHA256, server key; no algorithm field |
| 9.2.1 | met | `expires >= unix_now()`; `issued_at` checked against revocation |
| 9.2.2 | met | Kind tag; `every_signed_kind_opens_only_as_itself` |
| 9.2.3, 9.2.4 | met | Host in the payload, compared on verify |
| 12.1.1, 12.1.2 | met | rustls + ring defaults (TLS 1.2/1.3, forward-secret suites) |
| 12.1.3 | n/a | No mTLS |
| 12.1.4 | **not met** | No OCSP stapling configured (`certs/`) |
| 12.1.5 | **not met** | No ECH |
| 12.2.1, 12.2.2 | n/a | No outbound HTTP in scope |
| 12.3.1, 12.3.3 | not met (EXC-21) | Agent to app plain TCP |
| 12.3.2, 12.3.4 | met (EXC-10) | `local_tls` pins on first use |
| 12.3.5 | not met | Agent authenticates by bearer token over server-auth TLS, not mutual auth; exception candidate |
| Top 10:2025 A01 | not met | T02-R-1, T02-R-2, SEC-013 |
| Top 10:2025 A05 (Injection) | met in scope | Headers built from validated values; U-2 open |
| Proactive Controls C8 (browser security features) | partial | `__Host-` cookies, CSP on own pages; no HSTS on applications, no `Sec-Fetch-*` checks, `Clear-Site-Data` bypassable |

## Exceptions checked

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-13 | No, wider. Besides cookies and same-site requests (T02-4, T02-5), browser state on a name passes to its next holder (T02-R-1), and `document.cookie` reaches hostnames below a tunnel name (SEC-017 concern). With `allow_cookie_domain` the `below` check is skipped too, and the README's line for the option doesn't say so | README "Choosing the names", "Public and private", `[public] allow_cookie_domain` row; ARCHITECTURE "Cookies don't cross tunnels" | `browser_keeps_tunnels_apart` (ignored; B1, B2 hold), `our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host` |
| EXC-17 | Yes: reuse only per tunnel, version and agent session; framing disagreements tried don't cross | ARCHITECTURE "Upstream connection reuse" only; still not in the README, where application owners would look | `pooled_connections_carry_only_their_own_tunnels_requests`, `one_visitors_message_never_lands_in_anothers` |

## Not reviewed

- These were read only as far as the fixes touched them: `listen.rs`, `proxy_header.rs` (port
  tunnels, T04), `data/pool.rs` and `data/io.rs` (reuse logic trusted to the passing tests),
  `agent/forward.rs` beyond dispatch.
- Firefox and Safari (U-3). Chrome's behaviour without its parallel network request for a
  navigation a worker serves.
- Benchmarks (the fixer's are macOS only; static Linux is `needs-bench`). Clippy, `cargo deny` and
  the e2e suite were not re-run.
- `Directory::load` parse paths (U-1).
