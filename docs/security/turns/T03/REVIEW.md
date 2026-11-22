# T03 review

Security reviewer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` at `5b63039`, diffed
from the base `a0acd18` (product changes read as `git diff 520b380..HEAD`). No file but this one
changed. Paths are under `crates/magicpipes-server/src/` unless they name a crate.

What I ran myself (macOS, Chrome installed):

- `cargo test --locked -p magicpipes-server --bin magicpipesd`: 252 passed, 1 ignored (SEC-023).
- `cargo test --locked -p magicpipes-cli --test trust`: 45 passed, 6 ignored.
- `cargo test --locked -p magicpipes-cli --test e2e` for `a_sign_in_clears_a_browser_once_per_tunnel`,
  `a_confirmed_address_gets_its_domains_tag_at_once`, `port_tunnels`: all pass.
- `cargo test --locked -p magicpipes-cli --test trust browser_a_names_previous_holder -- --ignored
  --test-threads 1`: passes (both workers, Chrome, one run).

Not run by me: clippy, `cargo deny`, the other `browser_*` tests, `scripts/bench`.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-012 | **verified, with a concern** (only what needs no decision) | The `Plain` and `Cached` workers gain nothing in Chrome; the state cookie is a MAC (`tunnel_auth.rs` `Signer::state`), only a `navigate`/`document` request starts a sign-in (`data/gate.rs:164`), and a `Service-Worker` update check gets a worker that removes itself (`data/gate.rs:221`). **Concern, T03-R-1**: every one of these measures sits *behind* the tunnel-cookie check (`data/gate.rs:203`), and the tunnel cookie is bound to the host, not the tunnel (`cookie_after`, `verify_cookie`). A visitor still holding a cookie from an earlier private tunnel on the name is admitted to the next one at once, with no redirect, no `Clear-Site-Data` and no worker replacement, so a public holder's worker left in between reads the new private tunnel. The fixer's "Still gets through" list doesn't name this. The `Relay` worker's hang is unexplained (Unconfirmed U-1) |
| SEC-019 | verified | `drop_our_set_cookies` (`data/gate.rs:72`) drops every spelling I tried: trimmed names, nameless `=__Host-…` and bare `__Host-…`, case-folded `__host-`; it runs on every proxied response, 101s included (`data/proxy.rs:213`). The exchange compares the state value in constant time (`data/gate.rs:405`). A script's `document.cookie` can still create a `__Host-mp_state_N` cookie but not its MAC; nonce and MAC are bound to the lower-cased host |
| SEC-008 | verified | `cidr::narrows` and `Cidr::within` (`magicpipes-core/src/cidr.rs`) are right for the cases I tried (`/0`, two halves, a mapped v4 network, a list across families). The server keeps the stored list and audits `tunnel.allow_kept`; an unreadable stored list counts as "widens" (fails closed). Private-to-public is still refused before this point (`control/registry.rs:207`). The CLI check gives honest users the refusal |
| SEC-022 | verified, with a concern | Both limiters now keep throttled or blocked entries and count overflow in 4,096 keyed buckets. Concern (T06): in `FailureLimiter` a bucket is a whole IPv4 /24 or IPv6 /48 *hashed together with other networks*, and a blocked bucket is a full password lock-out, not a slow-down. An attacker who keeps the table full and fails from about 34,000 random /24s (coupon collector over 4,096 buckets) blocks password sign-in for every client not already in the table for 5 minutes at a time. That costs 100,000+ failures per 5 minutes, as the fixer says; the lock-out, not the slow-down, is what's new |
| SEC-018 | verified, with a concern | `MAX(?1, sessions_valid_after + 1)` in SQL, atomic with the row. Concern (Info): the drift is unbounded. Each revocation in the same second adds a second, and anything issued afterwards has `issued_at` and therefore `expires` moved forward by the drift too (`issued_after`). Only the user herself (sign out everywhere, password change) or an administrator can drive it, so it only harms that account: tunnel sign-in fails while the drift is more than 5 s, and its cookies and passes stay valid on the server longer than their TTL |
| SEC-020 | **verified, with a concern** | The 19 names are dropped from untrusted peers on the request, the upgrade and the probe. **Concern, T03-R-2**: the list is matched by exact name, so the underscore spellings (`X_Forwarded_Prefix`, `X_Forwarded_For`, `X_Real_IP`, `X_Original_URL`) pass. Application servers that map `-` and `_` to the same CGI variable (`HTTP_X_FORWARDED_PREFIX`) read them as the real header. Puma before 6.4.3 is the documented case (CVE-2024-45614) |
| SEC-021 | verified, with a concern | Only a `POST` with `Sec-Fetch-Site: same-origin` or no such header clears the cookie; the button page escapes the host and has `form-action 'self'`. Concern (Info): "no `Sec-Fetch-*`" is also what a browser without Fetch Metadata sends (Safari before 16.4, older Firefox), and there a sibling's form `POST` still signs the visitor out. The same fallback in `is_navigation` lets a worker's `fetch` start a sign-in on such browsers. Neither is said in the README |
| SEC-025 | verified | `error_page` escapes `message` itself (`data/proxy.rs:633`); the unit test has a control. Every caller I grepped passes text |
| SEC-024 | verified | `user.rule_tags`, `user.link`, `user.create`, `user.enable` name the person (`audit_as`). `session.ended` and idle `user.disable` stay `anonymous`, as reported; that's for the owner |
| SEC-026 | **verified, with a concern** | `sso_session` refreshes (`control/oidc.rs:181`). **Sibling not fixed, T03-R-3**: confirming an address with the emailed link (`control/email.rs:519`, `confirm_address`, reached from `mgmt/email.rs:382`) marks it verified without `refresh()`, so an email-domain rule's tag arrives late there too |

## Tests

| Test | Sound? | Note |
|---|---|---|
| `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` | yes, partial | Control: each worker registered. Covers a visitor *without* a tunnel cookie only; T03-R-1 is the case with one. The fixer reports it as timing-dependent in principle |
| `a_sign_in_clears_a_browser_once_per_tunnel` (e2e) | yes | Forged marker and new tunnel id covered. Never sends an old tunnel cookie after `remove`/`add`; that would show T03-R-1 without a browser |
| `an_application_cannot_set_magicpipes_own_cookies` | yes | Control `theirs=1`; public and private. `__Host-mp_cleared` only in the unit test |
| `a_sign_in_state_the_server_did_not_make_is_refused` | yes | Control is the server's own sign-in |
| `a_sign_in_code_works_once_for_its_host_and_its_browser` (control changed, as allowed) | yes | What it asserts is refused is unchanged. "Another attempt's state cookie" now also has a wrong value, so it would pass on the MAC alone, but the renamed case still tests the nonce binding |
| `only_the_tunnels_own_page_signs_its_visitor_out` | yes | Eight refusals, two controls. No case for a browser that sends no `Sec-Fetch-*` (see SEC-021's concern) |
| `a_client_cannot_say_which_port_prefix_or_address_it_asked_for` | yes, narrow | Control `X-Theirs`. Hyphenated names only (T03-R-2) |
| `a_registration_never_widens_a_ports_allow_list` (trust and `control/tests.rs`) | yes | Controls: narrower list taken, outside client refused |
| `a_second_revocation_in_one_second_ends_what_was_issued_after_the_first` | yes | Control: it outlives the first revocation |
| `a_full_table_of_throttled_accounts_still_slows_down_the_next`, `a_flood_of_other_addresses_does_not_unblock_a_client` | yes | Would fail without the overflow buckets |
| `tags_a_rule_gives_are_logged_with_their_source_as_the_actor` | yes | |
| `a_confirmed_address_gets_its_domains_tag_at_once` (e2e) | yes, one path | Single sign-on only; not the emailed confirmation link (T03-R-3) |
| `the_error_page_escapes_its_message`, `an_application_cannot_set_our_cookies`, `a_state_is_bound_to_its_host_nonce_and_key`, `a_list_narrows_only_within_the_old_one` | yes | |

No fixer commit changed what a trust test asserts. The only trust-test edits are the allowed control
in `a_sign_in_code_works_once_for_its_host_and_its_browser` and removed `#[ignore]` lines
(`git diff 520b380..HEAD -- crates/magicpipes-cli/tests/trust.rs`). SEC-012's test keeps
`#[ignore = "needs Chrome and Node 22+"]`, so CI never runs it.

## Candidates

### T03-R-1 A tunnel cookie from a name's earlier private tunnel skips every SEC-012 measure on the next one

- **Severity**: Medium (proposed; a bypass of what SEC-012's fix covers, with narrower conditions than SEC-012)
- **Attacker and what they need**: T2 Mallory, a member who may publish a public tunnel. Carol holds
  a live tunnel cookie for `app.<base>` from a private tunnel she may use. The default lifetime is
  `session_max_age_secs`, 12 h. Within that time the name goes private (A), then to Mallory as a
  public tunnel (Carol opens it once, so its worker registers; her `HttpOnly` cookie is stripped
  from requests to Mallory's app and can't be overwritten by Mallory's script or `Set-Cookie`),
  then private again (B, a tunnel Carol may use, for example A's owner adding the name back).
- **Path**: `data/gate.rs:201` `check` calls `cookie_user` (`:179`) first. `verify_cookie` binds
  the cookie to the host only (`tunnel_auth.rs:213`, `:243`). The cookie admits Carol to B at once,
  so the marker check (`:217`), the `Service-Worker` replacement (`:221`) and the redirect's
  `Clear-Site-Data` never run. Mallory's worker answers the navigation and fetches B's pages with
  Carol's cookie (same origin). The browser's update check for the worker is now admitted and
  proxied to B's application, which answers 404, so the old worker stays.
- **What they get**: B's private application, read and driven as Carol, for as long as the worker stays.
- **Breaks**: ISO-B5, ISO-R5, P10, S8 · ASVS 7.2.1, 3.5.4 · CWE-664
- **How to test**: no browser needed for the root cause. In e2e `a_sign_in_clears_a_browser_once_per_tunnel`
  (or a trust test), keep Ann's `__Host-mp_tunnel` from before `remove wiki` and `add wiki`, then
  GET `/` with it: today it gets 200 from the new tunnel. Expected: treated as not signed in (a
  redirect with `Clear-Site-Data`). End to end: a `browser_` variant of the SEC-012 test where Carol
  signs in to A before Mallory's public period. A likely fix that needs no names rule is to bind
  the tunnel cookie (and codes) to the tunnel id as the marker is, or to require a valid marker
  beside the cookie.

### T03-R-2 Underscore spellings of forwarding headers reach applications (SEC-020 bypass)

- **Severity**: Low (as SEC-020), application-server dependent
- **Attacker and what they need**: T1 Eve, any client of a public tunnel (or a signed-in visitor of
  a private one), against an application whose server folds `_` and `-` together, such as Puma
  before 6.4.3 (CVE-2024-45614), some Gunicorn and CGI/FastCGI set-ups not behind nginx.
- **Path**: `forwarded.rs:76` removes `FORWARDING` by exact name, and `data/proxy.rs:576` removes
  only names starting with `x-magicpipes-`. hyper accepts `_` in header names, so
  `X_Forwarded_Prefix: /admin`, `X_Forwarded_Port`, `X_Original_URL` and `X_Forwarded_For` reach
  the application, which sees `HTTP_X_FORWARDED_PREFIX` and the rest.
- **What they get**: what SEC-020 describes: a chosen client address, scheme, port, prefix or
  rewritten URL, uncontested where the server sets no value of its own.
- **Breaks**: ISO-I4 · ASVS 4.1.3 · CWE-348
- **How to test**: extend `a_client_cannot_say_which_port_prefix_or_address_it_asked_for` with the
  underscore spellings and `X_Forwarded_For`, and `rewrite_drops_spoofed_headers` the same. Likely
  fix: from an untrusted peer, drop every header whose name contains `_` (nginx's default), or
  compare names with `_` read as `-`, including the `x-magicpipes-` strip.

### T03-R-3 Confirming an address with the emailed link doesn't refresh the directory

- **Severity**: Info (fails closed: an email-domain rule's tag arrives late)
- **Attacker**: none
- **Path**: `mgmt/email.rs:382` → `control/email.rs:510-521` `confirm_address` → `mark_email_verified`
  with no `self.refresh()`. `control/directory.rs:52` gives email-domain tags only to
  `email_verified` users.
- **Breaks**: `CLAUDE.md` "After any change to users … call `ControlPlane::refresh`" · CWE-696
- **How to test**: an e2e test like `a_confirmed_address_gets_its_domains_tag_at_once`, confirming
  with the emailed link (`FakeSmtp`) instead of single sign-on.

### T03-R-4 Recovery codes are 80-bit secrets stored as unsalted SHA-256

- **Severity**: Info (needs a copy of the database, and 2^80 guesses per code)
- **Path**: `totp.rs:109-134`: 16 symbols of 32 is 80 bits, and `recovery_digest` stores
  `secret::sha256_hex` with no salt. `secret.rs`'s own justification ("at least 192 bits") doesn't
  cover these.
- **Breaks**: ASVS 6.5.2 (lookup secrets under 112 bits must be stored with an approved password
  hash and a salt)
- **How to test**: reading. Fix: 23+ symbols, or Argon2 with a salt (the code paths already hash
  passwords with Argon2).

## Unconfirmed

- **U-1 The `Relay` worker** (`respondWith(fetch(event.request))` for navigations; FIXES.md
  "SEC-012"): the fixer saw the navigation hang for more than six minutes. Unknown whether Chrome
  applied `Clear-Site-Data` to a response the worker fetched. If it didn't apply it and the hang is
  incidental, the worker would see the redirect and keep control through the callback. To settle:
  run that worker with Chrome's DevTools protocol and record whether the registration is gone
  after the 303, and whether the hang happens without MagicPipes (a plain origin sending the same
  header).
- **U-2 `X_MagicPipes_User` beside the real header** (T03-R-2's sibling): an `X_MagicPipes_User`
  sent by a client reaches the application on a private tunnel next to the server's
  `x-magicpipes-user`. Whether a folding server takes the client's value depends on header order
  and the server. The README says "clients can't forge them through the tunnel". To settle: an
  evil-app test that records raw header names and order, plus the Puma 6.4.2 behaviour.
- **U-3 Service-worker replacement for honest applications**: a private application's own worker,
  in a browser that signed in before this release (so holds no marker) and whose cookie has
  expired, is replaced and unregistered once. An availability cost, not a security one. Not tried.

## ASVS

Requirement texts are from ASVS 5.0.0 (`OWASP/ASVS` master, `5.0/en/`, fetched 2026-11-22). V6,
V7, V10, V1, V3 and V14 are assessed at Level 2; V9 and V11 at Level 3. Where a row says "reading",
I read the code but no test covers it.

| Requirement | Verdict | Evidence |
|---|---|---|
| 6.1.1, 6.3.1 | met | ARCHITECTURE "Tokens … rate-limited"; `AccountLimiter`, `FailureLimiter` (SEC-022 concern above) |
| 6.1.2, 6.2.11 | not met | Only "not the email address" (`control/users.rs:294`); no list of context words |
| 6.1.3, 6.3.4 | met | README lists password, email link, sign-in codes, OIDC, GitHub, proxy, admin token, device flow; T03 test author's I8 test |
| 6.2.1, 6.2.9 | met | 12 characters minimum, 256 bytes maximum (`control/users.rs:23-24`) |
| 6.2.2, 6.2.3 | met | `change_password` takes the current one (`control/users.rs:442`) |
| 6.2.4, 6.2.12 | **not met** | No top-3000 or breached-password check in `check_password` |
| 6.2.5–6.2.8, 6.2.10 | met | No composition rules; `type=password`; no truncation (Argon2 over the bytes); no rotation |
| 6.3.2 | met | No default account; the admin token is configured (EXC-05) |
| 6.3.3 | **not met** | A second factor is optional (EXC-20, L17); the admin token takes none (EXC-05) |
| 6.4.1 | met | Generated passwords `secret::random_string`, must change at first sign-in |
| 6.4.2 | met | None |
| 6.4.3 | met | The email link asks for the code when sign-in codes are on (`control/email.rs:452`) |
| 6.4.4 | met, by an administrator | Lost factor: administrator reset clears TOTP (`control/users.rs:687`) |
| 6.5.1 | met | TOTP `last_step` (`control/totp.rs:205`); recovery codes and links single-use |
| 6.5.2 | **not met** | T03-R-4 |
| 6.5.3, 6.5.4 | met | `getrandom`; device code 40 bits, recovery 80 bits |
| 6.5.5 | partial | Device 10 min, sign-in link 15 min (`SIGN_IN_LINK_MINUTES`), address confirmation 24 h; ASVS caps out-of-band at 10 min |
| 6.6.1 | n/a | No SMS |
| 6.6.2 | met | Email-link tokens per purpose; device codes bound to their request |
| 6.6.3 | met | Per-client and per-account limiters on codes (`AccountLimiter::for_codes`) |
| 6.8.1 | met | Identities keyed by (issuer, subject); linking by address needs a verified address (L14) |
| 6.8.2 | met | RS256/ES256 only, `none` and HMAC refused (`oidc.rs:670-705`) |
| 6.8.3 | n/a | No SAML |
| 6.8.4 | n/a | No `acr`/`amr` requirement made of providers |
| 7.1.1 | partial | Absolute lifetime documented; no inactivity timeout to document |
| 7.1.2 | not met | Concurrent sessions are unlimited and not documented as such |
| 7.1.3 | met | README and EXC-14 (`sso_recheck_secs`) |
| 7.2.1–7.2.4 | met | Sessions in SQLite by SHA-256 of a 256-bit cookie (`store/users.rs:396-413`), a new one at each sign-in |
| 7.3.1 | **not met** | No inactivity timeout for management sessions or tunnel cookies |
| 7.3.2 | met | `session_max_age_secs` |
| 7.4.1, 7.4.2 | met | `taking_an_account_back_ends_its_management_sessions_at_once` |
| 7.4.3 | met | Password change, reset and sign-in-code changes end sessions |
| 7.4.4 | met | Sign out on every management page |
| 7.4.5 | met, per user | Disable or reset; no "end all users' sessions" short of a new `session-key` |
| 7.5.1 | partial | Password change asks for the current one; turning sign-in codes off: not checked |
| 7.5.2 | partial | "Sign out everywhere", no list of sessions |
| 7.6.1 | met (EXC-14) | Periodic re-check |
| 7.6.2 | met, concern | Provider callbacks need the browser's own attempt; `/auth/tunnel` issues a code by GET to a signed-in user (decided in TESTS.md); T03-R-1 |
| 10.1.1 | met | Provider tokens sealed at rest, never sent to the browser |
| 10.1.2, 10.2.1 | met | Attempt cookie bound to state, nonce and PKCE verifier (`oidc.rs:197-230`, `:374`) |
| 10.2.2 | met | Attempt names its provider; `iss` checked against that provider (`oidc.rs:718`) |
| 10.3.x | n/a | Not a resource server |
| 10.4.x, 10.6.x, 10.7.x | n/a | Not an authorization server or OP |
| 10.5.1 | met | Nonce compared in constant time (`oidc.rs:755`) |
| 10.5.2 | met | (issuer, `sub`) |
| 10.5.3 | met | Discovery `issuer` compared with the configured one (`oidc.rs:351`, `:605`) |
| 10.5.4 | met | `aud` and `azp` (`oidc.rs:721`, `:748`) |
| 10.5.5 | n/a | No back-channel logout |
| 1.1.1, 1.1.2 | met | `esc` at output (`mgmt/html.rs`); `error_page` now escapes itself |
| 1.2.1 | met | `no_way_in_keeps_an_address_with_markup`, SEC-025 |
| 1.2.2 | met | `url::encode` on every value in built URLs (`data/gate.rs:227`, `oidc.rs:374`) |
| 1.2.3 | met | `serde_json` for JSON; no script built from data |
| 1.2.4 | met | `rusqlite` parameters; `REVOKED` is a constant, not input |
| 1.2.5–1.2.9 | n/a | None in scope |
| 1.3.1–1.3.10 | n/a | No HTML input, eval, SVG, templates from users. SSRF (1.3.6) is T07's |
| 1.3.11 | met | LR-06: `normalize_email`, `clean_name`, `printable` (`mail_goes_only_to_the_address_kept_and_its_lines_are_the_templates`) |
| 1.4.x | met | Safe Rust; saturating arithmetic on counters |
| 1.5.x | met | No XML; `serde` into fixed types |
| 3.2.1, 3.2.2 | met | Typed responses, `nosniff`; `textContent` in `ui.js` |
| 3.3.1–3.3.4 | met | `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax` (`mgmt/ui.rs:913`, `data/gate.rs:139`) |
| 3.4.1 | met (management host) | `mgmt/mod.rs:282` |
| 3.4.2 | met | No CORS |
| 3.4.3–3.4.6 | met | CSP, `nosniff`, `Referrer-Policy`, `frame-ancestors 'none'` on management pages and the new logout page |
| 3.5.1, 3.5.3 | met (management) | `Posted`/`AdminPosted` with CSRF; ISO-B2 GETs decided (`a_get_from_a_sibling_changes_nothing_on_the_management_host`). Tunnels: SEC-013 (owner) |
| 3.5.2 | n/a | No reliance on preflight |
| 3.5.4 | met, weakened | One site for all tunnels (EXC-13); T03-R-1 |
| 3.5.5 | n/a | No `postMessage` |
| 3.7.1 | met | |
| 3.7.2 | met | `next` and `return` checked by `safe_path`; `no_chosen_field_can_split_a_signed_attempt` |
| 14.1.1, 14.1.2 | partial | README "The session key" (new) says what it protects; no classification of the rest |
| 14.2.1 | met | No secret in a query string; tunnel code in the fragment |
| 14.2.2, 14.3.2 | met | `no-store` on sign-in and own pages |
| 14.2.3 | met | No third-party origins |
| 14.2.4 | partial | Retention of the audit log and sessions not documented as a policy |
| 14.3.1 | met, concern | `Clear-Site-Data` on first sign-in per tunnel; not on sign-out (`/.magicpipes/logout` clears only the cookie) |
| 14.3.3 | met | Nothing sensitive in browser storage by MagicPipes |
| 9.1.1–9.1.3 | met | HMAC-SHA256 with the server key, constant-time compare; ID tokens RS256/ES256 from the provider's JWKS |
| 9.2.1 | met | `expires`, `issued_at` against revocation (SEC-018 drift concern) |
| 9.2.2 | met | Kind tags (`every_signed_kind_opens_only_as_itself`); the new `s~` and `v~` payloads are distinct prefixes |
| 9.2.3 | met, concern | Host-bound; not tunnel-bound (T03-R-1) |
| 9.2.4 | met | Host in every payload |
| 11.1.1–11.1.4 | not met | No key-management policy or crypto inventory; `session-key` rotation is deleting the file (README, L13) |
| 11.2.1 | met | `ring`, `sha2`, `argon2` |
| 11.2.2 | not met | Single fixed algorithms, no versioning in tokens or sealed data |
| 11.2.3 | met | 256-bit keys; TOTP HMAC-SHA1 (RFC 6238; acceptable as a MAC) |
| 11.2.4 | met | `secret::constant_time_eq` for MACs, states, markers, nonces |
| 11.2.5 | met | Failures are `None` (deny); RNG failure panics (`secret.rs`, not remote input) |
| 11.3.1–11.3.3 | met | AES-256-GCM (`tunnel_auth.rs:125-160`) |
| 11.3.4 | met | Random 96-bit nonces per seal; volume far below the GCM bound |
| 11.3.5 | n/a | AEAD |
| 11.4.1, 11.4.3 | met | SHA-256 |
| 11.4.2 | met | Argon2 for passwords |
| 11.4.4 | not met | `sealing_key` is SHA-256(label ‖ key), not an approved KDF (HKDF); its input is a high-entropy key, so the practical risk is nil |
| 11.5.1, 11.5.2 | met | `getrandom` / `SystemRandom` |
| 11.6.x | n/a in scope | |
| 11.7.1 | not met | No memory encryption (Z5 is trusted) |
| 11.7.2 | met, reading | Tokens decrypted only to use them |
| Top 10:2025 A04 (crypto) | met, with 11.x gaps | Above |
| Top 10:2025 A05 (injection) | met | No markup kept; escaped output; T03-R-2 is header trust, not injection |
| Top 10:2025 A07 (authentication) | partial | 6.2.4/6.2.12, 6.3.3 (EXC-20), 7.3.1 |
| API2 (authentication) | met | Limiters; bearer tokens digested |
| API6 (sensitive flows) | partial | Sign-in flows limited; email sending can be exhausted by about 50 addresses (TESTS.md "Could not test", T06) |
| C2 (crypto) | partial | 11.1/11.2.2 |
| C7 (digital identity) | partial | As A07 |
| C8 (browser security) | partial | Strong on the management host; tunnel hosts: SEC-013, SEC-014 (owner), T03-R-1, the Fetch-Metadata fallback |

## Exceptions checked

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-05 admin token | yes, by reading: always valid, no second factor (`login_admin_token`) | README (admin token) | none beyond existing sign-in tests; an "admin token sign-in is audited" test would pin it |
| EXC-14 provider removal lags | yes | README single sign-on section | e2e `sso_sessions_are_checked_again_and_sign_out_at_the_provider` |
| EXC-20 second factor optional | yes | README sign-in codes | none; needs the owner (L17) |

## Not reviewed

- Part 2 of the role (reading the whole scope for new flaws) was done only along the fix paths and
  the four candidates above. I did not read every `mgmt/` page, `github.rs`, `proxy_auth.rs` beyond
  the cookie handling, `control/device.rs`, `control/settings.rs`, `store/settings.rs`, `mail.rs` or
  `mgmt/ui.js` for new flaws. I relied on the test author's coverage in TESTS.md for them.
- The `Relay` worker (U-1), Firefox and Safari, and browsers without Fetch Metadata were not tried.
- No benchmark: the data-path findings stay **needs-bench (Linux)** as the fixer reported.
- Clippy, `cargo deny`, the other `browser_*` tests and the full `e2e` suite were not run by me.
