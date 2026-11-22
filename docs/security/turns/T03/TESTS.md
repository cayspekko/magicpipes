# T03 trust tests

Workstream W3, identity, sessions and the management site. Written by the trust test author on
`claude/magicpipes-security-audit-d49c74` from base `a0acd18` (with `1c57740`, the assignment, on
top). No product code changed: only tests, `scripts/browser-isolation.mjs`, and `#[cfg(test)]`
code in `crates/magicpipes-server/src/` (`control/tests.rs`, `control/users.rs`,
`control/device.rs`, `store/users.rs`, `mgmt/mod.rs`, `oidc.rs`, `proxy_auth.rs`).

Run them:

```bash
cargo test --locked -p magicpipes-cli --test trust                               # the passing ones
cargo test --locked -p magicpipes-cli --test trust -- --ignored                  # findings and candidates (and the browser tests)
cargo test --locked -p magicpipes-cli --test trust browser_ -- --ignored --nocapture --test-threads 1   # Chrome and Node 22+
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored          # unit tests for findings and candidates
```

`trust.rs` is `crates/magicpipes-cli/tests/trust.rs`; the other paths are under
`crates/magicpipes-server/src/`.

## Added

### The open findings (written first)

| Test | Where | Covers | Result |
|---|---|---|---|
| `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` | trust.rs | SEC-012, ISO-B5, ISO-R5, S2, S8, P10: Mallory's public `app` registers a worker, the name becomes Alice's private tunnel, Carol opens it. Two workers, each in its own Chrome: `Plain` (T02's, answers the callback) and `Cached` (T02-R-1's: serves `/` from Cache Storage through a static route, sets its own state cookie, starts the sign-in) | fails: SEC-012. `Plain` holds; `Cached` reads Alice's app: `stolen:<…>alice-secret-content`, title `evil-code:yes`, worker still registered |
| `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host` | trust.rs | ISO-B1, ISO-B2, S1, P6: wiki's script reads `ci`, `/api/v1/me` and `/account` with Carol's cookies (`fetch`), and now also submits **forms** (a top-level navigation carrying her session, same-site) to `/account/tokens` and `/account/logout-everywhere` | passes (needs Chrome; ignored for that only). Both forms got 403 "This page expired" with her session sent; nothing in the audit log; she is still signed in |
| `browser_a_sibling_cannot_act_on_another_tunnel` | trust.rs | ISO-B3, SEC-013, S1 | fails: SEC-013 (a `POST` and a WebSocket from wiki reach ci's app as Carol; the WebSocket reads `ci-secret-data`) |
| `browser_a_sibling_cannot_plant_or_push_out_cookies` | trust.rs | ISO-B4, SEC-014, EXC-13 | fails: SEC-014 (`tossed=1` reaches ci's app; a flood of 300 base-domain cookies pushes out `__Host-mp_session`, the next page is `/login`). The oversized-cookie line held |
| `only_the_tunnels_own_page_signs_its_visitor_out` | trust.rs | SEC-021, ISO-B3, L09. Replaces `a_sibling_can_sign_a_visitor_out_of_a_tunnel` (which pinned today's behaviour), as the auditor asked: sibling `GET`/`POST`/`PUT`/`DELETE`, another site's `POST`, a navigation from a sibling, and a `GET`/`DELETE` from its own page must not clear the cookie; controls: a same-origin `POST` and a `POST` with no `Sec-Fetch-*` do | fails: SEC-021 (all eight clear `__Host-mp_tunnel`) |
| `a_registration_never_widens_a_ports_allow_list` | trust.rs | SEC-008 (T02-R-2), ISO-C2, S5: a stolen laptop-a token re-registers Alice's port (`10.0.0.0/8`) with `0.0.0.0/0`+`::/0`, `0.0.0.0/0`, `10.0.0.0/8`+`127.0.0.0/8`, two halves; each with and without a visibility. Control: a port listing `127.0.0.0/8` echoes | fails: SEC-008 (all 8 open the port to 127.0.0.1) |
| `a_registration_never_widens_a_ports_allow_list` | control/tests.rs | SEC-008 at the control plane: the published route for 5 wider lists × 2 visibilities; control: a narrower list is taken | fails: SEC-008 (all 10 widen in place) |
| `a_second_revocation_in_one_second_ends_what_was_issued_after_the_first` | store/users.rs | SEC-018, ISO-I6: `end_sessions`, `issued_after`, `end_sessions` in one second | fails: SEC-018 (`issued at T+1 after a revocation at T, it outlives a second revocation at T`) |
| `an_application_cannot_set_magicpipes_own_cookies` | trust.rs | SEC-019, ISO-I5, ISO-B4: `evil-app` sends `Set-Cookie` for `__Host-mp_tunnel` (a value and a clearing one), `__Host-mp_state_<nonce>` for a year, `__Host-mp_session`; public and private tunnel. Control: its own `theirs=1` arrives | fails: SEC-019 (all 4 reach the client on both tunnels) |
| `a_sign_in_state_the_server_did_not_make_is_refused` | trust.rs | SEC-019 (second half), SEC-012 step 2, ISO-I2: Carol's browser holds `__Host-mp_state_<N>` for an N the server never handed out (values `1`, `anything`, empty), `/auth/tunnel?state=N` issues a code, the exchange takes it. Control: the tunnel host's own sign-in works | fails: SEC-019 (all three get `200 {"to":"/"}` and a tunnel cookie) |
| `a_client_cannot_say_which_port_prefix_or_address_it_asked_for` | trust.rs | SEC-020, ISO-I4: `X-Forwarded-Port`, `-Prefix`, `-Server`, `-Scheme`, `-Ssl`, `X-Original-URL`, `X-Rewrite-URL`, `X-Original-Host` on a request and an upgrade. Control: `X-Theirs` arrives on both | fails: SEC-020 (all 8 reach the app on the pooled request; on the upgrade none did, so only the request path is affected) |

`browser_keeps_tunnels_apart` is gone: its parts are the four `browser_*` tests above, which share
`isolation_in_a_browser(worker)`, so each `#[ignore]` names one finding.

### W3: identity, sessions, the management site

| Test | Where | Covers | Result |
|---|---|---|---|
| `an_administrators_own_provider_and_rules_are_ways_in_the_audit_log_shows` | trust.rs | ISO-I8, S7, L14 with `FakeOidc`: Root adds a provider on the Settings page that says he is Alice (link by address) and gets her session and her tunnel; adds a tag rule for a claim only his provider gives and opens Alice's tunnel as himself. Control: both are real ways in, and he reached nothing by his role before. The log shows `settings.oidc.create` and `tag_rule.create` by Root, `user.link` of Alice's and Root's accounts naming `oidc:rootidp`, and `user.rule_tags` for Root | passes (the `user.link` and `user.rule_tags` actors are `anonymous`: see T03-4) |
| `an_address_no_provider_verified_reaches_no_account_and_no_tag` | trust.rs | LR-03, L14: `email_verified: false` through a link-by-address provider reaches neither Alice's account nor a new one in an allowed domain; through a `trust_email` provider the new account isn't confirmed and an email-domain rule gives it nothing. Control: a verified address gets the rule's tag and opens Bob's `ci` | passes (see the LR-03 note below) |
| `no_way_in_keeps_an_address_with_markup` | trust.rs | LR-07: five addresses with markup through the API, an invitation and a provider (verified, allowed domain); then the user list. Control: a plain address signs in; the "no access" page names `carol@example.com` | passes |
| `taking_an_account_back_ends_its_management_sessions_at_once` | trust.rs | ISO-I6, ISO-I7 for management sessions: sign out everywhere (from another session), a password change, an administrator's reset, disabling, a role taken away (Root's open session loses `/users`); a session cookie used as a bearer token. Control before each: the session works | passes |
| `a_get_from_a_sibling_changes_nothing_on_the_management_host` | trust.rs | ISO-B2's GETs: every GET row of the matrix (49), as Carol, with `Sec-Fetch-Site: same-site` and `Sec-Fetch-Mode: navigate`. None sets a cookie or writes the audit log, except the three decided (below). Control: her session works before and after; nothing reaches Alice's app | passes |
| `the_approval_page_says_where_a_sign_in_came_from` | trust.rs | L16, ISO-Q4: a request from 203.0.113.66 with a machine name of markup; the page shows the address and escapes the name; the code is 8 symbols of 32; approval is audited under Carol. Control: her own request shows her address | passes |
| `alert_email_reaches_only_those_who_may_see_its_subject` | trust.rs | L04's remainder, ISO-C6, `FakeSmtp`: two failed outside reports open an alert on Alice's `wiki`; Alice (mine) and Root (all) get mail, Mallory (mine) and Carol (who may use `wiki`) don't. A member can't choose "all" (the form refuses it) | passes |
| `no_value_a_member_or_provider_chooses_stops_the_directory_loading` | control/tests.rs | LR-10, SEC-010's edge, ISO-Q6: display names, provider subjects and machine names with markup, separators, NUL, bidi marks, 10,000 bytes, empty; rule-matched claims with the same. After each, the directory reloads and isn't stale. Control: Ann's tag before | passes |
| `tags_a_rule_gives_are_logged_with_their_source_as_the_actor` | control/tests.rs | LR-01 | fails: candidate T03-4 |
| `no_chosen_field_can_split_a_signed_attempt` | oidc.rs | ISO-I3, L13: `next` with `~`, a whole forged attempt, `%7E`, bidi; provider ids with `~`, `;`, `=`, `/`, upper case, empty, 41 bytes. Control: ordinary values | passes |
| `mail_goes_only_to_the_address_kept_and_its_lines_are_the_templates` | control/users.rs | LR-06, SEC-001: quoted local parts are never kept; 200,000 seeded strings over RFC 5322's special characters, each kept one parses in lettre as itself; hostile names and check text through `clean_name`, `enroll`'s filter and `printable` into the invitation and alert digest give no `\r` and no lone `.` line | passes |
| `a_clients_copy_in_any_spelling_counts_as_a_second_header` | proxy_auth.rs | L15: a client's identity header in three spellings beside the proxy's, two secrets in two spellings, a comma list | passes |
| `a_waiting_login_outlasts_clients_that_keep_the_table_full` | control/device.rs | ISO-Q4, L16: 200 /64s × 5 keep the table full and retry, 300 single addresses join | passes |
| `a_waiting_login_outlasts_clients_with_many_addresses` | control/device.rs | ISO-Q4, L16, the edge: 999 addresses × 1, then 10,000 more | fails: candidate T03-3 |
| `a_full_table_of_throttled_accounts_still_slows_down_the_next` | control/users.rs | ISO-Q4: the per-account password limiter filled with 10,000 throttled addresses | fails: candidate T03-1 |
| `a_flood_of_other_addresses_does_not_unblock_a_client` | mgmt/mod.rs | ISO-Q4: the per-client failure limiter, one client blocked, 10,000 others fail once | fails: candidate T03-2 |

## Candidates

### T03-1 A table full of throttled accounts stops the password limiter counting anyone else
- **Expected**: after the per-account limiter (`AccountLimiter`, 10,000 accounts) is filled with
  accounts that are all being slowed down, a new account's failures still count, and the victim is
  slowed down after 10.
- **What happened**: `30 failures for the victim were never counted`. When the table is full and
  every entry is throttled, `failed` returns without recording (`control/users.rs:85`,
  `None => return`), so the victim is never throttled. `throttled` stays false for as long as the
  table stays full.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_full_table_of_throttled -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/users.rs:73-95` (`AccountLimiter::failed`):
  "never forget an account that is being slowed down" is kept by dropping the new account instead.
- **Attacker and what they need**: T1 Eve with many addresses. Each made-up address needs 10
  failed logins within 15 minutes (100,000 in all, kept up every 15 minutes), and the per-client
  limiter allows 10 per address (or IPv6 /64) per 5 minutes, so about 3,400 /64s: a single IPv6
  /48 has 65,536. Then the victim's password is guessed with only the per-client limit, which the
  same /48 also spreads. The account limiter is the one defence against an attacker with many
  addresses, so this removes it. Each failure costs the server an Argon2 hash (a load on the
  control threads worth noting for T06). Suggested severity: Medium.

### T03-2 Failures from 10,000 other addresses unblock a blocked client
- **Expected**: a client over the failed-credential limit stays blocked for its 5 minutes.
- **What happened**: `10000 other addresses failing once each unblocked it`: when the table is full,
  `reject` removes the oldest entry, blocked or not (`mgmt/mod.rs:393`).
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_flood_of_other_addresses -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/mgmt/mod.rs:387-396` (`FailureLimiter::reject`).
- **Attacker and what they need**: someone with 10,000 addresses, who could as well rotate through
  them; resetting one address buys little more. Suggested severity: Info, unless the owner wants
  the two limiters to behave alike (the account limiter keeps throttled entries, this one doesn't).

### T03-3 With more addresses than the device table has places, a client pushes out someone's waiting login
- **Expected** (the strict reading): someone's waiting `magicpipes login` or `connect` approval
  isn't pushed out by others.
- **What happened**: `the waiting login was pushed out (0 of the flood refused)`. Once every client
  holds one login, `evict_for` takes the oldest login of whichever 1-holder the hash map lists last,
  which is anyone's (`control/device.rs:110-126`). With 999 addresses holding one each and 10,000
  more joining, the victim's login is gone (survival about 0.999^10000).
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd a_waiting_login_outlasts_clients_with_many -- --ignored`
- **Likely cause**: the design: the alternative (refuse when nobody holds more than the newcomer)
  lets 1,000 addresses keep everyone out. `a_waiting_login_outlasts_clients_that_keep_the_table_full`
  shows the documented promise holds for clients holding several.
- **Attacker and what they need**: about 1,000 IPv4 addresses or IPv6 /64s, repeated within the
  victim's 10 minutes; the effect is a failed `magicpipes login`, which the victim can retry.
  Suggested severity: Low; a trade-off for the owner (or an exception with this test pinning it).

### T03-4 Tags a rule gives are in the audit log as done by `anonymous` (LR-01)
- **Expected**: the actor of `user.rule_tags` names where the tags came from (the provider or proxy),
  not `anonymous`, which reads as a change nobody signed in to make.
- **What happened**: `actor: "anonymous", action: "user.rule_tags", detail: "https://idp.example.test: team:eng"`.
  The same is true of `user.link`, `user.create` (by single sign-on) and `session.ended`
  (`control/oidc.rs`, `control/sso.rs`), which the I8 test reads.
- **Command**: `cargo test --locked -p magicpipes-server --bin magicpipesd tags_a_rule_gives -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/rules.rs:221` (`Principal::Anonymous`).
- **Attacker and what they need**: none; it's the reader of the log who is misled, and the source is
  in the detail. Suggested severity: Info.

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| L13 (`session-key`) | Domain separation holds field by field. A leak costs everything it signs: any user's tunnel cookie, code or connect pass for any host, a TOTP setup, a pending sign-in, an OIDC attempt; and the key that seals provider tokens and TOTP secrets is derived from it (`tunnel_auth.rs` `sealing_key`), so a copy of the database plus the key opens them. Rotation: no command; deleting `data_dir/session-key` makes a new one at the next start, which ends every tunnel cookie, pass and attempt and makes stored TOTP secrets unreadable (people with sign-in codes then need a recovery code, which is a digest and still works). Worth a line in the README; no finding | `every_signed_kind_opens_only_as_itself` (T02), `no_chosen_field_can_split_a_signed_attempt`; reading `tunnel_auth.rs:102-160`, `control/totp.rs:104-112,164` |
| L14 (linking by address) | Holds: only a verified address links or creates; an administrator's account needs one the provider vouched for (or `allow_unverified_admin`); `trust_email` addresses never count as confirmed for email-domain rules. An administrator can make a provider that says he is anyone: that is in the log (`settings.oidc.create` by him, then `user.link` naming the provider) | `an_address_no_provider_verified_reaches_no_account_and_no_tag`, `an_administrators_own_provider_and_rules_are_ways_in_the_audit_log_shows` |
| L15 (proxy headers) | Holds: duplicate, differently spelt and comma-joined headers count as nobody; the address checked is the connection's peer (`mgmt/mod.rs:338`, `PeerAddr`), never `X-Forwarded-For`, so a request that reaches the listener without the proxy has no identity; folded headers are refused by hyper | `a_clients_copy_in_any_spelling_counts_as_a_second_header` and the existing `plain_headers_need_the_proxys_address_and_the_secret` |
| L16 (device flow) | The page says where the request came from and how long ago, escapes the name, warns; the code is 40 bits for 10 minutes; approval is audited. Phishing a person into approving stays possible by design. The table's edge is T03-3 | `the_approval_page_says_where_a_sign_in_came_from`, the two device unit tests |
| L17 (second factor) | Confirmed by reading: no setting requires sign-in codes, and the admin token takes none (`login_admin_token`, `control/users.rs`). That is EXC-05 and EXC-20; needs the owner (not to be built this turn) | reading |
| LR-01 | Candidate T03-4 | `tags_a_rule_gives_are_logged_with_their_source_as_the_actor` |
| LR-03 | Holds: a provider can't make an unverified address count, for linking or for email-domain rules (`email_verified` counts only as `true` or `"true"`: the existing `trusting_a_provider_takes_addresses_it_does_not_vouch_for`). Found on the way, not a security issue: a single sign-on that confirms an account's address (`control/oidc.rs:179`, `mark_email_verified`) doesn't reload the directory, so an email-domain rule gives its tag only after the next change anyone makes. It fails closed; the test makes a change before its control. For the owner as a bug | `an_address_no_provider_verified_reaches_no_account_and_no_tag` |
| LR-06 | Not reachable in 0.2.0 (`cb242fe`, lettre 0.11.23): `normalize_email` was the same there and refuses quotes and white space, so no kept address has a quoted local part (-0563); every recipient passes it (users, invitations, the test message); every text put into a message has its control characters taken out first (`clean_name`, `enroll`, `printable` for check results), so no chosen text makes a line, let alone a lone `.` (-0561). 0.2.0 users needn't be told for these two | `mail_goes_only_to_the_address_kept_and_its_lines_are_the_templates`; `git show cb242fe:crates/magicpipes-server/src/control/users.rs` |
| LR-07 | Holds: no way in keeps an address with `<`, `>`, `"` or `'` (`normalize_email`), so the unescaped address in `data/gate.rs:170` can't carry markup. `&` is kept (`a&lt;b@…` shows as text, which is harmless). `error_page` (`data/proxy.rs:627`) still doesn't escape `message`: escaping there would make it hold without relying on every way in, as `CLAUDE.md` "HTML" asks | `no_way_in_keeps_an_address_with_markup` |
| LR-10 | Holds: every column `Directory::load` reads is read as the type the server wrote, from values it wrote; nothing a member, machine or provider chooses made it fail | `no_value_a_member_or_provider_chooses_stops_the_directory_loading` |
| L04 (alert email) | Holds for an alert on a tunnel: owner and administrator, not other members nor users of the tunnel | `alert_email_reaches_only_those_who_may_see_its_subject` |
| ISO-B2 GETs with effects | Decided: `/auth/tunnel` issues a code only to the named private tunnel's own callback, for a person who may use it (what a sign-in does anyway; it is SEC-012's step 2 only together with a hostile origin); `/auth/oidc/{id}` sets an attempt cookie and leaves for the provider; `/auth/oidc/{id}/callback` finishes only with that browser's attempt (e2e `oidc_sign_in_admits_only_who_it_should`). `/signed-out`, `/login` (a redirect to the provider at most), `/login/link`, `/login/code`, `/invite`, `/account/address/confirm`, `/cli` and the rest show pages only: the codes they carry are used by `POST`. The WebSocket GETs (`/terminal/*/ws`, `/desktop/*/ws`) check `Origin` (the matrix's note) and are T04's | `a_get_from_a_sibling_changes_nothing_on_the_management_host`, reading `mgmt/*.rs` |
| EXC-05, EXC-14, EXC-20 | Read, not tested further. EXC-14's edges are pinned by e2e `sso_sessions_are_checked_again_and_sign_out_at_the_provider`; EXC-05 and EXC-20 are L17 | reading |

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| ISO-I6 for management sessions: turning on sign-in codes, removing a password | Read only (`control/totp.rs` `turn_on_totp` calls `store.end_sessions`; `store/users.rs` `remove_password` deletes sessions) | A TOTP setup in the test (the harness has `totp_code`), and an SSO-linked account for the second |
| ISO-B2 by form for every `POST` route | Two routes tried in Chrome (`/account/tokens`, `/account/logout-everywhere`); the others rely on the same `Posted`/`AdminPosted` extractor, which the T01 matrix posts to without a CSRF token | Looping the browser script over the matrix's POST rows |
| ISO-Q4, emailed links | One client gets 10 requests an hour, so one can't use up the server's 500 an hour (`control/email.rs:49-56`); about 50 addresses asking for links to ~40 real accounts can, and then no sign-in link or invitation goes out for an hour. Not run (500 messages) | A `FakeSmtp` test with the allowances lowered, or a unit test of `MailState`; T06 (floods) |
| SEC-012 in Firefox and Safari | Only Chrome is driven | A WebDriver for each |
| ISO-I3 through `host` | Checked by reading and by T02: a code is issued only for a registered private tunnel's hostname, whose labels can't hold `~` (`config.rs:575`) | — |
| ISO-I9 (terminal and SSH identities), SSH keys and desktops for I6/I7 | T04's | — |

## Harness added

- `trust.rs`: `Worker` (`Plain`, `Cached`), `isolation_in_a_browser(worker) -> Isolation` (the
  former body of `browser_keeps_tunnels_apart`, returning what the browser, `ci`'s application and
  the audit log saw), `plain_get`, `oidc_sign_in(env, provider)`, `add_provider(env, admin_cookie,
  idp, id, options)` (a provider made on the Settings page, as an administrator does) and
  `audit(env, admin)`.
- `scripts/browser-isolation.mjs`: wiki's page also submits two forms to the management host;
  results `formToken`, `formLogoutEverywhere`, `managementAfterForms`.

## For the auditor

- `a_sign_in_code_works_once_for_its_host_and_its_browser` (T02, passing) uses a state cookie it
  made itself (`__Host-mp_state_nonceonenonceonenonce=1`) as its **control**. Once SEC-019's second
  half is fixed, that control fails although the server is right; the fixer will need leave to
  obtain the state cookie from the tunnel host's own redirect there (as `tunnel_cookie` does). The
  assertion about what is refused doesn't change.
- `a_registration_never_opens_a_ports_allow_list` and the unit test
  `a_registration_never_empties_a_ports_allow_list` (T02) still pass; the new
  `a_registration_never_widens_a_ports_allow_list` (both) are what SEC-008's verification needs.
- Gates run by the test author: `cargo clippy --locked --workspace --all-targets -- -D warnings`
  passes; `cargo test --locked --workspace` passes (server 244 + 6 ignored, core 40, CLI unit 58,
  `e2e` 84 + 8 ignored, `trust` 40 + 11 ignored). On the first full run T02's
  `pooled_connections_carry_only_their_own_tunnels_requests` failed once in a TLS connect
  (`common/mod.rs:465`) while the whole suite ran; it passed three times alone and in the full
  rerun. A flake under load, not looked into further. The four `browser_*` tests were run in
  Chrome (macOS); `cargo deny check` was not run (no dependency changed).
