# Audit ledger

The audit's only memory. The auditor updates it at the end of every turn, and every role reads it
first. If this file and anything else disagree, this file is wrong: fix it before going on.

## Now

- **Turn**: T04 in progress (W4). Step 4: the fixer (tests triaged, fix list written). T01 to T03 are closed (`turns/T0N/VERDICT.md`).
- **Next**: T04, workstream W4 (ports, SSH, terminals, desktops), with the tests and fixes T03
  left: SEC-027, SEC-028, SEC-030, SEC-031, SEC-026's sibling, SEC-029, SEC-024's remainder, a
  relaying worker for SEC-012, and SEC-009's SSH half.
- **Two High findings are open**: SEC-013 waits on the owner. SEC-012 is mitigated in Chrome for
  the two workers tested; a third kind of worker and SEC-027 are T04's, and what then remains is
  the owner's rule about names ("For the owner").
- **Branch**: `claude/magicpipes-security-audit-d49c74`, in the worktree
  `.claude/worktrees/magicpipes-security-audit-d49c74`. The plan was committed on
  `claude/security-audit-sase-plan-4e61ec` (`2c5803b`, on top of release 0.2.0, `cb242fe`); the
  audit session was opened on this branch, which was at `cb242fe`, so the auditor fast-forwarded
  it to `2c5803b` on 2026-11-21 and the audit's commits are made here. The plan's branch is
  untouched.
- **Gates at the base** (`2c5803b`, run by the auditor 2026-11-21, macOS, Rust 1.99.1):
  - `cargo clippy --locked --workspace --all-targets -- -D warnings`: passes.
  - `cargo test --locked --workspace`: passes (core 229, server 58, CLI unit 40, `e2e` 83 passed
    and 8 ignored).
  - `cargo deny check`: **fails**. `advisories FAILED` with six RUSTSEC advisories, all against
    `lettre 0.11.23` (bans, licenses and sources pass). Registered as SEC-001.
  - Chrome and Node 26 are on this machine, so the ignored browser tests can run.

## Turns

| Turn | Workstream | Base commit | Tests added | Findings opened | Fixed and verified | Verdict |
|---|---|---|---|---|---|---|
| T01 | W1 | `2c5803b` | 17 trust tests (cast, hostile agent, route matrix of 151 routes × 15 principals), 1 router unit test; the fixer added 4 unit tests | SEC-001 to SEC-011 | SEC-001 to SEC-005 | W1's boundaries hold after five fixes; six findings open (SEC-006 to SEC-011: three Medium, three Low; see `turns/T01/VERDICT.md`) |
| T02 | W2 | `4b72d19` | 21 trust tests (`evil-app`, raw TLS and HTTP, a Chrome script), 3 unit tests for open findings, 2 in `tunnel_auth.rs`; the fixer added 1 e2e and 1 unit test | SEC-012 to SEC-021 | SEC-006, 010, 011, 015, 016, 017; SEC-007's audit half | Routing, pooling, message framing, cookies, codes and identity headers hold between tunnels. In a browser they don't stay apart: two High findings open (SEC-012, SEC-013), both needing the owner; see `turns/T02/VERDICT.md` |
| T03 | W3 | `a0acd18` | 4 Chrome tests (the T02 one split), 7 trust tests for open findings, 7 end-to-end and 11 unit tests for W3; the fixer added 5 | SEC-022 to SEC-031 | SEC-008, 018, 019, 020, 021, 022, 024, 025 | Sign-in, providers, proxy sign-in, sessions and the management site hold; the sign-in limiters didn't when full (SEC-022, fixed). SEC-012 mitigated, not closed. The first review skipped the scope's code; a second reviewer read it. See `turns/T03/VERDICT.md` |
| T04 | W4 | | | | | |
| T05 | W5 | | | | | |
| T06 | W6 | | | | | |
| T07 | W7 | | | | | |
| T08 | W8 | | | | | |
| T09 | Regression | | | | | |
| T10 | Closure | | | | | |

## Findings

One row per finding; the detail is in `findings/SEC-NNN-*.md`. Status: `open` → `fixed` (the
fixer says so) → `verified` (the reviewer agrees and the auditor reran the test) | `excepted`
(EXC id, awaiting or with the owner's signature) | `deferred` (why) | `rejected` (not a finding;
why).

| Id | Severity | Title | Breaks | Found | Status | Test |
|---|---|---|---|---|---|---|
| SEC-001 | Medium | `lettre 0.11.23` has six published advisories; `cargo deny check` fails | ASVS V15, A03 | T01, base gates | verified (T01) | `cargo deny check` |
| SEC-002 | Medium | A refused request for a taken public port names the tunnel that holds it | ISO-C1, C6 | T01, test | verified (T01) | `trust` `a_taken_port_is_refused_without_naming_whose_it_is` |
| SEC-003 | Medium | A re-registration turns an existing private tunnel public | ISO-C1, S5 | T01, test | verified (T01); behaviour change for the owner to confirm | `trust` `a_machines_token_cannot_turn_a_private_tunnel_public` |
| SEC-004 | Medium | The audit log doesn't record which tags an invitation gave | ISO-I8, S7 | T01, test | verified (T01) | `trust` `an_invitations_tags_are_in_the_audit_log` |
| SEC-005 | Medium | Members can publish `login`, `auth`, `sso` and similar names under the base domain | S2, ISO-C1 | T01, test | verified (T01) | `trust` `a_member_cannot_publish_names_that_pass_for_the_product` |
| SEC-006 | Low | A management session cookie sent to a tunnel host is passed on to the application | ISO-I7, I5 | T01, test | verified (T02); `needs-bench` on Linux | `trust` `the_management_session_never_reaches_an_application` |
| SEC-007 | Medium | A machine's token still makes a private hostname public: remove, then add | ISO-C1, S5 | T01, review | open: audit half verified (T02); the name half is the owner's | `trust` `an_agents_removals_and_new_tunnels_are_in_the_audit_log`, `a_private_name_stays_private_through_remove_and_add` |
| SEC-008 | Medium | A registration empties a public port's allow-list in place | ISO-C2, S5 | T01, review | verified (T03); behaviour change for the owner | `trust` and `control/tests.rs` `a_registration_never_widens_a_ports_allow_list` (and T02's two) |
| SEC-009 | Medium | "Reset password" leaves the SSH keys and machines an intruder added | ISO-I7 | T01, review | open: the owner decides what a reset removes; `agent.enroll` audited (T02) | `trust` `a_password_reset_ends_what_an_intruder_added`, `a_password_reset_ends_an_ssh_key_an_intruder_added` |
| SEC-010 | Low | A failed directory reload keeps revoked access working | fail closed, ASVS 8.3.2 | T01, review | verified (T02) | `control` `a_failed_directory_reload_keeps_no_revoked_access` |
| SEC-011 | Low | Members still publish the management host's label and lookalike names | S2 | T01, review | verified (T02) for the management label; lookalikes are the owner's | `control` `the_management_hosts_label_is_not_a_tunnel_name` |
| SEC-012 | High | A service worker left by a name's previous holder reads the next holder's private tunnel as its visitor | ISO-B5, R5, S8 | T02, test | open: two workers gain nothing in Chrome (T03); a relaying worker and SEC-027 in T04; the names rule is the owner's | `trust` `browser_a_names_previous_holder_gains_nothing_from_its_service_worker`, `browser_a_relaying_worker_does_not_keep_the_visitor_out` |
| SEC-013 | High | A page on one tunnel acts on another private tunnel as its visitor (requests, WebSockets, logout) | ISO-B3, S1 | T02, test | open: the owner decides the edge rule or an exception | `trust` `browser_a_sibling_cannot_act_on_another_tunnel` |
| SEC-014 | Medium | A page on one tunnel sets cookies for its siblings and pushes out the management session | ISO-B4 | T02, test | excepted (EXC-13, proposed, awaiting the owner) | `trust` `browser_a_sibling_cannot_plant_or_push_out_cookies` |
| SEC-015 | Medium | A tunnel cookie issued in the same second as "sign out everywhere" keeps working | ISO-I6 | T02, test | verified (T02); `needs-bench` on Linux | `trust` `a_cookie_from_the_second_of_a_sign_out_ends_with_it` |
| SEC-016 | Low | The pages MagicPipes serves on tunnel hosts send no HSTS | ISO-B7 | T02, test | verified (T02); `needs-bench` on Linux | `trust` `pages_magicpipes_serves_on_tunnel_hosts_send_hsts` |
| SEC-017 | Low | An application's cookie for its own hostname reaches another member's hostname below it | ISO-I5, B4 | T02, test | verified (T02) for `Set-Cookie`; `needs-bench` on Linux | `trust` `an_applications_cookie_never_reaches_a_hostname_below_its_own` |
| SEC-018 | Low | A second revocation in the same second spares what was issued after the first | ISO-I6 | T02, review | verified (T03) | `store/users.rs` `a_second_revocation_in_one_second_ends_what_was_issued_after_the_first` |
| SEC-019 | Low | An application can set MagicPipes' own cookies on its tunnel host; the sign-in state cookie's value isn't checked | ISO-I5, B4, I2 | T02, review | verified (T03); `needs-bench` on Linux | `trust` `an_application_cannot_set_magicpipes_own_cookies`, `a_sign_in_state_the_server_did_not_make_is_refused` |
| SEC-020 | Low | Forwarding headers a client sends, other than three, reach applications as sent | ISO-I4 | T02, review | verified (T03); underscore spellings are SEC-028; `needs-bench` on Linux | `trust` `a_client_cannot_say_which_port_prefix_or_address_it_asked_for` |
| SEC-021 | Low | Any page signs a visitor out of a tunnel (`/.magicpipes/logout`, any method, any origin) | ISO-B3 | T02, test (L09) | verified (T03); `needs-bench` on Linux | `trust` `only_the_tunnels_own_page_signs_its_visitor_out` |
| SEC-022 | Medium | A full sign-in limiter table stops limiting: new accounts aren't counted, blocked clients are let back in | ISO-Q4 | T03, test | verified (T03) | `control/users.rs` `a_full_table_of_throttled_accounts_still_slows_down_the_next`; `mgmt/mod.rs` `a_flood_of_other_addresses_does_not_unblock_a_client` |
| SEC-023 | Low | Many addresses push someone's waiting device login out of the table | ISO-Q4 | T03, test | open (T06, with L30; may be an exception) | `control/device.rs` `a_waiting_login_outlasts_clients_with_many_addresses` |
| SEC-024 | Info | Audit entries for what a provider sign-in changes name `anonymous` as the actor | ASVS V16 | T03, test (LR-01) | verified (T03) for sign-on entries; `invitation.accept` through a provider in T04; the server's own actions are the owner's | `control/tests.rs` `tags_a_rule_gives_are_logged_with_their_source_as_the_actor`, `an_invitation_accepted_through_a_provider_is_logged_as_its_person` |
| SEC-025 | Low | The tunnel error page doesn't escape its message | ASVS V1 | T03, reading (LR-07) | verified (T03); `needs-bench` on Linux | `data/proxy.rs` unit test of `error_page` |
| SEC-026 | Info | A sign-on that confirms an address doesn't reload the directory (fails closed) | CLAUDE.md refresh rule | T03, test (LR-03) | open (T04): the emailed confirmation link still doesn't refresh | e2e `a_confirmed_address_gets_its_domains_tag_at_once`; `trust` `an_address_confirmed_by_its_emailed_link_gets_its_domain_tag_at_once` |
| SEC-027 | Medium | A tunnel cookie is bound to the hostname, not the tunnel: one from a name's earlier private tunnel skips SEC-012's measures | ISO-B5, R5 | T03, review | open (T04) | `trust` `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next`, `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing` |
| SEC-028 | Low | Underscore spellings of forwarding and identity headers reach applications | ISO-I4 | T03, review | open (T04) | `trust` `underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application` |
| SEC-029 | Info | Recovery codes are 80-bit secrets stored as unsalted SHA-256 | ASVS 6.5.2 | T03, review | open (T04) | `totp.rs` `a_new_recovery_code_carries_at_least_112_bits` |
| SEC-030 | Low | Removing a sign-in provider leaves the sessions it gave and its rules' tags | ISO-I6 | T03, review (second pass) | open (T04) | `trust` `removing_a_provider_ends_what_it_alone_vouched_for` |
| SEC-031 | Low | GitHub organization and team rules match by name; a freed name gets the tag | ASVS 10.5.2 | T03, review (second pass) | open (T04) | `github.rs` `two_organizations_with_one_name_are_told_apart` |
| SEC-032 | Low | An open terminal, desktop or `connect` connection outlives the session or pass that opened it | ISO-I6 | T04, test (L19) | open | `trust` `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it` |
| SEC-033 | Info | Without Fetch Metadata, a sibling's form still signs a visitor out of a tunnel | ISO-B3 | T04, test (LR-19) | open | `trust` `without_fetch_metadata_a_siblings_post_does_not_sign_a_visitor_out` |

## Leads

From `AUDIT-PLAN.md`. Each ends as a finding, an exception, or dismissed with the evidence.

| Lead | Turn | Outcome |
|---|---|---|
| L01 | T01 | Exception: EXC-06, proposed, widened to say that any machine learns that a name or port is taken (`trust` `a_signed_in_member_learns_only_that_a_private_name_exists`). The part that named a tunnel was SEC-002, fixed. Names under a wildcard not tested |
| L02 | T01 | Exception candidate EXC-23 and a proposal for T08: credentials can't be narrowed. `each_credential_does_only_its_own_job` shows an API token follows a demotion and ends with the account |
| L03 | T01 | Dismissed: a check reports a status line only (`control/checks.rs:180-218`), shows only to those who manage the tunnel, and its path is set by the owner's agent (`nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels`) |
| L04 | T01, T03 | Dismissed for pages, API, `/metrics`, history and health (T01), and for alert email (T03: `alert_email_reaches_only_those_who_may_see_its_subject`). Webhooks get every alert by design and are set by administrators |
| L05 | T02 | Finding SEC-013 |
| L06 | T02 | Dismissed as a way into another tunnel: codes only for published private web tunnels, sent only to that host's callback, redeemed only with the host's `__Host-` state cookie (`a_sign_in_code_works_once_for_its_host_and_its_browser`). Code running on the tunnel's own origin gets round it: SEC-012 |
| L07 | T02 | Holds through the tunnel (`identity_headers_reach_an_application_only_from_the_server`, `a_client_cannot_say_where_it_comes_from`). README says "clients can't forge them" without saying the application must be reachable only through the agent: a documentation fix for T02's fixer with SEC-013. A signed assertion is T08's proposal |
| L08 | T02 | Finding SEC-016 |
| L09 | T02 | Confirmed, Low; part of SEC-013 |
| L10 | T02 | Finding SEC-014 |
| L11 | T02 | Holds for the cookie (`a_released_name_hands_its_next_holder_nothing`); the origin's browser state does pass on: SEC-012 |
| L12 | T02 | Holds for 26 framing disagreements (`one_visitors_message_never_lands_in_anothers`) |
| L13 | T03 | No finding. Domain separation holds (`every_signed_kind_opens_only_as_itself`, `no_chosen_field_can_split_a_signed_attempt`). A leak of `session-key` costs every tunnel cookie, code and pass, and with a copy of the database the sealed provider tokens and TOTP secrets. Rotation is deleting the file and restarting, which nothing documents: README, T03's fixer |
| L14 | T03 | Holds: only a verified address links or creates (`an_address_no_provider_verified_reaches_no_account_and_no_tag`); an administrator's own provider as a way in is in the audit log (`an_administrators_own_provider_and_rules_are_ways_in_the_audit_log_shows`) |
| L15 | T03 | Holds: duplicate, respelt and comma-joined headers count as nobody; identity needs the proxy's address as the connection's peer (`a_clients_copy_in_any_spelling_counts_as_a_second_header`, `plain_headers_need_the_proxys_address_and_the_secret`) |
| L16 | T03 | The approval page says where the request came from, the code is 40 bits for 10 minutes, approval is audited (`the_approval_page_says_where_a_sign_in_came_from`). Phishing a person into approving remains, by design: part of EXC-05/EXC-20's neighbourhood, for T08's parity table. The table's edge is SEC-023 |
| L17 | T03 | Confirmed by reading: nothing requires a second factor, and the admin token takes none. EXC-05 and EXC-20; a required second factor is a proposal for the owner |
| L18 | T04 | Holds: the certificate's principal is the account's address from the directory, unique per account and never changed after the account is made (`a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only`). For the owner: the certificate names an address, so an address freed by deleting an account and given to a new one inherits `authorized_principals` lines that name it |
| L19 | T04 | The certificate lasts 360 s, permits a pty only, and its key never leaves the server. What ends a session: every revocation, but not its expiry: SEC-032. A `source-address` option is a proposal for T08 |
| L20 | T04 | Holds as documented: the pass is in `~/.magicpipes/connect.json` (0600), every revocation ends it and its open connections (`every_revocation_…`), it opens nothing but `connect`. Expiry: SEC-032 |
| L21 | T04 | Holds on ports, the gateway and the management host (`a_client_that_is_no_trusted_proxy_cannot_say_where_it_comes_from`, `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway`) |
| L22 | T04 | Holds: `destination` is ignored, malformed DER closes that desktop only (`a_desktop_goes_to_its_own_machine_whatever_the_page_asks`). No TPKT mutation corpus was run: T06 (L33) |
| L23 to L27 | T05 | |
| L28 to L34 | T06 | |
| L35 to L39 | T07 | |
| LR-01 (T01 review) | T03 | Finding SEC-024 |
| LR-02 (T01 review) | T08 | An API token can add an SSH key, a machine and another token, so a leaked token makes credentials that outlive it (with L02, EXC-23; SEC-009 covers recovery) |
| LR-03 (T01 review) | T03 | Holds: an unverified address counts for nothing (`an_address_no_provider_verified_reaches_no_account_and_no_tag`). Found on the way: SEC-026 |
| LR-04 (T01 review) | T02 | Confirmed; part of SEC-007 (`an_agents_removals_and_new_tunnels_are_in_the_audit_log`) |
| LR-07 (T02 tests) | T03 | No address with markup can be stored (`no_way_in_keeps_an_address_with_markup`); the missing escape is SEC-025 |
| LR-08 (T02 tests) | T02 | Finding SEC-020 |
| LR-09 (T02 tests) | T09 | A client that sends `x-magicpipes-probe` gets `x-magicpipes-probe-ack: <tunnel id> <nonce>` back, so anyone learns a public tunnel's id. Ids aren't secrets (T01); the reviewer did not take it up. Info |
| LR-10 (T02 review, U-1) | T03 | Dismissed: nothing a member, machine or provider chooses made the load fail (`no_value_a_member_or_provider_chooses_stops_the_directory_loading`) |
| LR-11 (T02 review, U-3) | T08 | Firefox and Safari were not tried for anything in `browser_keeps_tunnels_apart` |
| LR-12 (T02 review, U-4) | T05 | `agent/forward.rs` logs the server-sent `peer` with `%` at debug level: a hostile server could put newlines in the agent's log |
| LR-13 (T02 review) | T09 | `control/mod.rs:146-152`: `run_address` was inserted under `serving`'s doc comment, which now describes the wrong function. Refused registrations (the SEC-008 refusal) leave no audit entry |
| LR-17 (T03 review) | T06 | SEC-022's fix: with the client table kept full, a blocked overflow bucket (an IPv4 /24 or IPv6 /48 hashed with others) is a password lock-out for 5 minutes, not a slow-down; about 34,000 random /24s block every bucket |
| LR-18 (T03 review) | T09 | SEC-018's fix: many revocations in one second move an account's `sessions_valid_after` ahead of the clock; only the account itself or an administrator can do it. Info |
| LR-19 (T03 review; U-5) | T04: terminal and desktop WebSockets go by `Origin` and hold; the tunnel sign-out is SEC-033; the rest, to T08 as documentation | Browsers without Fetch Metadata (Safari before 16.4): a sibling's form still signs a visitor out of a tunnel, a script's `fetch` can start a tunnel sign-in, and `Origin: null` passes the management host's login-CSRF guard (`mgmt/ui.rs:975-983`). Not tried in such a browser; the README doesn't say |
| LR-20 (T03 fixer, review U-1) | T04: settled for Chrome, no bypass. The relaying worker reads nothing; the first navigation it relays never completes (one tab that never loads, once per browser), and by the next visit the worker is gone (`browser_a_relaying_worker_does_not_keep_the_visitor_out`). Firefox and Safari not tried. Was: | A worker that relays navigations (`respondWith(fetch(event.request))`) made the navigation hang in Chrome when the fixer tried it. Does `Clear-Site-Data` reach a response a worker fetched? A bypass of SEC-012's fix, or a way to deny the tunnel to that browser |
| LR-21 (T03 review, U-4) | T06 | A device login approved twice at once creates two enrollments; the second's secret is never shown. Is its row listed, counted or expired? |
| LR-22 (T03 review, U-6) | T09 | `store/settings.rs:157-160` reads any unknown sign-in rule kind as an allowed domain; a `match` that fails closed would be safer for the next kind. Info |
| LR-23 (T03 review, U-7) | T06 | If the settings reload fails after a provider is removed, the provider stays usable in memory until the next change |
| LR-24 (T03 review, U-3) | owner | The self-removing worker also unregisters a private application's own service worker once, for a browser with no marker (one that signed in before this change, or a new one) |
| LR-15 (T03 tests) | T06 | About 50 addresses asking for sign-in links to about 40 real accounts use up the server's 500 messages an hour, and then no sign-in link or invitation goes out for an hour (`control/email.rs:49-56`); not run |
| LR-16 (T03 tests) | T09 | `pooled_connections_carry_only_their_own_tunnels_requests` failed once in a TLS connect while the whole suite ran, and passed alone and on the rerun: a flaky test, or a server that refuses a connection under load |
| LR-14 (T02 review, ASVS) | T08 (EXC-24 candidate) | No OCSP stapling (12.1.4), no ECH (12.1.5), no CSP `report-to` (3.4.7), no COOP on the callback page (3.4.8), no inactivity timeout on the tunnel cookie (7.3.1), HSTS without `includeSubDomains` (3.4.1): decide each as a finding, an exception or n/a |
| LR-05 (T01 review; again T03-R-8) | T09 | `api_status` in `mgmt/upgrades.rs` relies on `is_admin()` alone. Inline `is_admin()` checks beside `authorize` (`mgmt/api.rs:446`, `control/tags.rs:217`, `:238`, `control/views.rs:284`, `mgmt/ui.rs:189`, `:419`, `:624`): each equals `authorize(Manage, Org)` today; Info |
| LR-06 (SEC-001) | T03 | Not reachable in 0.2.0: `normalize_email` refused quotes and white space there too, and every text put into a message has control characters removed (`mail_goes_only_to_the_address_kept_and_its_lines_are_the_templates`; `git show cb242fe:crates/magicpipes-server/src/control/users.rs`). The man-in-the-middle advisories (-0560, -0562, -0565) apply to a server whose mail goes over STARTTLS: T07 |

## For the owner

Decisions only the owner can make, added as they come up: exceptions to sign, proposals (new
dependencies, design changes, wire or schema changes), fixes marked `needs-bench`.

**The two that matter most (High, open until decided):**

1. **SEC-012: what a name's next holder inherits (T02, T03).** A service worker a public tunnel
   left in a visitor's browser can act at the next tunnel of that name. Since T03 the two workers
   tested in Chrome can no longer finish a sign-in or read a private application: the server
   replaces the worker on the visitor's first visit. What is left without a decision: the
   previous holder's cached page shows once at the tunnel's address (a fake sign-in form is
   possible), the replacement depends on the browser's update check, only Chrome was tried, a
   worker that relays navigations is not settled (T04), and SEC-027 (T04). What closes it is a
   rule about names. Choose: (a) a released name stays with its account and only an
   administrator hands it to someone else; (b) a name another owner held, or that was public,
   can't become a private tunnel's without an administrator's word; (c) accept the remainder as
   an exception and tell people. The same rule would settle SEC-007, the rest of SEC-017 and
   ISO-R5.
2. **SEC-013: a page on one tunnel acts on another as its visitor (T02).** Choose: (a) an edge
   rule for private tunnels: refuse `POST`, `PUT`, `PATCH`, `DELETE` and WebSocket handshakes
   whose `Sec-Fetch-Site` is `same-site` or `cross-site` (or whose `Origin` isn't the tunnel's
   own), unless the tunnel opts in. It breaks a front end on one tunnel calling an API on
   another, identity providers that post back into a private application (SAML POST binding,
   `response_mode=form_post`) and WebSockets between tunnels; clients that aren't browsers are
   unaffected. (b) An exception: application owners check `Origin` themselves (the README now
   says so).

**Behaviour that changed and needs your confirmation:**

3. **SEC-003 (T01).** `magicpipes add --public` over an existing private tunnel is refused with
   `public_not_allowed`; remove and add again. 0.2.0 allowed it.
4. **SEC-008 (T02, T03).** `magicpipes add` over an existing public port takes a narrower
   allow-list but refuses a wider one, `--allow-any` included ("remove it first"); a wider list
   from any other client is kept as stored and audited (`tunnel.allow_kept`). 0.2.0 replaced the
   list in place.
5. **SEC-012's measures on private tunnels (T02, T03).** (a) A browser's first sign-in to a
   tunnel clears that origin's cache and storage (`Clear-Site-Data`), so a private application
   loses local storage, IndexedDB and its own service worker once per browser and tunnel (a
   `__Host-mp_cleared` cookie remembers it for 400 days). Browsers that signed in before this
   change are cleared once. (b) A browser without that marker asking for a service-worker script
   on a private tunnel gets a worker that removes itself. (c) Applications can no longer set
   cookies named `__Host-mp_*`. (d) `/.magicpipes/` is MagicPipes' on public tunnels too.
5a. **SEC-021 (T03).** `GET /.magicpipes/logout` no longer signs out; it shows a page with a
   button. A link to it in an application now takes one more click.
5b. **SEC-020 (T03).** 19 forwarding headers a client sends are dropped (`X-Forwarded-Port`,
   `X-Forwarded-Prefix`, `X-Original-URL` and others) unless the peer is a trusted proxy.
5c. **SEC-022 (T03).** While an attack keeps a sign-in limiter's table full, accounts and clients
   that don't fit share counters; a client whose shared counter is blocked can't sign in with a
   password for up to 5 minutes (lead LR-17, T06).
6. **SEC-010 (T02).** While the directory can't be reloaded after a change, nobody is admitted to
   any private tunnel (retried every 5 s). Before, the old grants stayed.

**Other decisions:**

7. **SEC-007.** Should a name that was private stay private for new registrations until its
   owner or an administrator releases it? (Part of 1.)
8. **SEC-009.** What "Reset password" does about SSH keys, machines and unused enrollment tokens:
   remove those added recently, remove all, or list them for review. The fixer suggests listing
   them and always deleting unused enrollment tokens.
9. **SEC-005 / SEC-011.** Should administrators be able to add reserved names, or approve names?
9a. **SEC-024.** An actor for what the server does on its own (`session.ended`, the idle
    `user.disable`), which the audit log shows as `anonymous`.
9b. **A required second factor** (L17, EXC-05, EXC-20): a setting that requires sign-in codes
    for password accounts or for administrators, and one that turns the admin token off.
10. **Exceptions proposed, for your signature** (`EXCEPTIONS.md`): EXC-01, EXC-05, EXC-06,
    EXC-13, EXC-14, EXC-17, EXC-20.
    EXC-13 covers SEC-014 and shouldn't be signed before 1 and 2 are decided. In EXC-01 and
    EXC-06: every member sees every public tunnel with its owner's email address, and any machine
    learns that any name is taken; neither is documented.
11. **`needs-bench` on static Linux**: SEC-006, SEC-012, SEC-015, SEC-016, SEC-017 (T02) and
    SEC-019, SEC-020, SEC-021, SEC-025 (T03): all data path. macOS, traffic suite: T02's run
    showed nothing outside the noise. T03's fixer measured `upload_1gib` 14% worse (±13%) and
    did not re-run; the auditor re-ran the same two builds (`scripts/bench/compare.sh base new`,
    3 rounds): `upload_1gib` +4% worse with the runs overlapping, small requests within 1%,
    `iperf_1` 7% better, server memory after the suite 83.0 against 93.1 MB (the fixer's run had
    it the other way round: 92.1 against 85.5). So nothing consistent on macOS, and `CLAUDE.md`
    says a Mac result can move 10% from code layout alone. The `memory` and `wan` suites and
    musl were not run; the audit did not start the Lima VM, which is the owner's.
12. **EXC-23 (candidate, T08)**: credentials as wide as their user (lead L02).

## Not done or not checked

What a turn skipped and why (a browser test with no Chrome, a Windows path with no Windows).

- T01: names under a wildcard hostname for L01 (needs a server CA in the test configuration);
  ISO-I8 through an administrator-made provider and through tag rules end to end (T03, with
  `FakeOidc`; the fixer's unit test covers the rule entry); ISO-I7 for SSH keys, terminals and
  desktops (T04); alert email and webhooks end to end (T03).
- T01: the reviewer did not fetch the ASVS 5.0.0 text (requirement numbers from memory of its
  structure), read `mgmt/accounts.rs` and `mgmt/ui.rs` only at the `is_admin()` sites, did not
  read `gateway.rs`, and did not sweep the scope for panics (T06 does).
- T01: Windows clippy (CI's job) was not run; no Windows here. `scripts/bench` not run: no
  data-path file changed. `scripts/smoke-test.sh` not run.
- T02: a name under a wildcard hostname (ISO-R1, L01); a provided certificate naming the
  management host end to end (unit test only); ISO-I3 payloads through provider fields (T03);
  ISO-B2 by a form navigation; framing and caching of the callback in a browser (headers only).
- T02: the fixer's benchmark is macOS, traffic suite only. Static Linux, `memory` and `wan` were
  not run. The benchmark's requests carry no cookies, so SEC-006's and SEC-017's per-request cost
  isn't in it.
- T03: the first reviewer checked the fixes and the ASVS chapters but read the scope's code only
  along the fix paths; the auditor ran a second fresh reviewer for the rest (`turns/T03/REVIEW.md`
  "Second pass"). Neither used a browser other than Chrome; outbound requests from the scope
  (provider discovery, GitHub, mail) are T07's.
- T03: turning on sign-in codes and removing a password as revocations were read, not tested;
  forms to every POST route from a sibling (two tried in Chrome, the rest by the T01 matrix);
  emailed-link exhaustion (LR-15); the `Relay` worker (LR-20).
- T03: Windows clippy, `scripts/smoke-test.sh`, static-Linux benchmarks not run.
- T02: only Chrome was used. The reviewer read `listen.rs`, `proxy_header.rs`, `data/pool.rs`
  and `data/io.rs` lightly, and did not rerun clippy, `cargo deny` or e2e (the auditor did).
  Windows clippy and `scripts/smoke-test.sh` not run.
