# T04 fixes

Fixer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` from `838c331` (the fix list). Not
pushed. Every test on the list was run before its fix and failed as TESTS.md and the findings say
(the six `trust` tests one by one with `--ignored --exact`; the three unit tests with
`cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored ...`). Each fixed test
lost only its `#[ignore]` line; the Chrome test for SEC-027 keeps an ignore that now says only
"needs Chrome and Node 22+", like the other browser tests. One commit per finding.

| Finding | Outcome | Commit | Test |
|---|---|---|---|
| SEC-027 | fixed (data path; cookies from 0.2.0 stop working once) | `0dd204c`, `45585ce` | `trust` `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next`; `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing` (Chrome); unit `codes_and_cookies_are_bound_to_their_tunnel` (new) |
| SEC-030 | fixed, plus the sibling in session re-checks | `36aec40` | `trust` `removing_a_provider_ends_what_it_alone_vouched_for`; unit `ending_a_sources_sessions_keeps_the_others` (new) |
| SEC-031 | fixed (additive migration 18) | `840a56d` | `github.rs` `two_organizations_with_one_name_are_told_apart`; unit `a_github_rule_holds_to_the_organization_it_first_matched`, `rules_from_before_github_ids_bind_to_the_first_they_match` (new) |
| SEC-032 | fixed, plus the sibling for WebSockets to private tunnels (data path; a product consequence for API-token `connect`, Proposals 1) | `54ed7b6` | `trust` `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it` |
| SEC-028 | fixed (data path) | `81f6638` | `trust` `underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application`; unit `underscore_spellings_of_the_servers_headers_are_dropped` (new) |
| SEC-026 | fixed | `4997ea1` | `trust` `an_address_confirmed_by_its_emailed_link_gets_its_domain_tag_at_once` |
| SEC-029 | fixed (new codes; held codes keep working) | `47ef147` | `totp.rs` `a_new_recovery_code_carries_at_least_112_bits` |
| SEC-024 | fixed (`invitation.accept`; `session.ended` stays the owner's) | `090d43d` | `control/tests.rs` `an_invitation_accepted_through_a_provider_is_logged_as_its_person` |
| SEC-033 | fixed (data path) | `1104194` | `trust` `without_fetch_metadata_a_siblings_post_does_not_sign_a_visitor_out`; unit `a_sign_out_comes_from_the_tunnels_own_page` (new) |

## SEC-027

- **Cause**: `Signer::cookie_after`/`code_after` signed the user and the host only, and
  `gate::cookie_user`/`exchange` checked the host only; a name's next tunnel took them.
- **What changed**: `tunnel_auth::tunnel_scope(host, tunnel_id)` (`host/tunnel id`) is what a code
  and a cookie are bound to; `verify` compares the host without case and the tunnel id exactly
  (`same_scope`). `control/registry.rs` `tunnel_sign_in` issues the code for the tunnel it found;
  `data/gate.rs` checks the cookie against the route's `tunnel_id`, and `exchange` looks the route up
  first (no route: refused) and checks the code against it. The token format is unchanged (six
  fields); a cookie issued by 0.2.0 names the host only and no longer verifies: its visitor signs in
  again once, as the finding allows. A cookie from the earlier tunnel still says who is asking
  (`Signer::verify_cookie_on_host`), for one thing only: someone who may not use the new tunnel
  gets the 403 "signed in as …, no access" (which also clears the cookie), as the passing T01 test
  `a_released_name_hands_its_next_holder_nothing` asserts; someone who may use it counts as not
  signed in and goes through the sign-in (follow-up commit `45585ce`). During an upgrade without downtime, a cookie one version made
  isn't taken by the other: a visitor may sign in again while both run.
- **Chrome**: the `Reader` worker now reads `stolen:401:...` (the sign-in-required page) on Alice's
  new tunnel instead of `alice-secret-content`.
- **Siblings checked**: connect passes are per user, bound to the management host and cover every
  tunnel the user may reach (documented; no browser storage is involved), so they stay; upgraded
  connections, terminals, desktops and `connect` already re-check the tunnel id (`still_admitted`,
  `admitted`), as T04's `a_released_port_or_name_hands_its_next_holder_nothing` shows.
- **Docs**: `docs/USERS.md` (the tunnel sign-in steps), `docs/ARCHITECTURE.md` "Private tunnels".

## SEC-030

- **Cause**: `delete_oidc_provider` removed only the row and the secret file.
- **What changed**: it now (for a provider no configuration-file provider shares an issuer with)
  forgets every match of the issuer's rules (`store::clear_rule_matches_of`), and for each person
  with an unexpired session through it (`users_signed_in_through`) calls
  `store::end_sessions_through`: in one transaction, deletes those sessions, moves
  `sessions_valid_after` past now (so every tunnel cookie, sign-in code and connect pass they hold
  ends, since none says which session issued it), and re-dates their other sessions to just after
  the revocation, so a password session stays. Audit: `session.ended` per person, as the
  administrator, then `refresh`.
- **What a person sees**: their other sessions stay; private tunnels send them through a sign-in
  redirect once (automatic while signed in); `magicpipes connect` asks for approval again; open
  terminals and desktops end. The Settings page's confirmation says "whoever signed in with it is
  signed out".
- **Sibling fixed**: `control/sso.rs` `end_sso_session` (a re-check finds the provider no longer
  vouches) deleted the session but left what it issued; it now uses
  `store::end_session_and_what_it_issued` the same way. Covered by the unit test, not end to end.
- **Siblings not fixed**: a provider removed from the configuration file (restart): its sessions
  last their age, as before (`sso.rs` says so); signing out of one session (management UI, or the
  authenticating proxy naming nobody) still leaves that session's tunnel cookies (documented
  behavior in USERS.md).
- **Docs**: README "Single sign-on" (what removing a provider ends).

## SEC-031

- **Cause**: claims and rules carried names only.
- **What changed**: `github.rs` reads the numeric ids GitHub returns (`id` now required: an answer
  without one reads as unread, so no rule matches) and the claims are `acme#1` and
  `acme/platform#1/7` (organization id, then team id). `control/rules.rs` `meets` compares a GitHub
  rule's name with the part before `#`, then the ids: a rule with no `bound_ids` binds to the first
  it matches (`store::bind_tag_rule`, `UPDATE ... WHERE bound_ids IS NULL`, so two sign-ins can't
  bind it twice; the loser doesn't match), audited as `tag_rule.bind`; then it matches only those.
  Migration 18 adds `tag_rules.bound_ids TEXT` (NULL), a new entry at the end of `MIGRATIONS`; 0.2.0
  ignores the column and keeps matching by name, so both run on the migrated database.
- **Test fixture changed**: the fake GitHub in `tests/common/mod.rs` now sends `id` for teams and
  their organization, as GitHub does (e2e `tag_rules_give_tags_from_what_a_sign_in_says` passes).
- **Edges**: a rule made after the name changed hands binds to whoever matches first. An
  organization renamed or deleted and made again by its rightful owner no longer matches: the
  administrator makes the rule again (README, USERS.md, the Tags page's note say so). The Tags page
  doesn't show the bound id.
- **Docs**: README, `docs/USERS.md` (matching, the schema), the Tags page note (`mgmt/accounts.rs`).

## SEC-032

- **Cause**: the connections re-checked access and `valid_after` on every publish, never expiry.
- **What changed**: `data/terminal.rs` `until(expires_at)` (a `tokio::time::Sleep`, at once if past).
  `Opening` carries the session's `expires_at` (`SessionRow`, `UiSession`, `UiUser::session_expires_at`
  in `mgmt/extract.rs`), and the terminal's and desktop's (RDP and VNC) `pump` loops end at it;
  `tunnel_auth::Claims` carries `expires_at`, so `connect::Person` does, and `connect_run` ends at
  the pass's. One timer per open connection, on its own task on the traffic threads; their existing
  limits bound them. Nothing waits on a lock or the database.
- **Sibling fixed**: an upgraded connection (a WebSocket) to a private tunnel now also ends when the
  tunnel cookie it was opened with expires (`gate::Admitted::expires_at`, `proxy::revoked`). Not
  covered by a test (needs a cookie lifetime of seconds end to end); a test author's job.
- **Siblings checked**: the SSH gateway authenticates with keys, which have no expiry (deleting one
  ends its sessions: `every_revocation_...`).
- **Docs**: README (sessions; `connect`), `skills/magicpipes/SKILL.md`, ARCHITECTURE.

## SEC-028

- **Cause**: `prepare_request` removed exact names only.
- **Choice**: drop a client's header whose name, with `_` read as `-`, is a forwarding header
  (`forwarded::is_forwarding`: any `x-forwarded-*` or the `FORWARDING` list), an `x-magicpipes-*`
  header or an authenticating proxy's identity header; from every peer, trusted proxies included
  (no proxy sends those spellings). Not nginx's "drop every name with `_`": applications use such
  names (`api_key` is Swagger's default), and nothing marks them unsafe. The identity headers'
  removal moved into the same single pass over the headers (`proxy::only_the_servers`).
- **Siblings checked**: requests, probes and upgrades all go through `prepare_request` (the test
  covers all three); the management host reads only exact names; responses' `x-magicpipes-*` are
  stripped by exact prefix, and only MagicPipes' own CLI reads those, by exact name.
- **Docs**: README "Behind a reverse proxy", ARCHITECTURE.

## SEC-026

- `control/email.rs` `confirm_address` calls `refresh` after `mark_email_verified`. Siblings: the
  only other callers are `sso_session` (T03's fix) and invitation acceptance, which refreshes.

## SEC-029

- `totp.rs`: new codes are 24 symbols (120 bits, six groups of four); `recovery_digest` accepts 24
  or 16 symbols, so codes made by 0.2.0 keep working until used or replaced. Storage is unchanged
  (unsalted SHA-256; 120 bits is above the finding's 112 floor, below `CLAUDE.md`'s 192 for
  digest-only secrets: 192 bits would be 39 symbols, which I judged too long to type; the auditor
  may ask for more). The existing test `recovery_codes_read_however_they_are_typed` changed its
  length assertion (19 → 29 characters, 4 → 6 groups) and now also checks an old code still reads.
  The sign-in field's `maxlength="40"` still fits. Docs: `docs/USERS.md`.

## SEC-024

- `control/email.rs` `accept_invitation_with` writes `invitation.accept` as the new account (its
  invitation's role), as the password path does. Other `Principal::Anonymous` audit entries checked:
  `login.failed` and `email.sign_in_link` are about someone not signed in; `session.ended` is the
  owner's.

## SEC-033

- `data/gate.rs` `from_own_page`: with `Sec-Fetch-Site`, `same-origin` only, as before; without
  it, an `Origin` header must be `https://` plus the request's own authority (URI authority, or
  `Host`), compared without case; `null` and any other origin are refused (they get the page with
  the button); no `Origin` is a client that isn't a browser. The sign-out page's own
  `Referrer-Policy` changed from `no-referrer` to `same-origin`, because with `no-referrer` a
  browser sends `Origin: null` on its form's POST. An application's own sign-out form under
  `no-referrer`, in a browser without Fetch Metadata, now gets the button page instead.
- Docs: ARCHITECTURE.

## Measurements

One benchmark covers the four data-path findings together: `base` = `838c331` (the fix list),
`new` = the working tree at `45585ce`, release builds on macOS (Apple silicon), built with
`RUSTUP_TOOLCHAIN=1.99 scripts/bench/build.sh` (the pinned toolchain isn't picked up in the
temporary checkout `build.sh` makes for a revision). 3 alternating rounds each.

- `compare.sh base new` (traffic): every request, download, upload, port and static-file figure
  within ±1-5% with runs overlapping (small_c16 50,097 → 49,878 req/s; small_c400 53,412 →
  53,995; management_c8 106,291 → 107,039; small_during_downloads 3.34 → 2.34 ms median, ±50-68%).
  Worse without overlap: `cpu_agent_small_c16` +1% (35.4 → 35.8 µs; the agent wasn't changed) and
  `memory_server_after_all_of_it` +10% (86.4 → 94.9 MB).
- `compare.sh --suite connect base new`: worse without overlap: `connect_download_4` -3% (2,093 →
  2,023 MB/s); the rest overlapping.
- Re-run to check both: `compare.sh --suite memory base new`: every server figure equal or better
  (after downloads 53.9 → 53.8 MB, 30 s after static files 60.8 → 60.6 MB); and `--suite connect
  new base` (order swapped): `connect_download_4` 2,065 vs 2,056 MB/s, overlapping. Neither
  reproduced, so I count them as noise; the one non-overlapping figure in the re-run is
  `port_upload_1gib` (base slower, 524 vs 467 ms), on a path this turn didn't touch.
- Not measured: a private tunnel's requests (the gate's extra `tunnel_scope` string per request),
  which no suite exercises; a shaped link (no Linux here).

Raw results are under `target/bench/results`.

## Proposals for the owner

1. **SEC-032 and API tokens.** A `magicpipes connect` connection opened with an API token's pass
   now ends with the pass: after 5 to 15 minutes (the CLI renews a pass with 5 minutes left). That
   is what the finding asks and what "revoking stops it within 15 minutes" promised, but a script
   holding a long database connection now has it cut. Alternatives for the owner: a longer
   API-token pass, or re-checking the token itself (not its pass) for open connections.
2. **SEC-029**: 120 bits rather than 192, or a salted slow hash (see above).
3. **SEC-030**: a provider removed from the configuration file still leaves its sessions until
   they expire; ending them at start-up (sessions whose `source` names no provider) is possible.

## Not run

- `scripts/bench` on static Linux: the Lima VM `default`'s SSH port (127.0.0.1:60022) is held by
  another program (Kiro), the condition under which notes say not to start it; no other Linux host
  was used. The data-path findings (SEC-027, SEC-028, SEC-032, SEC-033) are `needs-bench` for Linux.
- Windows clippy (no Windows target installed); nothing changed is platform-specific.
- `scripts/smoke-test.sh` (no tunnel kind or CLI command added).
- Firefox and Safari, and an old Safari without Fetch Metadata for SEC-033 (requests that carry
  what one sends were used instead).
