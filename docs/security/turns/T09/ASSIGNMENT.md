# T09 assignment: regression, and what eight turns left open

The last turn with a fix pass. T10 only closes. So this turn does three things: tests and fixes
for the findings T08's review left (one of them High), a regression pass over the whole trust
suite, and a reading of every fix of the audit together.

- **Base commit**: `5f8b571` (the T08 verdict). The audit's first commit is `2c5803b`; product code
  changed by the audit is `git diff 2c5803b..HEAD -- crates/ docs/ README.md docker/ *.toml`.
- **Scope**: the whole workspace, `tests/common/`, `trust.rs`, `scripts/browser-*.mjs`.
- **Attackers and entry points**: T1 (unauthenticated clients on both listeners) for part A's
  first items; every attacker for the regression.
- **Read first**: `docs/security/LEDGER.md` ("Now", the Findings table, the leads marked T09,
  "Not done or not checked"), `turns/T08/VERDICT.md`, `turns/T08/REVIEW.md` (candidates T08-R-1
  to T08-R-3 and "Unconfirmed").

## Part A (test author): tests for open findings and leads

Each test has a control that passes. A test that shows a flaw stays `#[ignore = "SEC-NNN: …"]`
(or "SEC candidate T09-n" for something new) and goes in TESTS.md's Candidates table.

1. **SEC-077, the tunnels' side (High, open; no test yet).** `findings/SEC-077-*.md` and
   `turns/T08/REVIEW.md` have the mechanism. In `listen.rs`, beside
   `a_few_clients_that_asked_once_cannot_hold_every_place`: the tunnels' side with
   `max_connections = 4`, `max_per_client = 2`, PROXY on. Two client addresses that are
   different /64s **of one IPv6 /48** each keep two connections with a request under way that
   never finishes (a head with `content-length`, part of the body, then nothing). A visitor from
   another network must then be answered within a few seconds. Controls: answered before the
   four connections, and after they close; **and a request under way from another network that
   started before the four (a slow download) is still served to its end**, so the test fails a
   fix that cuts innocent requests. A second case for upgrades: the four connections each hold
   an upgraded (101) stream to a tunnel of the attacker's own. Expected to fail.
   A third test records the remainder and is expected to stay as a record: the four places held
   by four clients on four **different** networks (four IPv4 addresses), each within its share;
   say in TESTS.md what happens to the newcomer.
2. **SEC-083 (Medium, open).** The reviewer's test (`turns/T08/REVIEW.md` T08-R-1): a side with
   two places and `busy_gives_way_after` 1.5 s; two connections each send a POST with
   `content-length: 4` and `ab`, then every second `cd` and the next half request in one write;
   a newcomer must be answered within 5 s. Expected to fail.
3. **SEC-084 (Low).** Where the limit for a request's head is: a request with 60 KiB of `Cookie`
   to the management host and to a tunnel is served; with 70 KiB it gets 431. And in Chrome, if
   the existing browser harness makes it cheap: 16 cookies of 4 KiB set for the base domain by
   a page on one tunnel, then a request to the management host. This pins EXC-13's new edge.
4. **SEC-085 (Info).** Extend `config.rs` `a_config_error_does_not_quote_a_secret_written_inline`
   with `[smtp] password = 83920174` (no quotes), and the agent's `config.json` path with a
   number where a string belongs. Expected to fail.
5. **SEC-082's number (lead LR-49).** The trust test asserts 160 MiB; the documentation says
   about 184 MiB a connection; the reviewer reads 200 to 215. Add the upload direction (an
   agent that answers at once and never reads request bodies, 224 visitors uploading) and
   visitors that fill every buffer, and report the largest growth seen in three runs. Don't
   change the existing test's number: report what the number should be.
6. **Lead LR-51.** An application answering 70 KiB of response headers: what the visitor gets,
   and whether it shows as "Couldn't reach app".
7. **Lead LR-52.** `session.ended` is audited as `anonymous`: a test in the shape of
   `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins`. Expected to fail.
8. **SEC-081's rest.** Two stalled providers and a third that answers: a record of what happens
   (the fix is the owner's), ignored if it fails.
9. **Lead LR-56 (a gate failure in T08).** `a_hostile_server_reaches_only_the_targets_its_user_configured`
   failed once: `magicpipes add … --json` did not return in 120 s though the agent logged the
   tunnel ready. Find out which it is: the harness (`cmd.output()` waiting on a pipe the
   detached agent inherited) or the product (`add` hanging after its tunnel is ready). If the
   harness, fix the harness. If the product, a test that shows it, ignored.
10. **Lead LR-53.** `listen.rs` `on_a_side_with_a_limit_requests_that_never_finish_give_way_too`
    has 100 ms of slack; `e2e` `rdp_desktops` binds again a port it just closed (`e2e.rs:1224`,
    `:1369`). Make both independent of timing without changing what they assert.
11. **Leads LR-47 and LR-48.** `CertManager::hosts` under one agent's churn of names with the
    dev CA (does the map grow without bound for a week?); a DNS client that stalls the DNS-01
    responder mid-query over TCP while another client's query is timed; a hostile server that
    opens an upgrade on a kept stream after a tunnel is registered again.
12. **Lead LR-30.** Firefox is installed. Can the SEC-012, SEC-013 and SEC-014 browser tests run
    in it without a new dependency? If yes, run them and report; if not, say exactly why.
13. **SEC-073.** The Settings page shows the warning for `tls = "none"` mail: check it in Chrome
    with the browser harness (the fix was never looked at in a browser).

## Part B (test author): regression

- Run the whole `trust` suite, the server unit tests and `e2e` **five times** each and list
  every test that failed even once, with its output. For each: the test's fault (fix it, no
  assertion changed) or the product's (a candidate).
- A table in TESTS.md: every finding the ledger marks `verified`, its test, and whether that
  test exists under that name, is not ignored, and passed. The ledger's Findings table has the
  names. A finding whose test is missing or ignored is reported, not repaired silently.
- Every test named under "Pinned by" in `docs/security/EXCEPTIONS.md` and in a `holds` status
  of `docs/security/ISOLATION.md`: does a test of that name exist (`grep`)? List the ones that
  don't.
- The Linux-only test for SEC-053 has never run. The Lima VM on this computer may be used the
  way `scripts/bench/README.md` describes, for this test and for SEC-082's number on Linux;
  stop it when done and touch nothing else in it. If that doesn't work, say so.

## Part C (reviewer): every fix together, and the rows still open

Besides the fixes of this turn:

- **The audit's whole change to the product** (`git diff 2c5803b..HEAD`, product paths): read
  it as one change. Does a later fix undo an earlier one? Do the `old_peers_still_parse` tests
  still cover every `proto.rs` change? Is every `MIGRATIONS` entry appended, with a test that
  migrates an old database? Any `unwrap`, `expect` or slicing on remote input added by a fix?
  Any secret logged or put in a URL by a fix? Any unbounded buffer, map or queue added?
  Any page changed without `Posted<T>` or with a `style` attribute?
- **OWASP-COVERAGE.md rows that still begin "not assessed in full"**: V1, V5, V11, V12, API10,
  C2. Earlier turns covered their parts. For each, say what its final status is and the
  evidence (a test, a file), or what was never assessed.
- **ASVS 15.3.6** (lead LR-54): the page scripts (`ui.js`, the terminal and desktop pages).
- **Info leads to settle by reading**, each as a finding (with attacker and path), or dismissed
  with the evidence: LR-05, LR-09, LR-13, LR-18, LR-22, LR-37, LR-39, and LR-43's rest
  (`Holder::of` per static request; `mark_email_verified` between the two checks in
  `sso_session`).
- **Exceptions**: for each entry in `EXCEPTIONS.md`, is the "Told where" true today (the README
  or page says it)? List the ones where the person taking the risk is not told.

## For every part

- **Out of scope**: anything on Windows; pushing, tagging, release keys, registries, CI
  secrets; benchmark-sized floods; any request to a host other than this computer (public
  documentation and the OWASP texts may be fetched; nothing about this project goes out).
- **Owner approvals in force**: one, given on 2026-11-30 after this assignment was first
  written. **SEC-013: the owner chose the edge rule** (ledger "For the owner" 2, option (a)):
  for private tunnels, refuse `POST`, `PUT`, `PATCH`, `DELETE` and WebSocket handshakes whose
  `Sec-Fetch-Site` is `same-site` or `cross-site` (or whose `Origin` isn't the tunnel's own),
  unless the tunnel opts in; clients that aren't browsers are unaffected. The approval covers
  the smallest additive wire or schema change the per-tunnel opt-in needs (an optional field
  with a default, or an appended migration, as CLAUDE.md's compatibility rules say); the fixer
  says exactly which, and the owner sees it in the final report. The owner's reason: the
  product isn't really in use yet, so a changed default is acceptable.
  Not to be built: every other item in the ledger's "For the owner", and any other new
  dependency, wire or schema change, or change to CI workflows.
  **One exception, as in T08**: SEC-077 is High and must be fixed. If closing it on the
  tunnels' side changes a documented number or behaviour, build the smallest such change, say
  exactly what changed and why nothing smaller works, and it goes to the owner to confirm.
- **Data-path fixes** (`data/`, `listen.rs`, `mux.rs`, `agent/forward.rs`, `agent/serve/`) are
  measured with `scripts/bench` (alternating builds, macOS and static Linux; re-run before
  calling a difference noise) or reported `needs-bench`. T08 left `upload_1gib` 12% and 20%
  slower on Linux with no cause found (lead LR-50): a fixer who touches `listen.rs` measures
  that case again and, if it can, a build with SEC-077's `Answering` wrapper alone.
- **Gates when this turn began** (auditor, on `31b9b38`, the product code of the base): clippy,
  `cargo deny check` and the six ignored `browser_` e2e tests pass. `cargo test --locked
  --workspace` passes in three of four full runs (server unit 320 / 2 ignored, `trust` 102 / 12,
  `e2e` 86 / 8, CLI 66, core 51); one run failed on the test in A9 (LR-56). Ignored tests that fail and stay ignored: `trust`
  `browser_a_sibling_cannot_act_on_another_tunnel` (SEC-013),
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014),
  `a_private_name_stays_private_through_remove_and_add` (SEC-007),
  `a_password_reset_ends_what_an_intruder_added` and
  `a_password_reset_ends_an_ssh_key_an_intruder_added` (SEC-009),
  `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share` (SEC-055, EXC-18),
  `the_add_probe_connects_only_at_the_servers_own_port` (SEC-049, the owner's wire change),
  `one_member_cannot_take_every_public_port_with_several_machines` (SEC-080, the owner's);
  server unit `a_panic_under_the_registry_lock_does_not_stop_every_registration` (SEC-062, the
  owner's), `an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` (SEC-067, EXC-26).

## Fix list

Added by the auditor at triage, on `0246eff`. Every test below was reproduced failing by the
auditor on that commit (`findings/SEC-NNN-*.md` has each command). In this order: commit each
fix as you finish it, so that if the turn is cut short what is done is whole. If you run out of
time, say in FIXES.md exactly what is not done.

| # | Finding | Severity | Test | Notes |
|---|---|---|---|---|
| 1 | SEC-013 | High | `trust` `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel` (21 requests that must not reach the application); `browser_a_sibling_cannot_act_on_another_tunnel` (Chrome, run with `--ignored`); `the_edge_rule_leaves_a_tunnels_own_pages_other_clients_and_public_tunnels_alone` must keep passing (38 allowed cases) | **The owner approved the edge rule** ("Owner approvals in force" above). The per-tunnel opt-in is part of it: the smallest additive, backward-compatible way to carry it (CLAUDE.md "Wire compatibility", "Persistent formats"; old agents and servers must keep working, with the rule on by default for them). You add the opt-in's test (an e2e test, as CLAUDE.md asks for user-visible behaviour), README, ARCHITECTURE.md, `skills/magicpipes/SKILL.md`, the smoke test if a CLI flag is added, and a line for the release notes saying the default changed. The check is on the request path: no database, no lock (CLAUDE.md "Performance rules"); measure |
| 2 | SEC-077, the tunnels' side | High | `listen.rs` `one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish`, `one_network_cannot_hold_every_tunnel_place_with_upgrades_of_its_own` | One network allocation (an IPv6 /48) must not be able to hold every place of the tunnels' listener. The control in the tests is a slow download from another network that must be served to its end: a fix must not cut innocent requests to make room. If a documented number or behaviour changes, build the smallest such change, say what and why nothing smaller works: it goes to the owner. `four_networks_within_their_shares_still_hold_every_tunnel_place` records what remains and is not yours to change: if your fix changes what it records, say so and leave it failing for the auditor. Data path: measure, and measure `upload_1gib` on Linux again (LR-50) |
| 3 | SEC-083 | Medium | `listen.rs` `requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side` | Fix it if the mechanism of 2 covers it or a small change does; otherwise leave it open and say what it would take (the owner's, ledger 9m). Either way correct ARCHITECTURE.md's "512 new requests a second … a new TLS handshake": no handshake is needed |
| 4 | SEC-088 | Medium | `trust` `both_directions_full_on_one_tunnel_do_not_end_its_machines_session` | First find out whether it happens with the server on Linux (the Lima VM, as `scripts/bench/README.md` describes; stop it afterwards) and say so. A passing shortage of kernel buffers (ENOBUFS) on a session's socket should not end the session: wait and try again for a bounded time. When a session ends on an I/O error, the server's log says why at its default level. `mux.rs` is data path: measure, the `wan` suite included if you can |
| 5 | SEC-087 | Low | `control/sso.rs` `the_record_of_an_ended_session_outlasts_a_flood_of_failed_sign_ins` | The `server` actor T08 introduced for `audit.dropped`; the idle `user.disable` too if it has the same shape |
| 6 | SEC-089 | Low | `certs/mod.rs` `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates` | A bound on certificates kept for names no tunnel uses (the test asserts 256); document the number |
| 7 | SEC-085 | Info | `trust` `a_config_json_error_does_not_quote_a_token_written_as_a_number` | A parse error names where and what kind, never a value from the file |
| 8 | Documentation (leads LR-51, LR-55; SEC-084; EXC-15) | none | none | README's `[management]` row: an answer nobody reads is closed after 30 s. The limits on heads: a request's head over about 110 KiB gets 431, an application's response head over about 72 to 100 KiB gets 502 (`trust` `a_requests_head_may_carry_100_kib_of_cookies_and_not_128`, `an_applications_response_head_too_large_is_an_upstream_error`); the 502 page says the application closed the connection, which is wrong for this case. ARCHITECTURE.md "Known limitations": no device posture check |

Not on the list, and why: SEC-090 (a documented design choice: the owner's), SEC-081's rest and
SEC-080 (the owner's numbers), SEC-084 (under EXC-13), SEC-007, SEC-009, SEC-049's port,
SEC-062's registry lock, SEC-067, SEC-075 (the owner's), SEC-050 and SEC-051 on Windows.

The one doc comment to correct while you are in `trust.rs` for nothing else: none. (The test
author left `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window`'s
comment saying "128 + 32 MiB" beside a bound of 184; that file is not yours to edit.)
