# T08 review

Reviewer, 2026-11-30, on `claude/magicpipes-security-audit-d49c74` at `31b9b38` (fixes report).
Part 1 diffed `d732f30..HEAD` (the fixes) and read `a8255a0`'s tests; part 2 is the assignment's
part C. No product code, test or other document was changed.

What I ran myself, in this checkout, while the auditor's gates ran beside it:

- `cargo test --locked -p magicpipes-server --bin magicpipesd listen::`: 13 passed (the SEC-064 and
  SEC-077 tests and the fixer's two new ones included).
- The server unit tests `a_config_error_does_not_quote_a_secret_written_inline`,
  `the_record_of_lost_reports_outlasts_a_flood_of_failed_sign_ins`,
  `a_failed_webhook_does_not_tell_a_silent_port_from_a_closed_or_open_one`,
  `a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around`,
  `a_mail_servers_reply_cannot_write_a_line_of_the_log`: 5 passed. Core
  `parse_errors_lose_the_values_they_quote`: passed.
- `trust` `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` and
  `a_provider_that_never_answers_holds_up_no_other_providers_sign_in`: 2 passed (29.9 s).
- `cargo deny check`: advisories, bans, licenses, sources ok. `cargo tree -i curve25519-dalek`.
- Not run: the whole workspace suite (the auditor's), clippy, benchmarks, browsers, any test against
  the unfixed code (I did not revert product code; the auditor's reproduction on `a8255a0` stands).

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-064 (High) | verified | The setting-up ticket is dropped right after the handshake (`listen.rs` `serve_with_site`, `drop(ticket)` before `place`), so an established connection no longer leaves the oldest entry in the setting-up `Waiting`; `place` enters it on its side's list. Sibling paths: `serve` has one count and one ticket for the connection's life, so no second stage; the gateway and ports count connections only. One bounded gap, not a bypass: between the handshake and `place` (at most `MAKING_ROOM`, 1 s) a connection holds a setting-up permit with no ticket, so it can't be asked to give way. The test kept its new control (a kept, answered connection) and lost only `#[ignore]` |
| SEC-077 (High), management host | verified, with a concern | Cause gone for what the finding describes: an answered connection goes back to the idle list (`Answered` on drop, `listen.rs:375` `idle`), and `accept` asks again every second. `4410997` closes the trickle variant by cutting the oldest request past 2 s when none is idle (`make_room`, `listen.rs:339`; `mgmt/mod.rs:261`). Upgrades need authentication on every management path (`gateway.rs` checks the agent token, `mgmt/api.rs` `connect` a pass, `terminal.rs`/`desktop.rs` a `UiUser`) before the 101, and `attach` takes an upgraded connection out of the busy list before hyper writes the 101, so neither an agent's session nor a terminal can be cut once open, and Eve can't get a connection out of both lists. Handlers are cancellation-safe where it matters: control-plane calls do their awaits (hashing, provider exchange) before any write, and the writes after are synchronous (`control/users.rs:682` `reset_password`, `control/email.rs:489` `use_sign_in_link`), so a cut leaves nothing half done. **Concern** (T08-R-1): the stated cost is wrong in a way that matters. Renewing a request's age needs no new connection or TLS handshake: an attacker finishes the trickled body and sends the next head in the same write on the kept connection. So "512 new requests a second" stands, but they are plain requests on 1,024 kept connections from 16 /64s, against body-reading public endpoints (`POST /login`, `/api/v1/device`). While that runs, a newcomer that finds every place busy and younger than 2 s is closed right after its handshake (`place`, no waiting), and every legitimate request over 2 s is cut: an SSO callback (up to 12 s), a test mail or webhook (up to 10 s), adding a provider (metadata fetch), a sign-in whose hashing is slow under that load, the 6 MB desktop script on a slow link. An agent already connected is unaffected; an agent reconnecting is refused until a place frees. So "turned against a signed-in administrator": yes, for slow requests and new connections, only while the flood lasts, at that rate. README's `[management]` row also doesn't mention the new 30 s close of an answer nobody reads (`ANSWER_STALLED`); ARCHITECTURE.md does |
| SEC-077, tunnels' side residual | the residual holds, and is slightly wider than stated | FIXES.md says request bodies that never finish hold every place "at no request rate at all". Corrections: (1) for an anonymous attacker against someone else's app, a body that sends nothing is answered 504 after `upstream_response_timeout_secs` (60 s, `data/proxy.rs:559` `response_within`), which makes the connection idle, so it takes one byte per connection per minute (10,000 places: about 170 bytes/s), unless the app itself waits; (2) with a tunnel of their own, an attacker needs nothing: their app answers the head and trickles the body, or answers **101**, which takes the connection out of both lists for good (`attach`, `listen.rs:166`) and is bounded only by `websocket_idle_timeout`, which the attacker's app keeps alive. Upgrades were not in FIXES.md's statement. 157 /64s × 64 is right for 10,000 places. The owner's proposal 2 should cover upgrades too |
| SEC-082 (Medium) | verified, with a concern | The read-ahead upstream (`data/proxy.rs` `upstream_http`, both the pooled and the upgrade/probe handshakes) and the visitor side (`listen.rs:711` `max_buf_size(CONN_BUFFER)`) are both 64 KiB; my run passed. **The 184 MiB figure**: the arithmetic is right (224 × 256 KiB = 56 MiB, + 128) for the download direction, but it is not an upper bound: (a) the upload direction is not counted: an agent that answers at once and never reads the request body leaves up to 64 KiB queued in hyper's client write buffer per stream (the visitor's own 64 KiB read buffer is the visitor connection's); (b) a body chunk is a slice of hyper's read buffer, so a queued chunk keeps its whole allocation alive, and up to 16 queued chunks can pin more than their bytes. By reading, between about 200 and 215 MiB a connection; not measured (needs a heap profiler, as TESTS.md says). The test asserts 160 MiB, below even the documented 184, and passes because 225 visitors don't fill every buffer: it guards against the old 300+ MiB, not the documented bound. **The 64 KiB head limit**: no legitimate breakage I can find for requests: common servers allow less (nginx 4 × 8 KiB lines, Apache 8 KiB a field, Node 16 KiB); SSO redirect URLs and SAML redirect bindings are a few KiB, and form_post tokens are bodies. Two effects not in the docs: an application's **response** head over 64 KiB (many `Set-Cookie`, long CSP or `Link` headers) now fails as an upstream error; and the cookie-bomb threshold drops (T08-R-2) |
| SEC-081 (Low) | verified, with a concern | `PerProvider` (8 each) is taken before the shared 16 and given back on drop; the map is keyed by configured provider ids only, so it is bounded. Two stalled providers still hold all 16, as FIXES.md says; the test has one stalled provider, so it doesn't reach that |
| SEC-079 (Low) | verified, with a concern | `parse_error` prints file, line, column and the message without the source line; `without_quoted_values` now skips escaped quotes (`cddffe0`); `text.get(..span.start)` can't panic. **Concern** (T08-R-3): serde writes integers, floats, characters and unknown enum variants in **backticks**, not quotes (`invalid type: integer \`83920174\`, expected a string`), and the function keeps backticks on purpose, so a numeric secret written unquoted (an SMTP password or PIN of digits) is still printed. Same in the CLI's `config.json` and `tunnels.json` paths |
| SEC-070 rest (Info) | verified | `audit.dropped` is written as `server` (`control/ssh.rs`), an actor no id can take. `session.ended` as `anonymous` remains (FIXES.md proposal 5) |
| SEC-072 rest (Info) | verified | The time-out now wraps the whole exchange, DNS and connect included (`oidc.rs` `send`), with one text for every failure before an answer. Timing still differs, as accepted |
| SEC-074 rest (Info) | verified | `clean_name` for device logins; `users::shown` for targets and tag descriptions; `escape_debug` on every log field I found that carries a peer's text. CLI `shown` adds U+200E/F, U+061C, U+2028/9 |
| SEC-076 rest (Info) | verified by reading | The 443 egress rule names an `ipBlock`; not applied to a cluster (none here) |
| `8ff71d4` Cargo.lock | verified | Only `curve25519-dalek` 5.0.0 → 5.1.0 and its checksum; its dependency list is unchanged, no manifest or `deny.toml` change; `cargo deny check` passes. Correction to FIXES.md: `cargo tree` shows it only under `magicpipes-server` (through `russh`, `ed25519-dalek`, `ssh-key`), not both binaries. It signs the SSH user certificates, so a wrong result would have mattered there; the AVX-512 backend isn't built (by FIXES.md's reading; I did not check the build flags) |
| Two fixers | nothing half done found | `git status` clean; no `FirstRequest` or other leftovers in `listen.rs`; the first fixer's uncommitted SEC-072 work is `49a7db2`; docs touched in README, both example configs and ARCHITECTURE.md. Gaps are documentation only: README lacks the management 30 s answer stall; EXC-22's figures are the auditor's |

## Tests

| Test | Sound? | Note |
|---|---|---|
| `listen.rs` `connections_that_never_finish_their_handshake_leave_the_site_its_places` | yes | Its new control (a kept, answered connection across the flood) is what T07-R-1 asked for; reported failing on `a8255a0` |
| `listen.rs` `a_few_clients_that_asked_once_cannot_hold_every_place` | yes | Both sides, with controls before and after |
| `listen.rs` `only_a_connection_without_a_request_under_way_gives_way` (fixer's, replaces T07's) | yes | Allowed by the fix list. Covers idle-longest-first and that a request under way keeps its place where there is no limit |
| `listen.rs` `on_a_side_with_a_limit_requests_that_never_finish_give_way_too` | yes, timing-sensitive | The control ("both younger than the limit") has 100 ms of slack against the 1 s re-ask; could flake on a loaded runner. It doesn't test renewal on the same connection (T08-R-1) |
| `trust` `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window` | partly | Asserts 160 MiB, below the documented 184; download direction only; RSS includes allocator retention. It catches a return to hyper's defaults, not a breach of the documented bound |
| `trust` `a_provider_that_never_answers_holds_up_no_other_providers_sign_in` | yes | One stalled provider; the two-provider residual is untested |
| `config.rs` `a_config_error_does_not_quote_a_secret_written_inline` | yes for strings | Not for a numeric value (T08-R-3) |
| `core` `parse_errors_lose_the_values_they_quote` | yes | Includes the escaped-quote case |
| `control/notify.rs`, `control/device.rs`, `control/sso.rs`, `control/tests.rs` (SEC-070/072/074) | yes | Each has a control; each lost only `#[ignore]` |
| Part B tests (`one_agents_flood_of_registrations_…`, `one_machine_holds_at_most_its_share_of_ports_and_tunnels`, `one_machine_orders_at_most_…`, `a_provider_that_never_answers_holds_up_no_password_sign_in_or_tunnel`, `one_client_holds_at_most_its_share_of_authenticated_gateway_connections`, `a_shell_tunnel_added_again_…`, `a_writable_terminals_unread_input_…`) | yes, by reading | Each has a control and a number in TESTS.md; not run by me |
| Trust-test assertions changed by fixer commits | none | Fixer commits touched `trust.rs`, `control/tests.rs`, `notify.rs`, `device.rs`, `sso.rs`, `config.rs` only to remove `#[ignore]` lines; the only replaced test is T07's fixer's unit test, as the fix list allowed |

## Candidates

### T08-R-1 Holding every management place takes 512 requests a second on kept connections, not new handshakes, and cuts every request over 2 s while it lasts

Low (the residual of SEC-077's fix, misstated) · Eve, unauthenticated, 16 /64s (or 16 IPv4
addresses), 1,024 kept TLS connections · `listen.rs:185` `Answering::call` → `:359` `busy` records
when the request began; `:339` `make_room` cuts the oldest past `BUSY_GIVES_WAY` (`mgmt/mod.rs:261`);
`:581` `place` drops a newcomer when none is idle or past 2 s · Each connection trickles a body to
`POST /login` (the `Form` extractor reads it) and, about every 2 s, sends its last bytes and the
next request head in one write: the request's age resets with no new handshake. Legitimate
newcomers are closed after their handshake; SSO callbacks, test mails and webhooks, provider
creation and the desktop script on slow links are cut · Breaks ISO-Q5, ASVS 15.2.2, CWE-400 ·
Test: `listen.rs`, two places, `busy_gives_way_after` 1.5 s; two connections each send
`POST … content-length: 4\r\n\r\nab`, then every second `cd` plus the next half request in one
write; a newcomer must still be answered within 5 s. Expected to fail; the decision (accept as
documented, with the right cost, or a per-client request rate on the management host) is the
owner's. Correct ARCHITECTURE.md's "512 new requests a second" wording either way.

### T08-R-2 With 64 KiB heads, about 16 cookies set by a tunnel's script lock a browser out of the management host and sibling tunnels

Low (lowers the bar of an excepted risk) · A hostile application (T3) on any tunnel whose base
domain shares a registrable domain with the management host · `document.cookie` with
`Domain=<registrable domain>`, 16 cookies of 4 KiB; every later request from that browser to the
management host or a sibling tunnel carries 64+ KiB of `Cookie` and hyper answers 431
(`listen.rs:711`) until the cookies expire or are cleared. Before SEC-082 it took about 100 · Breaks
ISO-B4 (excepted for script-set cookies, EXC-13, SEC-014) · Test: the ignored browser test
`browser_a_sibling_cannot_plant_or_push_out_cookies` with 16 × 4 KiB cookies, then a request to the
management host. EXC-13's text should state the 64 KiB limit and the count.

### T08-R-3 A numeric secret written unquoted is still printed in a configuration error

Info · The operator's own file; whoever reads the start-up output or the service log · `secret.rs:67`
keeps backtick-quoted text; serde writes `invalid type: integer \`83920174\`, expected a string`;
`config.rs:946`, CLI `state.rs:138`, `:336` · The value · ASVS 16.2.5, CWE-532 · Test: extend
`a_config_error_does_not_quote_a_secret_written_inline` with `[smtp] password = 83920174`.

## Unconfirmed

- **SEC-082's true bound**: about 200-215 MiB a connection by reading (upload queue, pinned read
  buffers). Settled by a heap profile of the trust test with an agent that also never reads uploads.
- **A per-request lock shared by every tunnel**: `Answering` takes the side's `Waiting` mutex twice a
  request (`busy`, `idle`) for all 10,000 tunnel connections. Brief, never across an `.await`, and
  `small_c400` didn't move on 4 vCPUs; on many cores it is one contended lock on the data path.
  `upload_1gib` was slower on Linux with `new` and `no082` alike, so with SEC-064/077's code, not
  SEC-082's; settled by a bench of SEC-077's wrapper alone on more cores.
- **A legitimate response head over 64 KiB**: what the visitor sees and how it is counted
  ("Couldn't reach app"?). Settled by an app answering 70 KiB of `Set-Cookie`.

## Parity

Vendor claims checked 2026-11-30 against public pages (URLs below). help.zscaler.com renders with
script, so ZPA claims come from search snippets of the named pages: one step less certain. NIST SP
800-207 §2.1 (https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf): resources;
communication secured regardless of network; access per session, least privilege; dynamic policy
(identity, application, asset state, behaviour); asset posture monitored; authentication and
authorization dynamic and enforced before access; collect and use telemetry. MagicPipes meets
tenets 1, 2 (except the agent-to-app leg, EXC-21), 3 and 6; tenet 4 partly (identity and tags, no
asset state or behaviour); tenet 5 not (EXC-15); tenet 7 partly (bounded audit log, no export stream).

| Capability | What the others document (checked) | MagicPipes today (evidence) | Verdict |
|---|---|---|---|
| Connectors dial out | All three: ZPA "no requirement for inbound connectivity" (help.zscaler.com/zpa/about-connectors); cloudflared "outbound-only connections" (developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/); ngrok agent dials out on 443 (ngrok.com/docs/agent/) | ISO-A1 holds for streams and upgrades (T05 `a_hostile_server_reaches_only_the_targets_its_user_configured`, SEC-054 fixed); open: SEC-049 (the probe's port, the owner's wire change) | holds |
| Per application, never a network | ZPA application segments; Access applications; ngrok per-endpoint traffic policy | ISO-R4 and ISO-R6 hold (T04 `each_entry_point_reaches_only_its_own_kinds`); `connect` opens one tunnel | holds |
| Identity on every request, revocation at once | **The plan's table overstates the others.** Access re-checks identity at session expiry, not every request; revocation "immediate" with up to a minute's lag (…/identity/users/session-management/). ZPA re-authenticates on a timeout (default 7 days; …/zpa/about-timeout-policy); no instant revocation found. ngrok re-checks at `userinfo_refresh_interval` (ngrok.com/docs/gateway/traffic-policy/actions/oauth/) | Every request and every open connection is re-checked on `publish` (ISO-I6 holds on every path: SEC-015, 018, 030, 032, 035, 039, 046, 048, 060, 061). The table's "on publish for long connections" is out of date. Lags: EXC-14 (provider), LR-45 (a public stream turned private, owner's) | holds; ahead of the three |
| Tenants on separate browser sites | ngrok's whole default family is on the Public Suffix List (`ngrok.app`, `ngrok-free.app`, `ngrok.dev`, `ngrok-free.dev`, `ngrok.io` and regional, `ngrok.pizza`, `ngrok.pro`); `trycloudflare.com` is, `cfargotunnel.com` isn't (publicsuffix.org/list/public_suffix_list.dat) | One registrable domain: ISO-B3 open (SEC-013, High), ISO-B4 excepted for script-set cookies (EXC-13, SEC-014); T08-R-2 lowers the cookie bomb's cost | gap worth closing; the owner's (ISO-B3 below) |
| Policy per application (session, second factor, network, country) | Access selectors: authentication method, IP, country, posture, service token; session length per app or policy (…/access-controls/policies/). ZPA: posture, trusted networks, country codes, timeouts per policy. ngrok: `restrict-ips`, `conn.geo.country_code`, session settings | Tags with `access`; `--allow-cidr` on raw ports only; no per-tunnel session length or second-factor rule | gap worth closing for a per-tunnel "second factor required" and an IP allow-list on HTTP tunnels (small, no new dependency); country needs a GeoIP database (a new dependency): exception |
| Device posture | ZPA posture profiles (Client Connector); Access posture checks (Cloudflare One Client); ngrok: none found (mTLS on endpoints is the closest) | None | exception (EXC-15), at ngrok's level; not mentioned in any document today |
| Signed identity assertion for the app | Only Access: `Cf-Access-Jwt-Assertion`, signed per account, app checks `iss`, `aud`, `exp` (…/identity/authorization-cookie/validating-json/). ZPA none found; ngrok none documented | Plain `X-MagicPipes-User` and `X-MagicPipes-User-Id` (README:900); stripped from clients, so it holds through the server, not for anyone who reaches the app another way | gap worth closing (proposal, lead L07): a short-lived signed token with the tunnel's hostname as audience; key exists (`session-key`) |
| Credentials scoped to one application | Access service tokens admitted per app; ngrok authtoken ACLs (`bind:`) and bot users (ngrok.com/docs/guides/site-to-site-connectivity/authtoken-acls); ZPA none found | API tokens carry the whole role; passes and SSH keys every reachable tunnel; an API token can mint an SSH key, a machine and another token (LR-02) | gap worth closing in part: tokens that can't mint lasting credentials; the rest EXC-23 |
| Short-lived SSH certificates | Access for Infrastructure, 3-minute certificates (developers.cloudflare.com/changelog/2024-10-01-ssh-with-access-for-infrastructure/); ZPA PRA uses stored credentials; ngrok none | 360 s, pty only, key never leaves the server (ISO-I9 holds, T04/T05 tests) | holds |
| The operator can't read traffic | ngrok agent TLS termination, "only sees enciphered traffic" (ngrok.com/docs/gateway/site-to-site-connectivity/agent-tls-termination); ZPA double encryption, not with browser access (…/zpa/understanding-double-encryption); Cloudflare ends TLS at its edge (no end-to-end option found) | The server ends TLS (ARCHITECTURE.md "Security model"); end to end today: `ssh -J` through the gateway, `magicpipes connect` with native SSH or RDP clients, raw port tunnels whose protocol is TLS | exception (EXC-02, text corrected below); a TLS-passthrough tunnel kind would match ngrok: roadmap proposal |
| A reserved name stays with its account | ngrok: "Your account exclusively owns its Domains" (ngrok.com/docs/universal-gateway/domains/); Cloudflare: hostnames come from zones in the account; ZPA n/a | ISO-R5 holds for connections, ports, passes, cookies and codes; names are first come once released (SEC-007's name half, EXC-25), except reserved custom hostnames (`/hostnames`) | gap, the owner's: a hold period for a released name, or EXC-25 |
| Access decisions logged, exportable, tamper-evident | Access audit logs and Logpush (Enterprise); ZPA log streaming; ngrok event subscriptions. **None claims tamper evidence** | Bounded SQLite audit log, `GET /api/v1/audit` (1,000 rows), no stream; private-tunnel refusals at `debug` only | gap worth closing for export (a stream of audit entries to a file or webhook, ASVS 16.4.3); tamper evidence is beyond parity: drop it from the parity row |
| Second factor enforceable by administrators | Access: authentication-method selector and its own MFA prompt (…/access-controls/policies/mfa-requirements/); ngrok: admins can require MFA for members (ngrok.com/docs/iam/users/); ZPA: from the IdP (not verified) | Optional per person (EXC-20); the admin token takes none (EXC-05) | gap worth closing: an org setting requiring a second factor for password sign-ins |
| Provisioning and offboarding | Access SCIM revokes sessions on deprovisioning (…/identity/users/scim/); ZPA SCIM deletes users; ngrok SCIM through support | Provider re-checks (`sso_recheck_secs`), idle disabling; no SCIM or back-channel logout (EXC-14) | exception now (EXC-14); SCIM is a roadmap item |
| Signed releases with provenance | ngrok: macOS and Windows code signing, Linux a checksum only; cloudflared: checksums only, no signatures, provenance or SBOM (github.com/cloudflare/cloudflared/releases); ZPA: signed RPM repository | Ed25519-signed manifest with SHA-256 per binary, checked by the agent (`core/release.rs`); no SBOM, provenance or image signatures (SEC-075) | holds at parity (ahead of cloudflared on Linux); SBOM is ASVS 15.1.2 (L2), a proposal |

## ASVS

LR-46 settled: the 5.0.0 text was fetched (github.com/OWASP/ASVS, tag `v5.0.0`, `5.0/en/`), and
every Level 1 and 2 requirement of V8, V13, V14, V15 and V16 is below. T07's V13-V16 rows were at
section level; their verdicts mostly stand, with these corrections: "V13.1 configuration
documentation" is really 13.1.1 (communication needs), met only partly; T07's "V13.3 met" is
13.3.1 **not met** at the letter (no vault); T07's "V14.1 met, partly" is **not met** (no
classification); 16.2.2, 16.2.3 and 16.2.4 were not assessed by T07.

| Requirement | Verdict | Evidence |
|---|---|---|
| 8.1.1 authorization rules documented | met | README access rule; ARCHITECTURE.md; `authz.rs` |
| 8.1.2 field-level rules documented | met, partly | Who sees which fields of other people (`/api/v1/shared`, directory) isn't written down |
| 8.2.1, 8.2.2 function and object access | met | `authz::authorize` everywhere (T01 tests); refusals read as "not found" |
| 8.2.3 field-level access | met | Role and tag changes only through admin actions (T01, T03) |
| 8.3.1 enforced server side | met | Server-rendered; no client-side decision |
| 8.4.1 cross-tenant controls | met, partly | Agents isolated (ISO-R*); open: SEC-013 (ISO-B3), SEC-014, SEC-080 (ports per member) |
| 13.1.1 communication needs documented | met, partly | Outbound peers (ACME, providers, GitHub, mail, webhooks, releases) are spread over README and ARCHITECTURE.md; no one list, and the user-supplied destinations (webhooks, providers) aren't marked as such |
| 13.2.1 backend auth without unchanging credentials | not met | Agents use a long-lived bearer token (T05, T02 12.3.5); EXC-24 |
| 13.2.2 least privilege between components | met | Non-root container, `cap_drop: ALL`; agent as its user (EXC-09) |
| 13.2.3 no default credentials | met | Bootstrap admin token generated into a 0600 file (ARCHITECTURE.md:1426) |
| 13.2.4, 13.2.5 outbound allowlist | not met | HTTPS to any address for webhooks and providers (T07); the agent's probe (SEC-049) |
| 13.3.1 secrets management solution | not met | Files, 0600 in 0700; no vault: EXC-24 (n/a in spirit for a self-hosted binary, but L2 asks) |
| 13.3.2 least privilege on secrets | met | File modes (`secrets_are_private_under_umask_zero`) |
| 13.4.1 no source-control metadata | met | Single binary and image |
| 13.4.2 debug off in production | met | The test release key only in debug builds; log level is the operator's |
| 13.4.3 no unintended listings | met | Listings only in folder tunnels, on purpose |
| 13.4.4 TRACE | met for the server's own routes | axum answers 405; a tunnel passes methods to its app (the app's) |
| 13.4.5 no exposed docs or monitoring | met | `/metrics` needs a reader (`mgmt/api.rs:94`); `/healthz` says "ok" |
| 14.1.1, 14.1.2 data classified, protection documented | not met | No classification of what the server stores (token digests, sessions, SSH CA, audit) or what a backup brings back (L37) |
| 14.2.1 no sensitive data in URLs | met | Codes and keys in the fragment (`mail.rs:135`, terminal key) |
| 14.2.2 not cached in server components | met | `Cache-Control: no-store` by default on management answers (`mgmt/mod.rs:295`) |
| 14.2.3 not sent to untrusted parties | met | No third-party origins in the CSPs |
| 14.2.4 controls as documented per level | not met | Follows 14.1.2 |
| 14.3.1 client data cleared at session end | met, partly | The terminal key is in `sessionStorage`; no `Clear-Site-Data` at sign-out |
| 14.3.2 anti-caching headers | met | As 14.2.2 |
| 14.3.3 no sensitive data in browser storage | met | Only the terminal key, a session-token equivalent (allowed) |
| 15.1.1 remediation time frames documented | not met | No `SECURITY.md` (L39) |
| 15.1.2 SBOM and trusted sources | not met | `cargo deny` restricts sources; no SBOM (SEC-075) |
| 15.1.3 resource-heavy functions documented | met | ARCHITECTURE.md "Bounded resources", "Threads and memory" |
| 15.2.1 components within time frames | met | `cargo deny` advisories in CI; `8ff71d4` shows it working |
| 15.2.2 defenses for resource-heavy functions | met, partly | T08-R-1; SEC-077's tunnels' residual; SEC-080; EXC-18, EXC-22, EXC-26 |
| 15.2.3 no test functionality in production | met, partly | Plain HTTP to this machine in release builds (EXC-19) |
| 15.3.1 only required fields returned | met | View structs (`AuditView` etc.) |
| 15.3.2 outbound redirects not followed | met | `oidc.rs` `outbound_requests_do_not_follow_redirects` |
| 15.3.3 mass assignment | met | Typed serde forms per handler; `Posted<T>` |
| 15.3.4 client address from trusted fields | met | `TrustedProxies`, `a_client_that_is_no_trusted_proxy_cannot_say_where_it_comes_from` |
| 15.3.5 strict types | met | Rust |
| 15.3.6 prototype pollution | not assessed | The page scripts (`ui.js`, terminal) weren't read for it |
| 15.3.7 parameter pollution | met, partly | serde rejects duplicate fields in a struct; a header sent twice counts as nobody for proxy auth; not tested |
| 16.1.1 log inventory | not met | As T07 |
| 16.2.1 log metadata | met | Audit `at`, `actor`, `action`, `resource`, `detail` |
| 16.2.2 synchronized UTC time | met | Unix seconds in the audit log; `tracing` timestamps in UTC; clock sync is the host's |
| 16.2.3 logs only where documented | not met | Follows 16.1.1 |
| 16.2.4 common log format | met, partly | Plain `tracing` text to stderr (`main.rs:105`); no JSON option |
| 16.2.5 sensitive data by protection level | met, partly | No token, cookie or code logged (L38); T08-R-3 |
| 16.3.1 authentication logged | met, partly | Sign-ins and failures audited; agent token failures counted at `warn`; API token use not logged |
| 16.3.2 failed authorization logged | met, partly | Private-tunnel refusals at `debug` only |
| 16.3.3 documented security events and bypass attempts | met, partly | No list of events (16.1.1) |
| 16.3.4 backend TLS failures | met | Outbound failures at `info` with their stage (SEC-072) |
| 16.4.1 log encoding | met | SEC-074's rest fixed; `escape_debug` on peers' text |
| 16.4.2 logs protected from change | met, partly | SEC-066 fixed; the operator owns the file (T8); no tamper evidence |
| 16.4.3 separate log system | not met | By design; parity row above |
| 16.5.1 generic errors | met | SEC-072 |
| 16.5.2 secure when external resources fail | met | SEC-081 fixed; stalled mail, providers, databases held (ISO-Q5) |
| 16.5.3 fail closed | met | Fail-closed rule and its tests (T06, T07) |
| Top 10:2025 A06 insecure design | met, partly | The design gaps are the parity "gap" rows and ISO-B3; design is otherwise explicit (CLAUDE.md rules) |
| SAMM Design, Threat Assessment | level 1 | `docs/security/AUDIT-PLAN.md` "Trust zones" and "Attackers" and `ISOLATION.md` are a threat model; ARCHITECTURE.md has "Security model" and "Known limitations" but states no assets, zones or attackers. Not level 2: nothing keeps the model current with change |
| SAMM Design, Security Requirements | level 1 | CLAUDE.md "Security rules" are requirements, enforced by review |
| Proactive Controls C4 (security from the start) | met, partly | As SAMM. Proposal: move trust zones, attackers and the invariants into ARCHITECTURE.md (or `SECURITY.md`) as "Threat model", updated with the code; `docs/security/README.md` still says "Nothing here has been executed" |

## Exceptions checked

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-02 operator reads traffic | Yes, but the text is too narrow: "nothing is end to end except SSH through the gateway" omits `magicpipes connect` with native SSH or RDP clients (README:1240, ARCHITECTURE.md:905) and raw port tunnels carrying TLS. Proposed text: "The server ends TLS for HTTP tunnels, browser terminals and desktops, so whoever runs it can read that traffic, a writable terminal's key included. What stays end to end: `ssh -J` through the gateway, native clients through `magicpipes connect`, and any port tunnel whose own protocol is encrypted." | ARCHITECTURE.md:1431; README (browser sessions, SSH CA); the CLI on `--write` | none needed (a property); parity: ngrok and ZPA offer an option |
| EXC-15 no device posture | Yes: access is identity and tags, plus a network on ports | **Nowhere**: no document mentions posture. Add one line to ARCHITECTURE.md "Known limitations" | n/a |
| EXC-23 credentials as wide as their user | Yes, as stated; LR-02 adds that a token can mint lasting credentials | README describes token scope only implicitly | none; a test that an API token can add an SSH key would pin the edge |
| EXC-24 Level 2 not met, no attack traced | Compiled from every review: 3.4.1 (HSTS `includeSubDomains`), 3.4.7, 3.4.8, 6.1.2/6.2.11, 6.2.4/6.2.12, 6.3.3 (EXC-20, EXC-05), 7.1.2, 7.3.1, 11.1.1-11.1.4, 11.2.2, 11.4.4, 12.1.4, 12.1.5, 12.3.5 and 13.2.1 (agent bearer token), 13.3.1, 14.1.1, 14.1.2, 14.2.4, 15.1.1, 15.1.2, 16.1.1, 16.2.3, 16.4.3. **Not for EXC-24**, since they have findings or other exceptions: 2.4.1/15.2.2 (resource findings), 3.5.x (SEC-013), 7.2.1 (T02-R-1), 12.3.1/12.3.3 (EXC-21, EXC-12), 13.2.4/13.2.5 (SEC-049, SEC-072's proposal), 16.4.2 (SEC-066) | Nowhere yet; `SECURITY.md` is the place | n/a |
| EXC-11 Windows | Not as the docs say it today; nothing tested. Honest text: "On Windows, the agent's pipe uses the default ACL and the first-instance flag, so another local user who creates the pipe first can receive the CLI's requests (SEC-051); state files rely on the profile's default ACL; static folder serving refuses a link only in the last path component, so a folder that another local user can write to can be made to serve files outside it (SEC-050). None of this has been tested; Windows is covered by the release smoke test only. Run the agent on Windows only on a machine with no other local users you don't trust." | ARCHITECTURE.md:1506-1512 says the pipe and ACL parts, not SEC-050 | none (no Windows machine) |

## Invariants

| Invariant | Where it stands | The owner's decision |
|---|---|---|
| ISO-B3 | Open: SEC-013 (High). Nothing stops a script on one tunnel from posting to or opening a WebSocket on a sibling private tunnel with the visitor's cookie | An edge rule for private tunnels (refuse cross-site unsafe methods and WebSocket handshakes by `Sec-Fetch-Site`/`Origin` unless the tunnel opts in), or an exception; for public deployments, documenting a Public Suffix List entry for the base domain, as ngrok and Cloudflare have |
| ISO-R5 | Holds for connections, ports, passes, cookies and codes (T02, T04, T05 tests); browser state is EXC-25 | Whether a released name is held for its last owner for a while (ngrok's model) or stays first come (EXC-25, SEC-007's name half) |
| ISO-I8 | Holds (SEC-004 fixed; T01 and T03 tests): an administrator's role admits to nothing, and each way to grant oneself access is audited | Whether that audit is enough against T8 when the administrator also runs the server (the log is in their database: 16.4.3); options are an export stream or a notice to other administrators |
| ISO-Q3 | Holds per machine for ports, tunnels, certificate orders and RPC floods (T08 part B); memory per connection 123-155 MiB measured, about 184 MiB documented, more by reading (SEC-082 above); not per member (SEC-080, owner); `CertManager::hosts` growth (LR-47, T09) | A per-member limit (SEC-080), and the memory figure EXC-22 states |
| ISO-Q5 | Holds for one stalled provider (SEC-081 fixed), mail servers, webhooks, applications, the database; the listeners hold on the management host at the cost in T08-R-1; not on the tunnels' side (SEC-077 residual); two stalled providers hold every exchange; DNS client untested (LR-48) | SEC-077's proposal 2 (tunnels' side, upgrades included) and SEC-081's proposal 4 |

## Not reviewed

- Any test against the unfixed code; the whole workspace suite, clippy and benchmarks (the auditor's
  and the fixer's runs stand).
- hyper's buffer internals were read from memory of hyper 1.x, not from the vendored source: the
  upload-direction and pinned-allocation points are by reasoning.
- The page scripts for ASVS 15.3.6; Firefox and Safari (LR-11); Windows (out of scope).
- ZPA's documentation could only be read through search snippets; no vendor product was tried.
- `SECURITY.md` and `PARITY.md` are the auditor's to write from the sections above.
