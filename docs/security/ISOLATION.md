# Tunnel isolation

The centre of the audit. A zero-trust access product is judged on one thing above the rest: what
someone can reach *besides* what they were given. So isolation here is checked between tunnels in
every relationship they can have, at every layer where it could leak, and **also for people who are
authorized**: access to one tunnel must never become access to another, to its machine, or to the
management host.

Each invariant below has an id. Trust tests cite the ids they cover in a doc comment
(`/// ISO-B3`), findings cite the ids they break, and the auditor fills the Status column as turns
close: `unknown` → `holds` (a passing test names it) | `fixed` (SEC id) | `excepted` (EXC id) |
`deferred` (why, for the owner).

## The cast

Every trust test uses the same people and machines, so tests read alike and combine.

| Name | Who |
|---|---|
| **Eve** | No account. A client somewhere on the internet |
| **Alice**, **Bob** | Members with nothing in common unless a test says so. Each owns a machine: `laptop-a`, `laptop-b` |
| **Carol** | A member authorized for tunnels of both Alice and Bob (shared tags). The *authorized* visitor |
| **Mallory** | A member in good standing with her own machine `laptop-m`. The attacker inside the organization |
| **Root** | An administrator account. The admin token is a separate principal and is tested separately |
| `svc-1` | A service agent (nobody owns it) holding `team:svc` |
| `evil-app` | An upstream application under the attacker's control: returns any status, headers, body or script, speaks broken HTTP, stalls |
| `hostile-server` | A stand-in for `magicpipesd` that speaks the wire protocol to a real agent and misbehaves |
| `hostile-agent` | A stand-in for the agent with a valid agent token that misbehaves toward a real server |

Tunnels in the standard fixture: a public and a private HTTP tunnel per owner, one shared by tag,
a public TCP port with an allow-list, a private TCP and a private UDP tunnel, SSH, RDP, VNC, a
static folder, a read-only and a writable web terminal, a custom hostname and a name under a
wildcard.

## Layers

| | Layer | The question |
|---|---|---|
| **R** | Routing | Do bytes for tunnel T reach T's target and nothing else, and do answers go back to the request that asked? |
| **I** | Identity | Is every credential bound to the one user, host and purpose it was issued for, and does revocation reach it at once? |
| **B** | Browser | Can a page served by one tunnel read, drive or poison another origin in the visitor's browser? |
| **Q** | Resources | Can one client, tunnel, user or agent use up what others share? |
| **C** | Control | Can a principal change or see what belongs to another? |
| **A** | Agent host | Can anything but the local user decide what the agent touches? |

## Invariants

### R: routing

| Id | Invariant | Where it is enforced | How to test | Status |
|---|---|---|---|---|
| ISO-R1 | A request reaches the tunnel its TLS SNI and `Host` name, and they must agree: 421 otherwise, absolute-form URIs must match `Host`, `CONNECT` is refused | `data/proxy.rs`, `listen.rs` | Raw TLS client: every SNI/`Host` pair across two tunnels, a custom hostname, a wildcard name and the management host, on separate ports and on the shared port | holds (T02: `a_request_reaches_only_the_tunnel_its_tls_name_and_host_agree_on`); a name under a wildcard not tested |
| ISO-R2 | A pooled upstream connection is reused only for the same tunnel, session group and tunnel version | `data/pool.rs`, `Route::version` | Two tunnels on one agent to distinguishable apps, pool warmed on one, then requests to the other; settings change; reconnect | holds (T02: `pooled_connections_carry_only_their_own_tunnels_requests`) |
| ISO-R3 | On a shared upstream connection, one visitor's request or response is never spliced into another's | hyper on both legs, `data/proxy.rs`, `agent/forward.rs`, `agent/serve/` | Raw bytes from two clients: conflicting or duplicate `Content-Length`, `Transfer-Encoding` variants, bare LF, obs-fold, oversized headers, `Expect`, early responses, a failed upgrade, bodies on HEAD/204/304; and `evil-app` answering twice or short | holds (T02: `one_visitors_message_never_lands_in_anothers`, 26 cases); EXC-17 |
| ISO-R4 | A server-opened stream names a tunnel id and nothing else; the agent maps it to its own table | `proto.rs` `ServerOpen`, `agent/forward.rs` | `hostile-server`: unknown ids, removed ids, another agent's ids, oversized and malformed frames, unknown variants, extra fields | holds (T05: `a_hostile_server_reaches_only_the_targets_its_user_configured`: unknown, removed and respelt ids, added fields, unknown kinds, malformed and oversized frames) |
| ISO-R5 | A public port or hostname belongs to one tunnel at a time, and a released one does not hand its next holder the previous holder's visitors, sessions or certificate | `control/registry.rs`, `control/hostnames.rs`, `data/ports.rs`, `store/` | Remove Alice's tunnel, register the same name or port as Mallory; replay Carol's cookie, pass and open connections | holds for connections, ports, passes, cookies and codes (T02 `a_released_name_hands_its_next_holder_nothing`; T04 `a_released_port_or_name_hands_its_next_holder_nothing`, `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next`; T05 `a_cookie_from_a_names_earlier_tunnel_names_nobody_on_the_next`; SEC-027, SEC-038 fixed). The origin's browser state: SEC-012 verified in Chrome only (four Chrome tests, T04); what remains is EXC-25 (proposed) or the owner's rule about names. T08 (parity): a released name is first come, where ngrok keeps a reserved name with its account: the owner's (ledger 1, 7) |
| ISO-R6 | Each entry point reaches only its own kinds: the SSH gateway only SSH tunnels, `/terminal` only SSH, `/desktop` only RDP and VNC, `connect` only the tunnels listed for it, a public port only its own tunnel | `data/ssh.rs` (`by_ssh`), `data/terminal.rs`, `data/desktop.rs`, `data/connect.rs` (`by_connect`) | Ask every entry point for every kind of tunnel by name, as a user allowed on all of them | holds (T04: `each_entry_point_reaches_only_its_own_kinds`, 26 refusals and 9 controls; `a_desktop_goes_to_its_own_machine_whatever_the_page_asks`) |
| ISO-R7 | The management host is never served under a tunnel's name, nor a tunnel under the management host's, and a certificate people brought never applies to the server's own names | `listen.rs` (`serve_with_site`), `certs/` (`SingleHost`, `WithManagement`), `mgmt/` (`require_host`) | SNI/`Host` crossings on the shared port; a provided certificate that names the management host | holds (T02: same test as R1, separate ports and one shared port); a provided certificate naming the management host by unit test only (`the_servers_own_names_keep_what_they_have`) |

### I: identity

| Id | Invariant | Where it is enforced | How to test | Status |
|---|---|---|---|---|
| ISO-I1 | A tunnel cookie works for exactly one hostname and one user | `tunnel_auth.rs` `verify`, `data/gate.rs` | Replay on a sibling, a custom hostname of the same tunnel, case and trailing-dot variants, the management host | holds (T02: `a_tunnel_cookie_works_for_one_hostname_and_one_user_only`); since T04 also for one tunnel (SEC-027 fixed) |
| ISO-I2 | A sign-in code is single use, lasts 60 s, and is bound to its host and to the browser that began the sign-in; tunnel A cannot obtain or redeem a code for tunnel B | `mgmt/accounts.rs` `auth_tunnel`, `control` `tunnel_sign_in`, `data/gate.rs` `exchange` | Wrong host, no or wrong state cookie, second use, late use; `host` values that aren't registered private tunnels; hostile `return` values | fixed (SEC-019), T03 (`a_sign_in_code_works_once_for_its_host_and_its_browser`, `a_sign_in_state_the_server_did_not_make_is_refused`, `a_code_lasts_its_time_only`) |
| ISO-I3 | Everything signed with `session-key` is accepted only as the kind it was signed as (code, cookie, pass, OpenID Connect attempt, sign-in-code note, TOTP setup), and no user-controlled field can carry the separator | `tunnel_auth.rs` (`issue`, `seal`, `open`, `verify`), `oidc.rs`, `control/totp.rs` | Present each kind as each other kind; craft payloads through every user-controlled field (provider id, state, `next`, invitation, user id, host) | holds (T02: `every_signed_kind_opens_only_as_itself`; T03: `no_chosen_field_can_split_a_signed_attempt`) |
| ISO-I4 | Identity headers an application receives are written by the server alone: client-sent `x-magicpipes-*` never arrive, on pooled, upgraded and probe paths, public and private; an application's `x-magicpipes-*` response headers never reach a client | `data/proxy.rs` | Send forged headers on each path; `evil-app` returns forged `x-magicpipes-probe-ack` and `x-magicpipes-error` | fixed (SEC-020, T03; SEC-028, T04; SEC-045, T05): `identity_headers_reach_an_application_only_from_the_server`, `a_client_cannot_say_where_it_comes_from`, `a_client_cannot_say_which_port_prefix_or_address_it_asked_for`, `underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application`, `a_request_trailer_never_names_who_is_asking` |
| ISO-I5 | MagicPipes' cookies never reach an application, and an application's `Set-Cookie` never reaches siblings or the management host | `data/gate.rs` (`strip_cookies`, `keep_cookies_to_the_tunnel`) | Odd encodings, split `Cookie` headers, lookalike names, `Domain` variants (case, dots, the base domain, a parent of it) | fixed (SEC-006, SEC-017, SEC-019), T02 and T03 (`our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host`, `an_application_cannot_set_magicpipes_own_cookies`) |
| ISO-I6 | Revocation is immediate on every path: a tag removed, a user disabled, sign-out everywhere, a role change, a tunnel made private or removed, an agent revoked, an SSH key or API token deleted | `ControlPlane::refresh`, `DataPlane::publish`, `data/gate.rs` `still_admitted`, `data/ssh.rs`, `data/connect.rs` | The matrix: each revocation against each open thing (next HTTP request, WebSocket, `connect` TCP and UDP, public port connection, SSH channel, browser terminal, desktop) | holds for every revocation and expiry against HTTP responses, WebSockets, management sessions, `connect` (TCP and UDP), SSH channels, terminals, desktops and public ports (SEC-015, 018, 030, 032, 035, 039, 046, 048, 060, 061 fixed; T04, T05 and T06 tests). A microsecond window in SEC-048 remains (T07). Removal at the provider lags (EXC-14) |
| ISO-I7 | A credential does only its own job. Agent token: its own tunnels. User API token: its user's current role, and it ends with the account. Connect pass: connect, never manage. SSH key: the gateway only. Tunnel cookie: never accepted by the management host or API. Management session: never sent to or accepted by a tunnel. Enrollment token: once | `mgmt/extract.rs`, `gateway.rs`, `mgmt/api.rs`, `data/` | Present every credential at every entry point | holds (T01: `each_credential_does_only_its_own_job`, the matrix; SEC-006 fixed, T02; T04: `terminals_desktops_and_connect_take_only_their_own_credential`). Open: SEC-009 (the owner's decision; `a_password_reset_ends_what_an_intruder_added`, `a_password_reset_ends_an_ssh_key_an_intruder_added` stay ignored) |
| ISO-I8 | Managing is not connecting: an administrator's role admits them to no private tunnel, and every step by which an administrator could give themself access is in the audit log | `authz.rs`, `control/tags.rs`, `control/rules.rs`, `control/hostnames.rs`, the audit log | Root tries every entry point; then grants himself access each possible way, and the log is read back | fixed (SEC-004), T01 and T03 (`an_administrator_reaches_no_private_tunnel_by_his_role`, `an_administrators_own_provider_and_rules_are_ways_in_the_audit_log_shows`). T08's review: holds; each way an administrator can give himself access is audited, in a log that lives in the server's own database (ASVS 16.4.3: an export stream is proposed, ledger 9v) |
| ISO-I9 | A browser terminal or desktop session belongs to one user and one tunnel. The SSH certificate's principal cannot be steered to another person's identity, and the certificate is no use outside its session | `data/terminal.rs`, `control/ssh.rs`, `oidc.rs`, `control/users.rs` | Two accounts, two providers, colliding and unverified addresses, an address changed mid-session; the certificate's validity, extensions and key lifetime | holds (T04: `a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only`, `terminals_desktops_and_connect_take_only_their_own_credential`, `without_fetch_metadata_terminals_and_desktops_still_refuse_other_origins`; SEC-034 fixed, T05) |

### B: browser

Tunnels share a registrable domain with each other and with the management host unless the base
domain is on the Public Suffix List. So to a browser they are **same-site**: `SameSite` cookies
separate nothing between them. These need a real browser (headless Chrome through a
`scripts/browser-*.mjs` script and an `#[ignore]`d test, as `browser_signs_in_to_private_tunnels`
does); the plain HTTP client in the other tests applies neither cookie rules nor CORS.

| Id | Invariant | Where it is enforced | How to test | Status |
|---|---|---|---|---|
| ISO-B1 | A script from tunnel A cannot read a response from tunnel B or the management host | No permissive CORS on anything the server generates: `mgmt/`, `data/gate.rs`, error pages | `evil-app` page fetches B and management with credentials; reads must fail | holds (T02: `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host` (split in T03 from `browser_keeps_tunnels_apart`), B1 lines, Chrome) |
| ISO-B2 | A script from tunnel A cannot change anything on the management host as its visitor | `mgmt/extract.rs` (`Posted`, `AdminPosted`), `mgmt/ui.rs` (`Sec-Fetch-Site`: same-site counts as foreign), CSP `form-action` | Every state-changing route from a sibling origin, by form and by fetch; list every GET with a side effect (`/auth/tunnel`, `/auth/oidc/*`, `/signed-out`) and decide each | holds (T02 and T03: `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host`, by `fetch` and by form, Chrome; `a_get_from_a_sibling_changes_nothing_on_the_management_host`) |
| ISO-B3 | A script from tunnel A cannot drive tunnel B with the visitor's B session unless B allows it | **Nothing today**, as far as planning could tell. Needs a decision: an edge rule for private tunnels (refuse cross-origin unsafe methods and WebSocket handshakes unless the tunnel opts in) or an exception | Carol signed in to `wiki` and `ci`; `wiki` serves a page that posts to `ci` and opens a WebSocket to it | fixed: SEC-013 (T09; the owner chose the edge rule): `trust` `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel`, `browser_a_sibling_cannot_act_on_another_tunnel` (Chrome). Outside the rule: a tunnel added with `--allow-cross-site`, a `GET` that changes something, browsers that send neither `Sec-Fetch-Site` nor `Origin` (EXC-13). The logout is fixed (SEC-021, T03; SEC-033, T04) |
| ISO-B4 | A tunnel cannot set, shadow, evict or flood the cookies of a sibling or of the management host | `__Host-` cookies, `keep_cookies_to_the_tunnel`; script-set parent-domain cookies are **not** covered by header rewriting | In Chrome: `document.cookie` with `Domain=<base>`, a cookie flood to evict the management session, oversized cookies against management's header limit | excepted for script-set cookies (EXC-13, accepted by the owner 2026-12-07; SEC-014, and SEC-084: since T08 about 16 cookies lock a browser out); fixed for `Set-Cookie` (SEC-017, SEC-019) |
| ISO-B5 | A sign-in can't be stolen or framed: the callback page runs only its own script, sends no referrer, isn't cached, clears the code, and can't be embedded; an application's service worker or cached page gains nothing by intercepting it | `data/gate.rs` (`own_page` CSP, `RESERVED_PREFIX`), management CSP | `evil-app` registers a service worker and caches `/.magicpipes/callback` while the tunnel is public, then the tunnel turns private; framing attempts | holds in Chrome (SEC-012 verified T04: four workers gain nothing; SEC-019, SEC-027, SEC-038 fixed); Firefox and Safari not tried (LR-30). Headers hold (T02: `pages_magicpipes_serves_keep_to_https`). Remainder EXC-25 (proposed) |
| ISO-B6 | A file in a served folder cannot script against the visitor's session unless the tunnel has `--site`; listings escape names | `agent/serve/mod.rs` (CSP `sandbox`), `agent/serve/listing.rs` | HTML, SVG and XML files with scripts; file names with markup; `served_pages_run_scripts_only_with_site` extended to a private tunnel | holds (T07: `agent/serve/kinds.rs` `every_type_a_browser_renders_as_a_document_gets_the_sandbox`, 26 document types; e2e `served_pages_run_scripts_only_with_site`; `listing.rs` `names_are_escaped_everywhere`) |
| ISO-B7 | Transport can't be downgraded for the management host or for the pages MagicPipes serves on tunnel hosts | HSTS (management only today), `Secure` and `__Host-` cookies, the port-80 redirect | Header presence on management, callback and error pages; what port 80 answers for each kind of name | fixed (SEC-016), T02, for the pages MagicPipes writes; applications' and the agent's own pages send no HSTS (the owner's choice) |

### Q: resources

| Id | Invariant | Where it is enforced | How to test | Status |
|---|---|---|---|---|
| ISO-Q1 | One client address cannot hold every connection or stream of a listener, a tunnel or an agent, and the management host's places are counted apart from the tunnels' | `listen.rs`, `mux.rs` (`open_data`, 64 per client across an agent's connections) | Above each limit, not just below; IPv6 by /64; behind a trusted proxy and not | fixed for the listeners: connections still in their handshake (SEC-064, T08), silent connections (SEC-069), idle connections on both sides and never-ending requests on the management host (SEC-077, T08), requests renewed on kept connections there (SEC-083, T09 `requests_renewed_on_kept_connections_cannot_hold_every_place_of_the_management_side`), one network on the tunnels' side (SEC-077, T09 `one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish`, `…_with_upgrades_of_its_own`). **Deferred for the owner: SEC-091 (Medium, open, no test): raw TCP ports share one pool with no share per client or machine.** Excepted (EXC-26, accepted by the owner 2026-12-07): as many separate networks as places fill a listener (`four_networks_within_their_shares_still_hold_every_tunnel_place` records it). Holds for: one address and one /64 on public ports and the SSH gateway (T04), the gateway's authenticated connections per client (T08), an agent connection's data streams (T06), archive downloads (SEC-052), the DNS responder per source (SEC-065), the management host counted apart once established. UDP flows by reading (EXC-08). Not tested: the default sizes end to end |
| ISO-Q2 | A tunnel's traffic cannot keep control traffic or a sibling tunnel's share from getting through beyond the documented budget | `MuxHandle::open` against `open_data`, `data/pool.rs` | Saturate one tunnel's streams; RPCs, pings, checks and a sibling tunnel on the same agent still answer | holds for control traffic (T06: `an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held`); between sibling tunnels of one agent it doesn't: SEC-055, excepted under EXC-18 (proposed) |
| ISO-Q3 | One agent cannot use up what agents share: tunnels, ports, certificates, ACME orders, RPC and publish rate, receive-window memory, connections | `control/registry.rs`, `certs/`, `control/sessions.rs`, yamux configuration | `hostile-agent`: registration churn, RPC floods, slow reads, the most connections with the largest windows | holds per machine (T08: ports and tunnels `one_machine_holds_at_most_its_share_of_ports_and_tunnels`; certificate orders `one_machine_orders_at_most_its_share_of_new_certificates`; an RPC flood `one_agents_flood_of_registrations_leaves_others_their_pings_and_pages`; T06: one publish per change; SEC-066 fixed for the audit log). Fixed: memory (SEC-082, T08; the documented bound held in every case measured on macOS, not verified on Linux: LR-59; the total per member under EXC-22), unused certificates under churn (SEC-089, T09 `a_churn_of_names_keeps_a_bounded_number_of_unused_certificates`), the audit log's own entries (SEC-070, SEC-087). Deferred for the owner: per member (SEC-080, Low, under EXC-22) |
| ISO-Q4 | One user or client cannot use up shared sign-in resources or reset others' limits by filling a limiter's table | `control/device.rs`, `control/email.rs`, limiters (10,000 keys), `data` `use_code` | Fill each bounded table from many keys; check what eviction does to a throttled attacker and to an innocent user | holds, with stated edges (EXC-26): the account limiter, the device table, the `use_code` table (T07 `the_used_code_table_is_bounded_and_full_refuses_only_newcomers`), mail for invitations and for links (SEC-022, 023, 057, 058, 068 fixed). Open: SEC-067 (no fix found; EXC-26) |
| ISO-Q5 | A slow or silent peer holds only its own place: client, agent, application, database, provider, mail server, webhook receiver, DNS client | Timeouts on every read and write | A stalled peer of each kind, with everything else measured meanwhile | holds for a silent sshd (SEC-034), a client that reads no archive (SEC-052), an application that never answers (T06), a silent mail server and outbound peers (T07), a stuck database for tunnels (e2e), a stalled provider during password sign-ins and tunnels (T08), a writable terminal's unread input (T08), DNS clients stalled mid-query (T09 `clients_stalled_in_the_middle_of_a_query_leave_another_client_its_answer`, macOS; the Linux variant not run). Fixed: one stalled provider (SEC-081, T08; two stalled providers still hold every exchange: the owner's, 9s), slow clients on both listeners (SEC-077, SEC-083, T09), visitors who stall both directions of one tunnel (SEC-088, T09 `both_directions_full_on_one_tunnel_do_not_end_its_machines_session`, a macOS fault) |
| ISO-Q6 | Input from the network never panics, and what one panic would take down is known and bounded (a poisoned lock must not stop every tenant) | No `unwrap`, `expect`, slicing or unchecked arithmetic on remote data | Fuzz or mutate every parser of remote bytes; a deliberate panic under each shared lock in a test build | holds for parsing: 19 seeded mutation tests over every parser in scope found no panic (T06, `mutation_tests` modules; SEC-063 fixed). What a panic takes down: 15 shared locks now recover (SEC-062, two tests); the registry lock fails closed, stopping registrations and pings until a restart (the owner's; `a_panic_under_the_registry_lock_does_not_stop_every_registration` stays ignored). Not mutated: `gateway.rs` dispatch end to end, UDP datagrams, yamux's frame parser |

### C: control

| Id | Invariant | Where it is enforced | How to test | Status |
|---|---|---|---|---|
| ISO-C1 | An agent registers, changes, checks and removes only its own tunnels; another's name, hostname or port reads as "not found"; it can't reopen as public what the server holds private | `control/registry.rs`, `authz.rs` Manage, `agent/ops.rs` (withdraws what the server didn't keep private) | `hostile-agent` against every RPC with another agent's ids and names | fixed (SEC-002, SEC-003), T01; open: SEC-007 |
| ISO-C2 | A tunnel carries only ordinary tags its publisher holds, plus personal tags; this is checked on every registration that names tags, and a reconnect can't change visibility, tags or checks | `control/registry.rs`, `control/tags.rs` | Register with tags the publisher lacks, with a tag removed since, with another user's personal tag, and through a reconnect | holds for tags and visibility (T01: `a_tunnels_tags_come_only_from_what_its_publisher_holds`); open: SEC-008 (a port's allow-list) |
| ISO-C3 | Only administrators assign tags, roles, rules and hostnames; no field of any form or JSON body lets a member change their own role, status, tags, ownership or limits | `mgmt/api.rs`, `mgmt/accounts.rs`, `control/users.rs` | Every writable route with extra and unexpected fields, as a member | holds (T01: `members_cannot_give_themselves_what_only_administrators_give`) |
| ISO-C4 | Every management and API route gives each principal the expected answer, and a refusal about someone else's object is indistinguishable from "not found" | `mgmt/extract.rs`, `authz.rs` | The route × principal matrix (below), with a check that fails when a route is added without a row | holds (T01: the matrix, `every_route_has_a_row_in_the_matrix`, `a_refusal_about_another_members_object_reads_as_not_found`); existence of a name: EXC-06 |
| ISO-C5 | A connection joins only its own agent's runs: instance and `Replaces` headers can't displace or share another agent's traffic, and replicas need the machine's opt-in | `gateway.rs`, `control/sessions.rs` | `hostile-agent` with another agent's instance ids; a second run with replicas off | holds (T01: `a_connection_joins_only_its_own_agents_runs`, `with_replicas_on_another_run_serves_beside_and_shows_in_the_run_count`) |
| ISO-C6 | A tunnel's name, target, owner, traffic and failures are shown only to those who may discover or manage it: pages, API, `/metrics`, history, alerts, email, webhooks, audit, logs, error pages, and the `Unreachable` detail | `control/views.rs`, `control/alerts.rs` (`may_see`), `control/notify.rs`, `data/proxy.rs` | As Mallory and as Eve, collect everything visible and search it for Alice's names and targets | fixed (SEC-002), T01; alert email and webhooks by reading only; existence of a name: EXC-06 |

### A: agent host

| Id | Invariant | Where it is enforced | How to test | Status |
|---|---|---|---|---|
| ISO-A1 | The agent dials only what its local user configured. No message from the server sets a host, port, path, argument, environment or flag. An upgrade request is honoured only where the user opted in, and installs only a signed, newer release | `proto.rs`, `agent/forward.rs`, `agent/session.rs`, `core/upgrade.rs`, `core/release.rs` | `hostile-server`: every message with hostile contents; an unsigned, older or wrong-platform release | holds for streams and upgrades (T05 tests; SEC-054 fixed, T06). Open: SEC-049 (the `add` check's host is pinned since T06; its port is still the server's choice: a wire change, the owner's). T09: a raw TCP stream a hostile server keeps open still reaches its target after the tunnel is removed (SEC-090, Info, the owner's: a documented design choice); a kept HTTP stream does not |
| ISO-A2 | Nothing outside a served folder's canonical root can be read: traversal, encodings, symlinks, races, archives, hidden names | `agent/serve/mod.rs`, `platform.rs` (`open_beneath`), `agent/serve/archive.rs` | Path corpus; a symlink swapped mid-request; archive selections naming things outside | holds on Unix (T05: `nothing_outside_a_served_folder_or_hidden_in_it_reaches_a_visitor`; unit tests in `agent/serve/`). Windows: not tested in the audit, where by reading it didn't hold (SEC-050); since then fixed on a Windows 11 machine on 2026-12-23, outside the audit: reproduced there first, then fixed and tested by the fix's author; not yet reviewed by the auditor, and not pushed |
| ISO-A3 | A web terminal discards input when read-only, refuses a writable session without the key before starting anything, requires `Origin` to equal `Host`, bounds what it starts, and gives the program no secret of the agent's | `agent/shell/` | Sessions without and with a wrong key; cross-origin handshakes; the program's environment printed and searched | holds (T05: `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret`, SEC-042 fixed; SEC-056 fixed, T06). SEC-053 fixed for agents the CLI starts, by reading: its Linux-only test was not run |
| ISO-A4 | Only the same local user drives the agent: IPC, state files, the lock, take-over | `ipc.rs`, `platform.rs`, `agent/takeover.rs`, `state.rs` | Another uid against the socket (where the test can have one); file modes after every write; inherited descriptors | holds on Unix for files, modes, descriptors and an agent socket that isn't the agent's (T05; T06 `the_cli_reads_a_bounded_answer_from_whatever_holds_the_agents_socket`, `magicpipes_upgrade_replaces_only_its_own_binary_whatever_the_socket_says`; SEC-043, SEC-051 fixed on Unix). Not tested: another uid, a take-over's descriptors. Windows: SEC-051 deferred to the owner |
| ISO-A5 | In Kubernetes, an Ingress publishes only Services of its own namespace, to names and tags the gateway may use; nothing in an object can point the agent at an arbitrary address | `agent/ingress.rs`, `agent/kube.rs`, `declared.rs` | Fake API server: cross-namespace backends, `ExternalName` Services, hostile annotations, a namespace outside the watched one | holds (T05: `an_ingress_publishes_only_services_of_its_own_namespace`, `an_ingress_to_an_external_name_service_is_refused`; SEC-044 fixed). Not tested: `MAGICPIPES_INGRESS_NAMESPACE`. A Service's own endpoints are its author's choice (documented) |
| ISO-A6 | The agent authenticates the server and bounds what it accepts from it, and withdraws a tunnel the server registered differently from what was asked | `client.rs`, `https.rs`, `agent/session.rs`, `agent/ops.rs` | A server with the wrong certificate; `hostile-server` answering registrations with other visibility, kind or hostname | holds (T05 tests; SEC-040, SEC-041 fixed, T05 and T06). Floods from a server against an agent: T07 |

## Combinations

Isolation is tested between tunnels in each relationship, not once. For each pair, the invariants
that matter most:

| Pair | Relationship | Must hold |
|---|---|---|
| P1 | Two tunnels, one machine, one owner | R1 R2 R3 R4, B1 B3 B4, Q2 |
| P2 | Two machines, one owner | R4, I1, C5, Q3 |
| P3 | Tunnels of different members | all of R, I, B, C; Q1 to Q3 |
| P4 | A member's tunnel and a service agent's | C1 C2 C3, I7, I8 |
| P5 | A public tunnel and a private one | B1 to B5, I4 I5, R1 |
| P6 | Any tunnel and the management host | R7, B1 B2 B4 B7, I7, Q1 |
| P7 | Runs of one machine: replicas, a take-over, a reconnect | C5, R2, I6 |
| P8 | Across kinds and targets: HTTP, TCP, UDP, SSH, RDP, VNC over a port, a socket, an HTTPS app, a folder, a terminal | R6, I6, I7, A1 to A3 |
| P9 | Namespaces sharing a Kubernetes gateway agent | A5, C1 C2 |
| P10 | A name or port over time: its old holder and its new one | R5, I1, B5 |

## Authorized, and still contained

The scenarios the product must survive when the person is *allowed in*. Each becomes at least one
end-to-end trust test named after it.

| | Scenario | What must not follow |
|---|---|---|
| S1 | Carol may use Alice's `wiki` and Bob's `ci`. `wiki` has a stored script injection | Acting on `ci` as Carol (B3), reading `ci` (B1), changing anything on the management host (B2), planting or evicting cookies (B4) |
| S2 | Mallory is a member with a public tunnel serving `evil-app` | Learning other people's tunnel names or targets (C6), taking names that pass for the product (`login`, `auth`, the management label, lookalikes) (C1), harvesting or framing sign-ins (I2, B5) |
| S3 | Bob may reach Alice's private `db` with `magicpipes connect` | Reaching another tunnel on Alice's machine (R4, R6), keeping the connection after his tag goes (I6), using the pass to manage anything (I7) |
| S4 | Carol may SSH to `build` through the gateway and the browser terminal | Reaching another machine through the same session (R6), a key or certificate that works elsewhere or later (I9) |
| S5 | Alice's agent token is stolen from her laptop | Reading other agents' traffic (C1), widening who gets in (C2), taking a quiet share of her traffic rather than visibly replacing her agent (C5), reaching her account (I7) |
| S6 | The server is hostile, seen from Alice's machine | Reaching a target she didn't configure (A1), a file outside a served root (A2), a command (A3), an unsigned binary (A1) |
| S7 | Root administers the server | Reading a private tunnel without a trace (I8) |
| S8 | Alice removes `app`; Mallory registers `app` | Carol's session, pass or open connection landing on Mallory's application (R5), a certificate or host key carried over |
| S9 | Two teams share one cluster's gateway agent | One team publishing the other's Services or names (A5) |
| S10 | Carol, authorized, floods `wiki` | Other visitors of `wiki` shut out beyond the documented limit, or any effect on `ci`, on other machines or on the management host (Q1 to Q3) |

## The route × principal matrix (ISO-C4)

One table-driven test over every route in `mgmt/mod.rs` (about 120) and every principal: Eve,
Alice, Mallory, Root, the admin token, Alice's API token, Alice's agent token, Mallory's agent
token, a connect pass, a tunnel cookie, a disabled user's session, an expired API token. Each row
names the object's owner (Alice's, Mallory's, nobody's) and the expected status. Rows about
another member's object must match the row for an id that doesn't exist, byte for byte where the
body is JSON. A unit test beside the router compares the matrix's route list with the routes
declared, so a new route without a row fails the build.
