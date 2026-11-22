# T04 review

Reviewer, 2026-11-22, on `claude/magicpipes-security-audit-d49c74` at `3701dcd`. Fixes read as
`git diff 838c331..HEAD` (the fix list to the fixes report); the turn's tests from `eb9f7af`.
Nothing but this file changed.

Run by the reviewer on `3701dcd`, macOS:

- `cargo test --locked -p magicpipes-cli --test trust`: 60 passed, 9 ignored (183 s), every W4
  test with a real OpenSSH (`/usr/sbin/sshd`), so none skipped.
- `cargo test --locked -p magicpipes-server --bin magicpipesd`: 261 passed, 1 ignored; and by name
  the nine unit tests of this turn's fixes (all pass).
- `cargo test --locked -p magicpipes-cli --test trust browser_a_cookie_from_the_names_earlier_tunnel -- --ignored --nocapture --test-threads 1`
  in Chrome (Node 26): passes.
- Not run: clippy, `cargo deny`, the other browser tests, `scripts/bench` (the gates are the
  auditor's).

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-027 | verified | `tunnel_auth.rs` `tunnel_scope` binds a code and a cookie to `host/tunnel id`; `same_scope` compares the tunnel id exactly and refuses a host-only token (0.2.0's) for a tunnel scope. `gate.rs` `exchange` now looks the route up first and verifies the code against its id (no route: refused); `check` admits only `this_tunnel && may_connect`. A cookie from the earlier tunnel of someone who may use the new one is treated as no cookie (sign-in, so SEC-012's clearing runs); of someone who may not, the 403 that clears it. Inputs tried by reading: a case-changed host (accepted, as intended), a case-changed id (refused), a code as a cookie (refused, `Kind`), a host-only cookie (refused), a cookie for `app/tn_x` on `other` (refused by `on_host`). Tunnel ids are `secret::new_id("tn")` (`registry.rs:348`); the same owner re-adding a name keeps the id only through `existing` (`registry.rs:176-195`), which is the same tunnel and owner, so nothing passes between holders. Old peers: either version refuses the other's tokens, so a visitor signs in again; fail-closed. Residual (Info, below T04-R-5): the 403 still names the visitor to a worker on the new tunnel |
| SEC-030 | verified, with a concern | `delete_oidc_provider` reads the issuer, deletes, then `end_what_a_source_vouched_for` (`clear_rule_matches_of`, then per person `end_sessions_through` in one transaction moving `sessions_valid_after` and re-dating the other sessions). Concern 1: the provider row is deleted before its sessions end, in separate steps; if ending fails (database error, crash) the administrator sees an error, but pressing Remove again answers "already gone" (`Ok(false)` at `control/settings.rs:436`), so nothing retries and those sessions last their age: a fail-open edge, not reached by the test. Concern 2: a sign-in through the provider already past its provider lookup when the row goes (waiting on the token endpoint) creates its session and rule matches after `users_signed_in_through` ran (U-1). Re-dating other sessions' `created_at` also closes their open terminals and desktops (they carry the old `signed_in_at`): acceptable, not documented. The sibling in `sso.rs` `end_sso_session` now does the same per session |
| SEC-031 | verified, with a concern | Claims carry `name#org id[/team id]`; `meets` compares the name, then `bound_ids`; `bind_tag_rule` binds once (`UPDATE … WHERE bound_ids IS NULL` in a transaction), a lost race or a database error doesn't match (fail closed). Migration 18 is additive, with a test from an old database. Concern: "first matched" binds a rule to whoever signs in first with the name, so every rule that exists at upgrade (all are unbound) and every rule made after a name changed hands is still taken by SEC-031's attacker if they sign in before the rightful members; the bound id isn't shown on the Tags page, so an administrator can't see it went wrong. The finding allowed "made or first matched"; binding when the rule is made (the administrator's own GitHub view, or a field for the id) would close it. Existing unit assertions in `github.rs` (`github` → `github#1`) and `rules.rs` (bool → `Meets`) changed with the format; no trust test changed |
| SEC-032 | verified, with a concern | One `tokio::time::Sleep` per open terminal, desktop, `connect` connection and private-tunnel WebSocket, raced in the existing `select!`; `until` clamps a past or negative time to zero, and `tokio::time::sleep` saturates a huge one; no lock, no database. The expiry comes from the server's own session row or signed claims, not remote input. Concern: the same gap remains for a *non-upgraded* response to a private tunnel (an event stream, a long download): neither revocation nor cookie expiry ends it (T04-R-2). The WebSocket sibling has no test (the fixer says so). The SSH gateway has no credential expiry to follow (keys don't expire): consistent |
| SEC-028 | verified | `only_the_servers` drops a client header whose name, `_` read as `-`, is `x-magicpipes-*`, any `x-forwarded-*` or `FORWARDING` entry, or a configured identity header, in the one pass in `prepare_request`, which requests, probes and upgrades all take. Tried by reading: mixed `x-forwarded_for`, `X_MagicPipes-User`, `remote_user` (identity `remote-user`): dropped; `api_key`: kept. Edge (Info): an identity header *configured* with `_` (`x_auth_user`) isn't matched by a client's `x-auth-user`; request trailers aren't filtered (U-3) |
| SEC-026 | verified | `confirm_address` calls `refresh` after `mark_email_verified` |
| SEC-029 | verified, with a concern | 24 symbols (120 bits) for new codes, 16 still read. Still unsalted SHA-256, and 120 bits is below `CLAUDE.md`'s ≥192 bits for digest-only secrets; the fixer put it to the owner (Proposal 2). The existing unit test `recovery_codes_read_however_they_are_typed` had its length assertion changed (19 → 29) because the format changed, and gained an old-code control: justified, noted |
| SEC-024 | verified | `invitation.accept` through a provider is written as the new account, with its invitation's role |
| SEC-033 | verified, with a concern | `from_own_page`: Fetch Metadata decides when present; otherwise an `Origin` must be `https://` + the request's authority, case-insensitive; `null` and others refused; no `Origin` passes (a client that isn't a browser). The sign-out page's `Referrer-Policy` became `same-origin` so its own form doesn't send `Origin: null`. Concern: browsers that send neither Fetch Metadata nor `Origin` on a cross-site form POST (Firefox before 70) still count as "not a browser"; that is as far as headers can go, worth one line in ARCHITECTURE. A trusted proxy that rewrites `Host` makes the user's own sign-out show the button page instead: safe |

## Tests

| Test | Sound? | Note |
|---|---|---|
| `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next` | yes | Controls: the cookie on Alice's `app`, Carol's own sign-in to Bob's. Failed before the fix |
| `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing` | yes | Reran in Chrome: passes. Control phase `first` reached Alice's first app |
| `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` (`Relay`) | yes, limited | The `Relay` worker reads nothing because no sign-in ever completes under it; it shows a denial, not that a sign-in through a relay is safe. Not rerun |
| `browser_a_relaying_worker_does_not_keep_the_visitor_out` | yes | Not rerun. Records Chrome's hang as behavior, not as a pass/fail on the hang |
| `underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application` | yes | `X-Theirs` control on all six paths |
| `removing_a_provider_ends_what_it_alone_vouched_for` | yes | Doesn't cover a provider sharing an issuer with the configuration file (by reading: kept, correctly) or a failure after deletion |
| `an_address_confirmed_by_its_emailed_link_gets_its_domain_tag_at_once` | yes | |
| `a_password_reset_ends_an_ssh_key_an_intruder_added` | yes (ignored, SEC-009) | |
| `an_invitation_accepted_through_a_provider_is_logged_as_its_person` | yes | |
| `two_organizations_with_one_name_are_told_apart` | yes | Pins the claim format; the binding is covered by `a_github_rule_holds_to_the_organization_it_first_matched` and the migration test. Nothing tests a rule bound by the wrong organization first (the concern above) |
| `a_new_recovery_code_carries_at_least_112_bits` | yes | |
| `each_entry_point_reaches_only_its_own_kinds` | yes | 26 refusals and 9 controls, stream counts per tunnel |
| `every_revocation_ends_open_connect_ssh_terminal_desktop_and_port_sessions` | yes | |
| `a_released_port_or_name_hands_its_next_holder_nothing` | yes | |
| `terminals_desktops_and_connect_take_only_their_own_credential` | yes | Controls present |
| `a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only` | yes | Reads sshd's record of the real certificate |
| `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway` | yes | One address and one /64 only (many /64s: T06) |
| `a_client_that_is_no_trusted_proxy_cannot_say_where_it_comes_from` | yes | Doesn't try a *trusted* proxy's `PROXY UNKNOWN` (T04-R-3) |
| `a_desktop_goes_to_its_own_machine_whatever_the_page_asks` | yes | |
| `without_fetch_metadata_terminals_and_desktops_still_refuse_other_origins` | yes | |
| `without_fetch_metadata_a_siblings_post_does_not_sign_a_visitor_out` | yes | `null` only in the unit test `a_sign_out_comes_from_the_tunnels_own_page` |
| `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it` | yes | The private-tunnel WebSocket sibling isn't in it |
| New unit tests (`codes_and_cookies_are_bound_to_their_tunnel`, `ending_a_sources_sessions_keeps_the_others`, `a_github_rule_holds_…`, `rules_from_before_github_ids_…`, `underscore_spellings_of_the_servers_headers_are_dropped`, `a_sign_out_comes_from_the_tunnels_own_page`) | yes | Each has a positive control; none would pass with its check removed |

No assertion in a trust test was changed by a fixer commit: each fixed trust test lost only its
`#[ignore]` line (the Chrome test's reason was reworded). The fake GitHub in
`tests/common/mod.rs` now sends ids, as GitHub does.

## Candidates

### T04-R-1 A machine's sshd that never confirms the session channel holds a browser terminal slot forever

Low (Medium if the auditor counts it as one member degrading others) · **Attacker**: T2 Mallory,
owner of an SSH tunnel that Carol may reach (S4), running a server on her machine that completes
the SSH handshake and accepts the certificate, answers keepalives, and never answers
`CHANNEL_OPEN session`. · **Path**: `mgmt/terminal.rs:101-129` → `data/terminal.rs:202` (slot
taken) → `log_in` `:220-294`: `client::connect_stream` and `authenticate_openssh_cert` are under
`LOGIN_TIMEOUT` (`:242`, `:270`), but `handle.channel_open_session().await` (`:291`) has no
timeout (russh 0.65 `wait_channel_confirmation` waits indefinitely; keepalives answered keep the
session up). Meanwhile the WebSocket isn't read, so closing the tab doesn't end it, and `pump`'s
revocation and expiry checks haven't started. · **What they get**: each terminal Carol opens to
Mallory's box keeps one of her `MAX_PER_PERSON` (8) terminal slots and one of the server's
`MAX_TERMINALS` (256), plus a data stream, until Mallory's agent goes; after 8 tries Carol can open
no browser terminal anywhere, and with enough visitors nobody on the server can. Revoking Carol's
access doesn't free it. · **Breaks**: ISO-Q (shared limits), CLAUDE.md "Bound everything",
ASVS 2.4.1 (L3, anti-automation/limits) as applicable, CWE-400 / CWE-835. · **How to test**: a
russh server as `box`'s target that accepts any certificate and ignores channel opens; Carol
opens 9 terminals (closing each WebSocket after 2 s) and expects the 9th to get `busy`; the fix
would put `log_in`'s whole sequence (or the channel open, pty and shell) under `LOGIN_TIMEOUT`.
Control: a real sshd still opens a shell.

### T04-R-2 A streaming response from a private tunnel outlives revocation and the cookie's expiry

Low (SEC-032's sibling) · **Attacker**: whoever holds a private tunnel's cookie briefly (a stolen
cookie, a shared computer), or Carol after her tag is taken. · **Path**: `data/proxy.rs:72-222`:
`revoked` (`:228`) is spawned only for a `101` (`:178-195`); an ordinary response's body
(`Sending`/`Holding`, `:162-175`) is streamed with no re-check, and `body_idle_timeout_secs` is
off by default (`config.rs:481`) and only idle anyway. · **What they get**: an open
`text/event-stream`, a log tail or an endless download from the application keeps flowing after
the tag is removed, the account disabled, "sign out everywhere" or the cookie expires, for as long
as the application streams. ISO-I6 says each revocation ends what is open. · **Breaks**: ISO-I6,
ASVS 8.3.2 (L3), 7.4.1, CWE-613. · **How to test**: an app on a private tunnel that writes a line
every 200 ms forever; Carol reads it with her cookie; an administrator removes her tag; expect the
body to end within 20 s (control: her next request is refused; a public tunnel's stream goes on).

### T04-R-3 A trusted proxy's PROXY header without an address makes the client the proxy itself

Low · **Attacker**: T1 Eve behind a load balancer listed in `trusted_proxies` that sends `PROXY
UNKNOWN` (v1), `LOCAL` or `AF_UNSPEC`/Unix (v2) for her connection: HAProxy does when it can't
name the source (a Unix-socket or non-IP frontend), and some balancers for health-check-shaped
traffic. · **Path**: `proxy_header.rs:25` (`client.unwrap_or(peer)`), `:61`, `:80-81`, `:92` →
`data/ports.rs:228-234` → `admit` `:131` (`allows_network` on the proxy's address); the same for
the SSH gateway (`data/ssh.rs:178`) and per-client limits keyed on it. · **What they get**: an
allow-list that admits the network the proxy sits in (a common `10.0.0.0/8` for "internal
clients") admits her; and every such client shares the proxy's per-client slots. A connection
with no client address should be refused by an allow-list, not treated as the proxy. ·
**Breaks**: ISO-I4, EXC-08's edge, ASVS 4.1.3, CWE-348. · **How to test**: `trusted_proxies =
127.0.0.1`, a public TCP port allowing `127.0.0.0/8`, send `PROXY UNKNOWN\r\n` then bytes:
today they reach the app. Control: `PROXY TCP4 203.0.113.9 …` is refused.

### T04-R-4 A GitHub rule made before this release binds to whichever organization signs in first

Low (the remainder of SEC-031) · **Attacker**: T2/T1 who took a GitHub organization name the
rightful organization gave up before the upgrade (or before a rule was made). · **Path**:
`control/rules.rs` `meets` (`Meets::Binding` for `bound_ids` NULL) → `match_tag_rules` →
`store/rules.rs` `bind_tag_rule`; migration 18 leaves every existing rule NULL. · **What they
get**: SEC-031's tag, permanently, if they sign in before a rightful member does; the rightful
organization then never matches, and the Tags page doesn't show the bound id. · **Breaks**:
ISO-A (tags), ASVS 8.2.1, CWE-639. · **How to test**: a rule `acme` made, organization `acme` id 2
signs in first, then id 1: today id 2 gets the tag and id 1 doesn't; a fix binds at creation or
shows the binding for the administrator to confirm.

### T04-R-5 On a name's next private tunnel, a worker learns who visited from the 403

Info · **Attacker**: T2 Mallory, who held the name publicly between Alice's private tunnel (which
Carol used) and her own private tunnel that doesn't admit Carol, with a service worker from the
public period. · **Path**: `data/gate.rs:211-224`: a cookie from the earlier tunnel of someone who
may not use this one gets the 403 "You're signed in as {email}" before the `service-worker` check
(`:228`), so the update request also gets the 403 and the worker isn't replaced; the worker's
`fetch('/')` reads the email. The cookie is cleared by that response, so once. · **What they get**:
the visitor's address. Unchanged by SEC-027's fix (deliberately kept; T01's
`a_released_name_hands_its_next_holder_nothing` asserts the 403). · **Breaks**: ISO-B5 (minor),
CWE-200. · **How to test**: the `Reader` worker run with Mallory's second tunnel private: today it
reads `signed in as carol@example.com`.

## Unconfirmed

- **U-1 A sign-in in flight survives a provider's removal.** An OIDC callback that looked the
  provider up before `delete_oidc_provider` and finishes after `users_signed_in_through` creates a
  session and rule matches that nothing ends. Settled by a `FakeOidc` whose token endpoint is held
  open while the provider is removed.
- **U-2 Gateway reports dropped under load.** `ssh_reports` (256, `try_send`) carries audit
  entries, host keys and refusals for every entry point; a burst drops audit lines silently and can
  drop a first `HostKey` (the next session keeps it). T07's: count dropped reports.
- **U-3 Request trailers.** `prepare_request` filters headers only; whether hyper forwards chunked
  request trailers named `X-MagicPipes-User` to the application wasn't tried.
- **U-4 The CLI prints the server's error text raw.** `connect.rs` `error_from` → `failed`
  (`eprintln!`): a hostile server (T5) can put terminal escape sequences in a message. T05's.
- **U-5 xterm.js OSC 8 links.** A hostile machine can print a hyperlink whose text differs from its
  target; xterm.js 6's default handler asks before opening. With the page's CSP a `javascript:`
  target shouldn't run; not tried in a browser.

## ASVS

ASVS 5.0.0 text read for V4.4, V8, V11, V12 (raw chapters from the OWASP repository, tag v5.0.0).

| Requirement | Verdict | Evidence |
|---|---|---|
| 4.4.1 WSS only | met | Terminal and desktop WebSockets only on the management HTTPS listener; page builds `wss://` under HTTPS (`core/terminal.rs:132`) |
| 4.4.2 Origin checked | met | `mgmt/terminal.rs:97-104`, `mgmt/desktop.rs` `socket`; `without_fetch_metadata_terminals_and_desktops_still_refuse_other_origins` |
| 4.4.3 Dedicated tokens when session management can't be used | n/a | The session cookie is used |
| 4.4.4 Tokens obtained through the authenticated session | n/a | Same; `connect` passes are obtained only through a signed-in approval or an API token |
| 8.1.1 | met | USERS.md, README per entry point |
| 8.1.2 | n/a | No fields at these entry points |
| 8.1.3, 8.1.4 | met for the network attribute | Allow-lists by address (`Access::allows_network`), documented with EXC-08; T04-R-3 is its edge |
| 8.2.1 | met | Every entry point goes through `access.admits` → `authz::authorize` (`data/mod.rs:96`), `st.may` (`control/ssh.rs:231`, `:243`) |
| 8.2.2 | met | `each_entry_point_reaches_only_its_own_kinds`; names resolved per kind; refusals look like "not found" |
| 8.2.3 | n/a | |
| 8.2.4 | not met (design) | EXC-15 |
| 8.3.1 | met | Server-side; the gateway ignores the requested host and port; the desktop ignores `destination` |
| 8.3.2 | met, with T04-R-2 and T04-R-1 | Every open terminal, desktop, connection, channel and port connection re-checked on publish and now at expiry; not ordinary streaming responses, nor a terminal still logging in |
| 8.3.3 | met | The certificate names the person; the agent dials only its own target |
| 8.4.1 | met, with T04-R-1 | ISO-R5/R6 tests; shared terminal slots can be held by one machine's owner |
| 8.4.2 | not met (design) | EXC-05, EXC-20 |
| 11.1.1–11.1.4 | not met | No key inventory or policy: the SSH user CA, host key and session key are files with no rotation procedure beyond replacing them (`data/ssh.rs:96-107`) |
| 11.2.1 | met | `ring`, russh `ring` feature, rustls+ring |
| 11.2.2 | not met | Fixed algorithms (Ed25519 CA and keys) |
| 11.2.3 | met | Ed25519; gateway accepts Ed25519 and ECDSA only (`control/ssh.rs:91`) |
| 11.2.4 | met, reading | Constant-time token compares (`tunnel_auth.rs`); key lookups by fingerprint after signature verification |
| 11.2.5 | met | Failures deny; a damaged key file stops the server (`a_host_key_is_made_once_and_kept`) |
| 11.3.x, 11.4.x | n/a here | Covered in T03 |
| 11.5.1 | met | Certificate serial and nonce from `SystemRandom` (`data/terminal.rs:176-177`) |
| 11.6.1 | met | Ed25519 key per terminal session (`new_key`), CA and host keys Ed25519 |
| 11.6.2 | met | SSH key exchange by russh defaults (curve25519) |
| 11.7.1 | not met | Z5 trusted (EXC-12) |
| 11.7.2 | met | The terminal session key is made per session and dropped with it; certificates live 360 s with `permit-pty` only |
| 12.1.1, 12.1.2 | met | rustls defaults on the management host; russh's defaults on the gateway (not enumerated) |
| 12.1.3 | n/a | |
| 12.1.4, 12.1.5 | not met | EXC-24 |
| 12.2.1, 12.2.2 | met | Management host on publicly trusted (ACME) certificates where configured |
| 12.3.1, 12.3.3 | not met | VNC bytes and the agent-to-target leg are plain (EXC-12, EXC-21) |
| 12.3.2, 12.3.4 | met with EXC-10 | RDP certificate key and SSH host key kept on first use and compared (`data/desktop.rs:293-305`, `data/terminal.rs:157-170`); VNC has no server identity at all |
| 12.3.5 | not met | Agents authenticate with bearer tokens (as T02) |

Top 10:2025: A01 holds for these entry points (ISO-R6, ISO-I7 tests), with T04-R-2; A04 (crypto
failures) holds within EXC-10/EXC-12; A07 (authentication failures): gateway keys signature-checked
before lookup, terminal certificates brief and narrow, sessions now bounded (SEC-032).

## Exceptions checked

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-08 UDP allow-list is not authentication | Yes for spoofed sources; not stated: a spoofed source also makes the application's replies go to that address (reflection) and takes flows from the per-client share (`data/ports.rs:263-283`); and T04-R-3 for TCP behind a proxy | README "UDP allow-lists aren't authentication" (`README.md:1296`) | Not end to end (needs a second address); `flows_per_client` unit test |
| EXC-10 Trust on first use (RDP certificate, SSH host key) | Yes: kept per tunnel id, refused when changed, alert, owner forgets. The first key is taken from whoever opens first (RDP before authentication, SSH after) | README `:1181`, `:1223` | `a_machine_is_known_by_its_key`; e2e `rdp_desktops`; no test of a changed SSH host key seen in this turn's list |
| EXC-12 Browser RDP and VNC readable by the server | Yes; VNC additionally has no kept identity, so a host on the agent's network (with `--host`) can stand in for the VNC server and get its challenge response | README `:1221`, `:1250-1253` | By reading |

## Not reviewed

- The vendored clients' code (xterm.js 6.0.0, noVNC, IronRDP's web client): versions and READMEs
  only; no reading of their parsers.
- `scripts/bench` results (not rerun), Linux, Windows; clippy and `cargo deny` not run by me.
- Floods beyond ISO-Q1 (many /64s holding the gateway's 128 handshakes for 60 s each): T06.
- The browser tests other than SEC-027's; Firefox and Safari.
- `agent/shell/` (T05), configuration and logging (T07).
