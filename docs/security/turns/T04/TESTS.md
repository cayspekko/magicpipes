# T04 trust tests

Workstream W4, ports, SSH, terminals and desktops, and the open findings from T03. Written by the
trust test author on `claude/magicpipes-security-audit-d49c74` from base `eb9f7af` (with `88ffa7b`,
the assignment, on top). No product code changed: only tests, `scripts/browser-isolation.mjs`, the
harness under `crates/magicpipes-cli/tests/common/`, and `#[cfg(test)]` code in
`crates/magicpipes-server/src/` (`control/tests.rs`, `github.rs`, `totp.rs`).

Run them:

```bash
cargo test --locked -p magicpipes-cli --test trust                                # the passing ones
cargo test --locked -p magicpipes-cli --test trust -- --ignored                   # findings and candidates (and the browser tests)
cargo test --locked -p magicpipes-cli --test trust browser_ -- --ignored --nocapture --test-threads 1   # Chrome and Node 22+
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored           # unit tests for findings and candidates
```

`trust.rs` is `crates/magicpipes-cli/tests/trust.rs`. Every W4 test needs OpenSSH's `sshd`, `ssh`
and `ssh-keygen` (as e2e `ssh_gateway` does); without them it prints "no OpenSSH here: skipping"
and passes, except under `CI`, where it fails.

Gates run by the author on the commit below: `cargo clippy --locked --workspace --all-targets -- -D
warnings` clean; `cargo test --locked --workspace` passes (the new candidates and findings are
`#[ignore]`d). The browser tests touched here were run in Chrome: the `Relay` test three times, the
others once. `cargo deny check` not run (no dependency changed).

## Added

### The open findings (written first)

| Test | Where | Covers | Result |
|---|---|---|---|
| `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next` | trust.rs | SEC-027, ISO-R5, ISO-B5, S8, P10: Alice's private `app` goes, Bob's private `app` (team:b, which Carol holds) takes the name. Carol's cookie from Alice's `app`, and a sign-in code issued for it and redeemed after the change. Control: the cookie worked on Alice's; her own sign-in to Bob's works | fails: SEC-027 (the cookie opens Bob's app as Carol; the code gives a cookie that does too; 2 requests reached Bob's app as Carol before she signed in to it) |
| `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing` | trust.rs | SEC-027 end to end, SEC-012, ISO-B5: phase "first" (Carol signs in to Alice's first private `app`), then Mallory's public `app` with a `Reader` worker (answers every navigation itself with a page that fetches `/`), then Alice's private `app` again, a new tunnel | fails: SEC-027 (in Chrome the worker's page shows `stolen:200:…alice-secret-content` on both visits, and stays registered). Control: phase "first" reached Alice's first app, with `__Host-mp_tunnel` and `__Host-mp_cleared` kept |
| `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` | trust.rs | SEC-012, LR-20, ISO-B5: T03's `Plain` and `Cached` workers, and now `Relay` (answers the callback, relays every other navigation with `respondWith(fetch(event.request))`) | passes (Chrome): `Plain` and `Cached` as in T03; `Relay` reads nothing (its callback page never runs: no sign-in happens on the first visit) |
| `browser_a_relaying_worker_does_not_keep_the_visitor_out` | trust.rs | LR-20: whether the `Relay` worker denies Carol Alice's app; the script now visits `app` twice | passes (Chrome, 3 runs after the script got a 45 s timeout per call): the first visit's navigation never finishes (`Page.navigate` unanswered after 45 s, the tab wedged, `net::ERR_ABORTED`); the second, from a new tab, signs in and reaches Alice's app, and no worker is left. Before the timeout, one run hung for over 6 minutes |
| `underscore_spellings_of_forwarding_and_identity_headers_never_reach_an_application` | trust.rs | SEC-028, ISO-I4: `X_Forwarded_Prefix`, `X_Forwarded_For`, `X_Forwarded_Host`, `X_Forwarded_Proto`, `X_Real_IP`, `X_Original_URL`, `X_MagicPipes_User`, `X_MagicPipes_User_Id` on a pooled request, a probe and an upgrade, public and private tunnel. Control: `X-Theirs` arrives on all six | fails: SEC-028 (all 8 reach the app on all 6 paths, private tunnel included: `X_MagicPipes_User: root@example.com` beside the server's own header) |
| `removing_a_provider_ends_what_it_alone_vouched_for` | trust.rs | SEC-030, ISO-I6: Mallory signs in through a `FakeOidc` provider (linked by address) whose rule gives `team:b`; Root deletes the provider on the Settings page. Controls: the session, a tunnel cookie for Bob's `ci` and the rule's tag all worked; `settings.oidc.delete` is in the log | fails: SEC-030 (all three still work) |
| `an_address_confirmed_by_its_emailed_link_gets_its_domain_tag_at_once` | trust.rs | SEC-026: Dana confirms `dana@example.org` with the link `FakeSmtp` caught; an email-domain rule gives `team:b`. Controls: nothing before confirming; the tag after an unrelated change | fails: SEC-026 (the tag arrives only after the unrelated change) |
| `a_password_reset_ends_an_ssh_key_an_intruder_added` | trust.rs | SEC-009's SSH half, ISO-I7: a key added with Carol's API token opens `box` through the gateway as Carol; an administrator resets her password. Control: the key worked | fails: SEC-009 (the open session goes on and the key still opens `box`); the owner decides |
| `an_invitation_accepted_through_a_provider_is_logged_as_its_person` | control/tests.rs | SEC-024's remainder: `accept_invitation_with` through an `[[oidc]]` provider. Control: the entry is written and names `oidc:idp` | fails: SEC-024 (`actor: "anonymous"`) |
| `two_organizations_with_one_name_are_told_apart` | github.rs | SEC-031: claims for organization `acme` id 1 and `acme` id 2, and their team `acme/platform`. Control: one organization's claims are stable | fails: SEC-031 (both give `["acme"]` and `["acme/platform"]`). Pins one shape of fix (ids in the claims); the fixer may replace it with a test of a rule bound to the id it first matched |
| `a_new_recovery_code_carries_at_least_112_bits` | totp.rs | SEC-029: every new code has at least 23 symbols of 5 bits. Control: a 16-symbol code people hold now still reads | fails: SEC-029 (`e52g-5z9r-734d-xpjt: 80 bits`). Tests the finding's first remedy only; a salted slow hash instead would replace it |

### W4: ports, SSH, terminals, desktops

| Test | Where | Covers | Result |
|---|---|---|---|
| `each_entry_point_reaches_only_its_own_kinds` | trust.rs | ISO-R6, S3, S4, P8: Carol, allowed on all of Alice's tunnels (web, TCP, UDP, SSH, RDP, VNC, a public port), asks `connect` (lookup and upgrade), `/terminal` (page and WebSocket), `/desktop` (page and WebSocket), the gateway and the tunnels' hostname port for each name. All 26 refusals first, then the 9 allowed ones end to end. Nothing refused opened a stream; the public port reached only its own tunnel, a free port in the range nothing | passes |
| `every_revocation_ends_open_connect_ssh_terminal_desktop_and_port_sessions` | trust.rs | ISO-I6 (T04's rows), S3, S4, P8: with `connect` TCP and UDP, `ssh box`, a browser terminal, a VNC desktop and Eve's public-port connection open, each of 9 revocations: tag removed, tag access off, account disabled, sign out everywhere, password reset, SSH key deleted, tunnels removed, port made private, machine revoked. Each ends what it should within 20 s. Controls: everything works before each step; deleting the key leaves `connect` and the terminal open | passes |
| `a_released_port_or_name_hands_its_next_holder_nothing` | trust.rs | ISO-R5 (ports, passes, SSH names), S8, P10: Alice lets go of her public port, `db` and `box`; Mallory takes the same port and names. Eve's and Carol's open connections close; Carol's pass and key find nothing of Mallory's; no stream reaches Mallory's db or box; Alice's machine gets nothing after; Eve's next connection is Mallory's (public). Control: each worked before | passes |
| `terminals_desktops_and_connect_take_only_their_own_credential` | trust.rs | ISO-I7, S3, S4: Carol's API token, a connect pass, a tunnel cookie, laptop-a's agent token, the admin token, her session as a bearer, and nothing, at `/terminal/box/ws`, `/desktop/pi/ws`, `/desktop/pc/ws` (with the right `Origin`); the same and her session cookie at `/api/v1/connect/db` (401 `unauthenticated` each). No stream reached a machine. Controls: session cookie and pass | passes |
| `a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only` | trust.rs | ISO-I9, S4, L18, L19: sshd's `ExposeAuthInfo` record of Carol's login, read with `ssh-keygen -L`: a user certificate from the server's CA, principals exactly `carol@example.com`, valid 360 s, no critical options, extensions `permit-pty` only. Mallory, given `team:a` but listed by no account, is refused with a hello that claims Carol's address, id and principal; the refusal names her own address. Control: Carol's shell | passes |
| `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway` | trust.rs | ISO-Q1 (ports and gateway), L21: behind a trusted proxy (PROXY v1 from loopback): 80 connections from one IPv4 address and 80 from one IPv6 /64 to a public port carry bytes on 64 each; another client gets through. 40 unauthenticated connections each to the gateway are greeted 8 times; another client is greeted. An allow-list (10.0.0.0/8) takes 10.1.2.3 and refuses 203.0.113.9 as the proxy names them | passes |
| `a_client_that_is_no_trusted_proxy_cannot_say_where_it_comes_from` | trust.rs | L21, ISO-I4, EXC-08: `trusted_proxies` = 192.0.2.1 only, PROXY on for ports and gateway. A PROXY header from 127.0.0.1 naming 10.1.2.3 doesn't get past a 10.0.0.0/8 list (its app accepts nothing); on a port that allows 127/8 the header arrives as data. `X-Forwarded-For: 10.9.8.7` on `connect` and the terminal, and a real `ssh` through the gateway: the audit log says 127.0.0.1 for `tunnel.connect`, `ssh.terminal`, `ssh.connect` | passes |
| `a_desktop_goes_to_its_own_machine_whatever_the_page_asks` | trust.rs | L22, ISO-R6, ISO-A1: RDCleanPath requests naming another listener on 127.0.0.1, `db.t.test:22`, the management host and `box` each reach `pc` only; a bystander listener accepts nothing. Truncated DER, a 2 GiB length and 1 MiB of zeros close that desktop. Control: a desktop opens afterwards | passes |
| `without_fetch_metadata_terminals_and_desktops_still_refuse_other_origins` | trust.rs | LR-19, ISO-B2, V4 4.4: `Origin` of a sibling tunnel, `null`, a lookalike under the base domain, and none, at the terminal and desktop WebSockets with Carol's session and no `Sec-Fetch-*`: 403 each, nothing reaches a machine. Control: the management origin | passes |
| `without_fetch_metadata_a_siblings_post_does_not_sign_a_visitor_out` | trust.rs | LR-19, SEC-021's edge: a POST to `/.magicpipes/logout` with a sibling's (or another site's) `Origin` and no `Sec-Fetch-*`, as Safari before 16.4 sends a sibling's form. Controls: her own `Origin`, and no headers (curl), sign out | fails: candidate T04-2 |
| `an_open_terminal_desktop_or_connection_ends_with_the_credential_that_opened_it` | trust.rs | L19, L20, ISO-I6: `session_max_age_secs` = 20. A terminal and a desktop opened with a fresh session, and a `magicpipes connect` connection through a pass approved in that browser (the CLI, `--no-browser`). Controls: all work; the session is then refused | fails: candidate T04-1 (all three stay open after the session and the pass have expired) |

## Candidates

### T04-1 An open terminal, desktop or `connect` connection outlives the session or pass that opened it

- **Expected**: a browser terminal or desktop closes when the management session it was opened
  with expires, and a `connect` connection when its pass expires, as they close when the session is
  ended by "sign out everywhere".
- **What happened**: with `session_max_age_secs = 20`, once `/account` refuses the session, the
  terminal still runs commands, the desktop still echoes and the `connect` connection still carries
  bytes: `the connect connection outlived the pass that opened it`, `the terminal outlived the
  session that opened it`, `the desktop outlived the session that opened it`.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust an_open_terminal_desktop_or_connection -- --ignored`
- **Likely cause**: what is re-checked on every publish is access and `valid_after`, never expiry:
  `crates/magicpipes-server/src/data/terminal.rs:287-291` (`admitted`: `signed_in_at` against
  `valid_after` only), `data/desktop.rs:65-72` (the same), `data/connect.rs:106-111` and `:186-194`
  (`connect_run` checks `admitted`, not the pass's `expires`); `mgmt/terminal.rs` passes
  `signed_in_at` but not the session's expiry into `Opening`. Nothing runs at expiry either: the
  check happens only on a publish. The same holds for an API token's 15-minute pass: the README says
  "Revoking the token stops it within 15 minutes", but an open connection goes on past that (by
  reading; a test needs a 15-minute clock).
- **Attacker and what they need**: someone who held a session or pass briefly (a shared computer,
  a stolen cookie) and opened a terminal, desktop or connection keeps it for as long as the person's
  access lasts, past the 12 hours a session is documented to last, until a tag change, disabling or
  "sign out everywhere". L19's question ("a session lasts as long as it likes; what ends it")
  answered. Suggested severity: Low (needs an earlier theft; revocation still works); or the README
  says sessions bound the opening only.

### T04-2 Without Fetch Metadata, a sibling's form still signs a visitor out of a tunnel

- **Expected** (LR-19): a POST to `/.magicpipes/logout` whose `Origin` names another site, from a
  browser that sends no `Sec-Fetch-Site` (Safari before 16.4), changes nothing, as SEC-021's fix
  does for browsers that send it.
- **What happened**: `a form from https://evil.t.test signed Carol out`, and the same with a port and
  from `https://evil.example`: the response clears `__Host-mp_tunnel`.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust without_fetch_metadata_a_siblings_post -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/data/gate.rs:271-276`: a request without
  `Sec-Fetch-Site` counts as a client that isn't a browser, whatever its `Origin` says. The
  management host's `cross_site` (`mgmt/ui.rs:970-983`) falls back to `Origin` the same way this
  could (but there, too, `Origin: null` passes, by design: its own pages send `no-referrer`).
- **Attacker and what they need**: any tunnel's page, or any site, visited by someone using an
  older browser; the effect is a sign-out (the visitor signs in again). Suggested severity: Info
  (SEC-021's remainder for older browsers).

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| L18 (the certificate's principal) | Holds. The principal is the account's address from the directory (`control/ssh.rs` `terminal`, `st.dir.email`), which is unique per account, normalized to lower case, and set only when the account is made (by an administrator, an invitation, or a provider's verified address); no route changes it (`update_user` takes role and disabled only), so it can't change mid-session and two accounts never present one. A hello can't steer it. Caveat for the owner: the certificate names an address, not an account, so an address freed by deleting an account and given to a new one inherits every `authorized_principals` line that names it | `a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only`; reading `control/users.rs`, `control/email.rs` |
| L19 (five-minute certificate, unlimited session) | The certificate holds (360 s, `permit-pty` only, no options; the unit test `a_certificate_is_brief_and_for_a_terminal_only` too) and its key never leaves the server, so it's no use outside the session. What ends a session: losing access, disabling, sign out everywhere, a reset, the tunnel or machine going (`every_revocation_…`); not the session's expiry: T04-1. A further limit is possible (a `source-address` critical option naming the agent's side, which sshd sees as the agent's connection), not built: a proposal for the owner | the tests named; T04-1 |
| L20 (connect passes) | A browser-approved pass lasts `session_max_age_secs` and covers every tunnel its user may reach (documented); the CLI keeps it in `~/.magicpipes/connect.json`, 0600 (e2e `connect_reaches_private_port_tunnels`). Taking a tag, disabling, sign out everywhere and a reset end it and its open connections (`every_revocation_…`); its expiry doesn't end an open connection (T04-1). It opens no terminal, desktop or management route (`terminals_desktops_and_connect_take_only_their_own_credential`; T01's matrix) | as named |
| L21 (PROXY and `X-Forwarded-For`) | Holds on every listener tried: ports, the gateway and the management host believe them only from `trusted_proxies`; from anyone else a PROXY header is data and the allow-list sees the real address; behind a trusted proxy the allow-list sees the address it names | `a_client_that_is_no_trusted_proxy_cannot_say_where_it_comes_from`, `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway`; T03's `a_client_cannot_say_where_it_comes_from` for the tunnels' port |
| L22 (RDP destination, DER and TPKT) | Holds: `destination` is ignored and a desktop goes only to its tunnel; malformed DER closes that desktop only. TPKT: the e2e `rdp_desktops` sends non-RDCleanPath bytes; no TPKT mutation corpus was run (see below) | `a_desktop_goes_to_its_own_machine_whatever_the_page_asks` |
| LR-19 (no Fetch Metadata) | What can be shown without such a browser, with requests that carry what one sends: the terminal and desktop WebSockets go by `Origin` and refuse other origins, `null` and none (holds). The tunnel sign-out takes a sibling's form: T04-2. The tunnel sign-in's start (`data/gate.rs:164-169` `is_navigation`) takes any `GET` with `Accept: text/html` and no `Sec-Fetch-*` as a navigation, so in such a browser a script's `fetch` gets the redirect, a state cookie and `Clear-Site-Data`; the code still goes only to the callback page and the state is an HMAC (SEC-019), so it gains a script nothing T03 didn't already weigh (by reading). The management host's login CSRF guard lets `Origin: null` through (`mgmt/ui.rs:970-983`, deliberate: its pages send `no-referrer`); in such a browser a sandboxed frame on any site can post a login form (login CSRF). Not tried in a real old Safari; the README doesn't mention older browsers | the two `without_fetch_metadata_*` tests; reading |
| LR-20 (a relaying worker) | Settled for Chrome: no bypass, a one-time denial. The `Relay` worker reads nothing: no sign-in happens while it holds the navigation, so its callback page never runs. The first navigation it relays never completes (Chrome leaves the tab on a pending navigation indefinitely; over 6 minutes in one run, `net::ERR_ABORTED` once stopped), which is the hang T03's fixer saw. By the next visit the worker is gone (no registration left) and Carol signs in normally. Whether `Clear-Site-Data` on the relayed redirect or the self-removing worker served to the update check removed it wasn't told apart (it needs the server's log of which answered). For the owner: a visitor sees one tab that never loads, once per browser; no finding proposed. Firefox and Safari not tried | `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` (`Relay`), `browser_a_relaying_worker_does_not_keep_the_visitor_out` |
| ISO-R6 | Holds for every entry point and kind | `each_entry_point_reaches_only_its_own_kinds` |
| ISO-R5 (ports, passes) | Holds for ports, passes and SSH names; the HTTP half is open (SEC-027, SEC-012) | `a_released_port_or_name_hands_its_next_holder_nothing` |
| ISO-I6 (T04's rows) | Holds for every revocation tried against every open thing; open: T04-1 (expiry), SEC-030 (a provider), SEC-009 (keys after a reset) | `every_revocation_…` |
| ISO-I7 (keys, terminals, desktops, passes) | Holds | `terminals_desktops_and_connect_take_only_their_own_credential` |
| ISO-I9 | Holds | `a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only` |
| ISO-Q1 (ports, gateway) | Holds for one address and one /64, above each limit. Not one address's: four /64s can hold an agent's 224 data streams (4 × 64 > 224), which is ISO-Q2/Q3 and T06's | `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway` |

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| ISO-I6, a role change | Not a revocation of a tunnel: a role admits no tunnel (ISO-I8); T03's test covers the management side | — |
| ISO-I6, an API token deleted against an open `connect` | The README promises "within 15 minutes"; the pass lasts `API_PASS_SECS` (15 minutes) and isn't configurable, and an open connection doesn't check it (T04-1, by reading) | A configurable pass lifetime, or a unit test over `DataPlane::connect_run` |
| EXC-08 (a UDP allow-list is not authentication) | Spoofing a UDP source address needs raw sockets or another host; loopback can't show it | A network namespace (Linux) with a second address |
| The gateway's limit on authenticated connections per client (32) | Needs 33 real SSH sessions from one address behind a proxy (`ssh` can't send a PROXY header) | A `ProxyCommand` that writes a PROXY header, or russh as a test client |
| UDP flows per client on a public port (`flows_per_client`) | Unit test `data/ports.rs` exists; not end to end | `udp_echo_app` behind a public UDP port and PROXY-less distinct sources (needs addresses) |
| ISO-I9, "no use outside its session" beyond reading | The session key is made and kept on the server (`data/terminal.rs` `certificate`); the certificate alone is useless without it. A test can only show the certificate it saw | — |
| L22, TPKT and X.224 parsing under mutation | Not run this turn | A seeded mutation test over `data/desktop.rs`'s negotiation reader, in `#[cfg(test)]` |
| SEC-012 / LR-19 in Firefox and Safari | Only Chrome is driven | A WebDriver for each, and an old Safari for LR-19 |
| The vendored clients (xterm.js, noVNC, IronRDP) | Not reviewed by tests | The reviewer's reading against their READMEs and versions |
| Windows clippy, `scripts/smoke-test.sh`, `scripts/bench` | No data-path change, so no benchmark; Windows not available here | — |

## Harness added

- `crates/magicpipes-cli/tests/common/entry.rs` (new): clients for the entry points that aren't a
  tunnel's hostname: `pass` (a pass from an API token), `connect`/`connect_with` (the raw
  `/api/v1/connect/<name>` upgrade with any headers), `ws`/`ws_as` (terminal and desktop WebSockets
  with any headers), `log_in`, `hello`, `type_and_see`, `desktop_echo`, `ws_ends`, `echoes`, `ends`,
  `vnc_app` (a VNC stand-in), `CountingTcp` (counts accepted connections).
- `crates/magicpipes-cli/tests/common/cast.rs`: `EveryKind` and `EVERY_KIND`, the cast's standard
  tunnels that aren't web pages (`web`, `db` TCP, `dns` UDP, `box` SSH, `pc` RDP, `pi` VNC, `pub` a
  public port), on laptop-a through a `HostileAgent` with its real token, so streams are counted per
  tunnel; `register`, `remove`, `id`, `public_port`, `opened`.
- `trust.rs`: `w4()` (the cast plus `[ssh]`, a real sshd behind `box` that trusts the server's CA
  and lists carol@example.com, Carol's gateway key, `EveryKind`), `via_proxy`, `greets`,
  `ssh_held`, `ssh_ends`; workers `Relay` and `Reader`; `isolation_in_a_browser_with(worker,
  earlier)`.
- `scripts/browser-isolation.mjs`: phase `first` (sign in, open `app`); a second visit to `app` in
  phase `visit` (`app2`, `appWorker2`, `app2Documents`, `appNavigate`, `app2Navigate`); every CDP
  call answers `{ timedOut }` after 45 s, and a wedged tab is replaced by a new one, so a worker
  that holds a navigation forever gives a result instead of a run that never ends.
