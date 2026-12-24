# Security exceptions

MagicPipes takes some risks on purpose: a public tunnel is anonymous, a writable web terminal is a
shell behind a link. Those aren't findings. They are **exceptions**: stated, bounded, shown to the
person who takes them, and signed by the owner.

## Rules

- **Agents propose, the owner accepts.** Status moves `candidate` → `proposed` (an agent checked
  it and wrote the entry in full) → `accepted` or `rejected` (the owner, with a date). Nobody but
  the owner writes `accepted`.
- **An exception has edges, and a test holds them.** "Public tunnels are anonymous" is an
  exception; a public tunnel's visitor reaching a private one is a finding. Each entry names the
  test that fails if the exception grows, or says why no test can.
- **The person taking the risk is told**, in the CLI, the UI or the README. An entry says where.
- **A finding becomes an exception only by this route.** The fixer may argue for one in its
  report; the auditor writes the entry; the finding stays open until the owner accepts.
- **Each has a date to look again.**

An entry in full:

```markdown
### EXC-NN Title
- **Status**: proposed (T04) | accepted by <owner>, <date> | rejected
- **What isn't met**: the invariant, ASVS section or parity row
- **Why**: what the product is for that needs this
- **Who is exposed, to whom**: in the terms of AUDIT-PLAN.md's zones and attackers
- **Edges**: what this does not allow
- **Pinned by**: test names, or why none
- **Told where**: CLI text, UI page, README section
- **Compensating controls**:
- **Look again**: a date, or the roadmap phase that would end it
```

## Candidates

Drawn from `ARCHITECTURE.md` ("Security model", "Known limitations"), `USERS.md` ("Known
limitations") and the parity table, while planning. Each is checked in the turn named: is it
really bounded as the documentation says, is the person told, and does a test hold its edges?

| Id | Candidate | Turn | Status |
|---|---|---|---|
| EXC-01 | Public tunnels are anonymous: anyone with the address gets in, subject only to an allow-list on ports | T01 | **accepted by the owner, 2026-12-03**; was: proposed (T01), below |
| EXC-02 | The server ends TLS for HTTP tunnels, browser terminals and desktops, so its operator can read that traffic, a writable terminal's key included. End to end only: `ssh -J` through the gateway, native clients through `magicpipes connect`, port tunnels whose own protocol is encrypted | T08 | **accepted by the owner, 2026-12-03**; was: proposed (T08), below |
| EXC-03 | A writable web terminal (`--shell --write`) is a shell as the agent's user for whoever holds the link | T05 | **accepted by the owner, 2026-12-03**; was: proposed (T05), below |
| EXC-04 | Read-only web terminals are anonymous: anyone with the link holds a session and can start up to 60 programs a minute | T05 | **accepted by the owner, 2026-12-03**; was: proposed (T05), below |
| EXC-05 | The admin token always works, takes no second factor and has no control in the UI | T03 | **accepted by the owner, 2026-12-07**; was: proposed (T03), below |
| EXC-06 | That a private tunnel exists is visible: a sign-in redirect where an unknown name gets 404, and "no access" against "not found" once signed in | T01 | **accepted by the owner, 2026-12-03**; was: proposed (T01), below |
| EXC-07 | With per-name ACME certificates, every tunnel hostname is in public certificate logs | T07 | **accepted by the owner, 2026-12-03**; was: proposed (T07), below |
| EXC-08 | A UDP allow-list is not authentication: a source address can be forged | T04 | **accepted by the owner, 2026-12-07**; was: proposed (T04), below |
| EXC-09 | The agent reaches sockets and folders as its own user; file permissions don't carry through. `--allow-sensitive-socket` and `--allow-sensitive-root` lift the refusals | T05 | **accepted by the owner, 2026-12-03**; was: proposed (T05), below |
| EXC-10 | Trust on first use: `--local-https` certificates, RDP certificates, SSH host keys for the browser terminal | T04, T05 | **accepted by the owner, 2026-12-07**; was: proposed (T04, T05), below |
| EXC-11 | Windows: the IPC pipe's default ACL, state files under the profile's ACL, only the last path component protected against symlinks | T05 | **accepted by the owner, 2026-12-07**; was: proposed (T08) with an honest text, below; nothing on Windows was tested, and SEC-050 and SEC-051 stay open (deferred) |
| EXC-12 | Browser RDP and VNC sessions are readable by the server; VNC also through `magicpipes connect`, since most VNC servers don't encrypt | T04 | **accepted by the owner, 2026-12-03**; was: proposed (T04), below |
| EXC-13 | Tunnels and the management host share a registrable domain, so browsers treat them as one site, unless the base domain is on the Public Suffix List. `public.allow_cookie_domain` removes one of the mitigations | T02 | **accepted by the owner, 2026-12-07**; was: proposed (T02), below |
| EXC-14 | Removal at the identity provider lags: up to `sso_recheck_secs` with a refresh token, up to `session_max_age_secs` without. No SCIM, no back-channel logout. API tokens and machines outlive it until the account is disabled | T03 | **accepted by the owner, 2026-12-07**; was: proposed (T03), below |
| EXC-15 | No device posture: access is who you are and your tags, plus the network for ports | T08 | **accepted by the owner, 2026-12-07**; was: proposed (T08), below |
| EXC-16 | Where a machine's user opted in (`--upgrade --allow-remote`), the server can have it install a genuine newer release | T05 | **accepted by the owner, 2026-12-03**; was: proposed (T05), below; SEC-054 is its open edge |
| EXC-17 | Visitors of one tunnel share pooled connections to its application, so an application must not tie identity to a connection | T02 | **accepted by the owner, 2026-12-07**; was: proposed (T02), below |
| EXC-18 | Four client addresses can hold one agent connection's 224 data streams, and 14 all four connections' | T06 | **accepted by the owner, 2026-12-07**; was: proposed (T06), below; covers SEC-055 |
| EXC-19 | Plain HTTP to this machine is allowed for providers and webhooks, and debug builds trust `MAGICPIPES_TEST_RELEASE_KEY`, both for tests | T07 | **accepted by the owner, 2026-12-07**; was: proposed (T07), below, with its text corrected: plain HTTP to this machine is allowed in release builds too. Covers SEC-078 |
| EXC-20 | A second factor is each person's choice; an administrator can't require it | T03 | **accepted by the owner, 2026-12-07**; was: proposed (T03), below |
| EXC-21 | The agent-to-application leg is plain TCP unless the application speaks TLS (`--local-https`), including to another host on the LAN with `--host` | T05 | **accepted by the owner, 2026-12-07**; was: proposed (T05), below |
| EXC-22 | Each agent connection may make the server hold about 184 MiB (documented; 123 to 155 MiB measured, 200 to 215 MiB by reading), 736 MiB a machine at the default four connections | T06 | **accepted by the owner, 2026-12-07**; was: proposed (T06), figures corrected in T08 (SEC-082), below |
| EXC-24 | ASVS Level 2 requirements the product doesn't meet and no attack was traced for: no breached or common password check (6.2.4, 6.2.12), no inactivity timeout for sessions and tunnel cookies (7.3.1), unlimited concurrent sessions (7.1.2), no written key-management policy and no versioned algorithms (11.1, 11.2.2), no OCSP stapling or ECH (12.1.4, 12.1.5), no CSP reporting or COOP on the callback page (3.4.7, 3.4.8) (T02 and T03 reviews; lead LR-14) | T08 | **accepted by the owner, 2026-12-07**; was: proposed (T08), below |
| EXC-23 | Credentials are as wide as their user: an API token carries the whole role, a connect pass every tunnel its user may reach, an SSH key every SSH tunnel; none narrows to one tunnel or to read-only, and an API token can add an SSH key, a machine or another token (lead L02, T01) | T08 | **accepted by the owner, 2026-12-07**; was: proposed (T08), below |
| EXC-25 | What a name's previous holder left in a browser shows once: its cached page at the tunnel's address, one tab that never loads, the visitor's address in a refusal (SEC-012's remainder, SEC-038) | T04 | **accepted by the owner, 2026-12-07**; was: proposed (T04), below; the alternative is a rule about names |
| EXC-26 | Shared limits that enough client addresses can fill: the device-login table (SEC-023's edge), the sign-in limiter's blocked buckets (SEC-067), sign-in links (SEC-068's edge), archive downloads (SEC-052's edge), the DNS responder (SEC-065's edge) | T07 | **accepted by the owner, 2026-12-07**; was: proposed (T07), below |

## Proposed and decided

### EXC-01 Public tunnels are anonymous
- **Status**: **accepted by the owner, 2026-12-03** ("accept"). Before that: proposed (T01)
- **What isn't met**: authentication for a public tunnel (ASVS V6, V8 don't apply to it by
  design); parity row "Access per application" holds only for private tunnels
- **Why**: publishing a local service to anyone with the address is what a public tunnel is for
- **Who is exposed, to whom**: the application behind a public tunnel (Z4's owner), to Z0. And
  the tunnel's name, hostname and its owner's email address, to every signed-in member (Z1): the
  "Shared with you" list and `/api/v1/shared` show every public tunnel
  (`crates/magicpipes-server/src/control/views.rs`, the Discover rule in `authz.rs`)
- **Edges**: an anonymous client gets nothing from the management host or API; a private tunnel is
  never reached this way; a public port's allow-list still applies; SSH, RDP and VNC tunnels are
  never public; a private tunnel never becomes public in place (SEC-003). **Open at this edge**:
  SEC-008 (an allow-list emptied by a re-registration) and SEC-007 (remove, then add as public)
- **Pinned by**: `trust` `a_public_tunnel_admits_anyone_and_an_allow_list_still_applies`,
  `nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels` (Mallory's shared list is
  exactly the public tunnel), `a_machines_token_cannot_turn_a_private_tunnel_public`
- **Told where**: README "Private tunnels" says a public tunnel is reachable by anyone with its
  address. **Not told**: that every member sees it listed with its owner's email. The owner
  decides whether to say so in the README or to stop showing the address
- **Compensating controls**: `members_can_publish = false` and an enrollment's `allow_public`
  turn public tunnels off; allow-lists for ports
- **Look again**: when SEC-007 and SEC-008 close (T02), and at T08

### EXC-06 That a private tunnel exists is visible
- **Status**: **accepted by the owner, 2026-12-03** ("Accept"). Before that: proposed (T01)
- **What isn't met**: ISO-C4 and ISO-C6 for the bare fact that a name is in use ("a refusal about
  someone else's object is indistinguishable from not found")
- **Why**: a browser has to be sent to sign in for a private name, and names, hostnames and ports
  are unique across the server, so a second claim has to be refused
- **Who is exposed, to whom**: that a private web tunnel exists at a hostname, to Z0 (a sign-in
  redirect where an unknown name gets 404) and to Z1 (403 against 404 at `/auth/tunnel`). And,
  **wider than the documentation says**, to any enrolled machine (T2, T4): a registration answers
  `name_taken` for any tunnel name or custom hostname of any kind, TCP and SSH included, and
  `port_unavailable` for a taken port
- **Edges**: nothing but existence: no owner, tunnel name behind a custom hostname, tag, target
  or kind. A taken port's refusal names the tunnel only to its own agent (SEC-002). Each refused
  registration writes `tunnel.denied` to the audit log, so probing shows
- **Pinned by**: `trust` `a_signed_in_member_learns_only_that_a_private_name_exists`,
  `an_agent_reaches_only_its_own_tunnels_through_every_rpc` (asserts `name_taken` and nothing
  more), `a_taken_port_is_refused_without_naming_whose_it_is`. Names under a wildcard hostname
  were not tested (needs a server CA in the test configuration)
- **Told where**: `docs/USERS.md` "Known limitations", for anonymous clients. **Not told**: that
  machines learn that any name is taken
- **Compensating controls**: the audit entries; names needn't describe what is behind them
- **Look again**: T08 (names per account or per namespace would end the registration channel)

### EXC-13 Tunnels and the management host are one site to a browser
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T02), revised in T09. The two High findings at its edge are closed:
  SEC-012 is verified in Chrome (its remainder is EXC-25) and SEC-013 is fixed by the edge
  rule the owner chose. What this exception now covers: cookies set by script (SEC-014,
  SEC-084), and **a tunnel added with `--allow-cross-site`, which gives up the edge rule for
  itself**
- **What isn't met**: ISO-B4 (SEC-014), and, until decided, ISO-B3 (SEC-013); ASVS 3.5.4 only in
  a weakened form
- **Why**: tunnels are subdomains of one base domain, which is what lets one wildcard record and
  one wildcard certificate serve them. Browsers separate sites by registrable domain
- **Who is exposed, to whom**: every visitor of any tunnel (Z0, Z1), and the applications behind
  tunnels, to any page under the base domain (T3; T2 with a public tunnel of her own). Shown in
  Chrome by `browser_a_sibling_cannot_plant_or_push_out_cookies` (once `browser_keeps_tunnels_apart`): a script on one tunnel sets cookies that reach every
  sibling and the management host; 300 of them push out the management session and the tunnel
  cookies (sign in again; no access gained); `SameSite` cookies separate nothing between tunnels
- **Edges**: a script on one tunnel cannot read a response from another tunnel or the management
  host (ISO-B1), cannot change anything on the management host (ISO-B2: CSRF tokens, `__Host-`
  cookies, `Sec-Fetch-Site`), cannot read or replace MagicPipes' own cookies; `Set-Cookie` headers
  from applications never name a shared domain or a domain with another hostname below it
  (SEC-017). **Changed in T08 (SEC-084), measured in T09**: a request's head is dependably served only up to 64 KiB since SEC-082's fix (128 KiB and more always get 431; in between it depends on how the bytes arrive: **corrected 2026-12-09**, T09 had measured about 110 KiB and 28 cookies on one machine, and the owner accepted this exception with that figure), so about 16 cookies of 4 KiB set for the base domain make every request from that browser to the management host and to every other tunnel fail with 431 until they expire or are cleared (before, it took about 100 cookies). **Not inside
  this exception**: acting on a sibling tunnel as its visitor (SEC-013) and a name's next holder
  inheriting the origin (SEC-012). `public.allow_cookie_domain = true` gives up the `Set-Cookie`
  edges, and the README's line for the option doesn't yet say it also skips SEC-017's check
- **Pinned by**: `trust` `browser_a_sibling_reads_nothing_and_changes_nothing_on_the_management_host`
  (B1 and B2), `browser_a_sibling_cannot_act_on_another_tunnel` and
  `a_sibling_or_another_site_cannot_send_unsafe_requests_or_websockets_to_a_private_tunnel` (the edge
  rule, SEC-013), `e2e` `a_private_tunnel_takes_changes_from_other_origins_only_when_added_with_allow_cross_site`
  (what the opt-in gives up),
  `browser_a_sibling_cannot_plant_or_push_out_cookies` (SEC-014, ignored: what the exception
  costs), `a_requests_head_may_carry_60_kib_of_cookies_and_not_128` (SEC-084's edge), `our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host`,
  `an_applications_cookie_never_reaches_a_hostname_below_its_own`
- **Told where**: README "Choosing the names" and "What an application behind a tunnel still does
  itself" (added in T02), the `[public] allow_cookie_domain` row; ARCHITECTURE.md "Cookies don't
  cross tunnels"
- **Compensating controls**: a base domain on the Public Suffix List separates tunnels from each
  other and from the management host; a management host on another registrable domain keeps it
  out of reach of tossed cookies and eviction
- **Look again**: when the owner decides the rule about names (SEC-012's remainder) or a
  Public Suffix List entry. The README still says "a few hundred cookies" in one place where
  the limit is now about 28 (T09 review)

### EXC-17 Visitors of one tunnel share pooled connections to its application
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T02)
- **What isn't met**: nothing an invariant names; an application that ties identity to a TCP
  connection (NTLM, "first request authenticates the connection") would mix visitors
- **Why**: reusing connections to the application is most of the proxy's speed
- **Who is exposed, to whom**: visitors of one tunnel to each other, only behind such an application
- **Edges**: a connection is reused only for the same tunnel, tunnel version and agent run; one
  visitor's request or response never lands in another's for the 26 framing disagreements tried;
  an application that answers more than it was asked loses the connection
- **Pinned by**: `trust` `pooled_connections_carry_only_their_own_tunnels_requests`,
  `one_visitors_message_never_lands_in_anothers`
- **Told where**: ARCHITECTURE.md "Upstream connection reuse". **Not in the README**, where an
  application's owner would look: T03's fixer adds it
- **Compensating controls**: `x-magicpipes-user` on every request names the visitor
- **Look again**: T08

### EXC-05 The admin token always works and takes no second factor
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T03)
- **What isn't met**: ASVS 6.3.3 (a second factor for administrators), 8.4.2; parity row "Second
  factor enforceable by administrators"
- **Why**: break-glass: a way in when every account, provider and mail server is unavailable
- **Who is exposed, to whom**: the whole server, to whoever reads the token (Z5's files, a
  backup, an environment variable, a shell history)
- **Edges**: it manages everything and connects to nothing by role (ISO-I8: the admin token is a
  principal of the route matrix and reaches no private tunnel); every use is in the audit log as
  the admin token; failed attempts count against the per-client limiter (SEC-022)
- **Pinned by**: `trust` `every_route_answers_each_principal_as_the_matrix_says` (the admin token
  row), `an_administrator_reaches_no_private_tunnel_by_his_role`. Not pinned: that a UI session
  made with the token behaves as the bearer does (T01 "Could not test")
- **Told where**: README (the admin token); nothing says it has no second factor and can't be
  turned off in the UI
- **Compensating controls**: file mode 0600; the token can be changed in the configuration
- **Look again**: T08 (a setting to turn it off once an administrator account exists)

### EXC-14 Removal at the identity provider lags
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T03). SEC-030 (removing the provider *here* leaves its sessions) is not
  part of it and stays a finding
- **What isn't met**: ISO-I6 for a person removed at the provider: up to `sso_recheck_secs` with
  a refresh token, up to `session_max_age_secs` without; API tokens and machines until the
  account is disabled. No SCIM, no back-channel logout
- **Why**: the server learns of a removal only by asking the provider again
- **Who is exposed, to whom**: private tunnels the person could reach, to that person, for the lag
- **Edges**: a re-check that fails ends the session; idle accounts are disabled; an administrator
  can disable the account at once, which ends everything (ISO-I6, T02)
- **Pinned by**: e2e `sso_sessions_are_checked_again_and_sign_out_at_the_provider`
- **Told where**: README, single sign-on section
- **Compensating controls**: `sso_recheck_secs`, `session_max_age_secs`, idle disabling
- **Look again**: T08 (SCIM or back-channel logout on the roadmap)

### EXC-20 A second factor is each person's choice
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T03)
- **What isn't met**: ASVS 6.3.3; parity row "Second factor enforceable by administrators"
- **Why**: nothing was built to require it; with single sign-on the provider's own second factor applies
- **Who is exposed, to whom**: accounts with a password only, to whoever learns the password
- **Edges**: sign-in codes, once on, are required at every password sign-in and can't be skipped
  by another route (pending sign-in notes are signed and single-purpose: ISO-I3); recovery codes
  are single use; limiters apply to codes (SEC-022)
- **Pinned by**: e2e `browser_signs_in_with_a_code`; `tunnel_auth.rs` `every_signed_kind_opens_only_as_itself`
- **Told where**: README (sign-in codes); nothing says an administrator can't require them
- **Compensating controls**: accounts for single sign-on only (no password to learn)
- **Look again**: T08 proposal: a setting that requires sign-in codes for password accounts or for administrators

### EXC-08 A UDP allow-list is not authentication
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T04)
- **What isn't met**: ASVS 8.1.3 for UDP ports: the network attribute an allow-list decides on
  (the source address) is whatever the sender wrote
- **Why**: UDP has no handshake; nothing at this layer proves a datagram's source
- **Who is exposed, to whom**: an application on a public UDP port with an allow-list, to anyone
  who can send packets with a forged source address the list admits. They can send to it; the
  replies go to the forged address, so they read nothing unless they are on the path
- **Edges**: a datagram from an address outside the list never reaches the agent; flows are
  bounded per port and per client address (`flows_per_client`), so one address can't take every
  flow; a registration can't empty or widen an administrator's list (SEC-008). Not stated in the
  README and found by the reviewer: a forged source makes the application's replies go to that
  address (reflection, bounded by the same flow limits), and uses that address's share of flows
- **Pinned by**: `trust` `a_public_tunnel_admits_anyone_and_an_allow_list_still_applies`,
  `a_registration_never_opens_a_ports_allow_list`, `a_registration_never_widens_a_ports_allow_list`,
  `one_client_cannot_hold_every_connection_of_a_port_or_the_gateway`. Not pinned: a forged
  source end to end (the harness has one address, loopback)
- **Told where**: README, "UDP allow-lists aren't authentication". The reflection isn't said
- **Compensating controls**: `magicpipes connect` for UDP that needs to know who is asking; TCP
  allow-lists, which a handshake backs (but see SEC-036 behind a proxy)
- **Look again**: T08 (one sentence on reflection in the README)

### EXC-10 Trust on first use: RDP certificates and SSH host keys for the browser terminal
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T04) for these two; `--local-https` certificates are the entry below (T05)
- **What isn't met**: ASVS 12.3.2, 12.3.4 (the identity of an internal service is verified) on
  the first connection to a machine
- **Why**: the machines are the user's own, behind the agent, with self-made keys; there is no
  authority to check them against
- **Who is exposed, to whom**: the first person to open a terminal or desktop on a tunnel, to
  whoever answers at the agent's target that first time (someone on the agent's network when
  `--host` names another machine, or the tunnel's owner). For RDP the key is kept before the
  person has authenticated; for SSH after the certificate was accepted
- **Edges**: the key is kept per tunnel id, not per name, so a name's next tunnel starts again;
  a changed key is refused with a message that says so, and reported; only the tunnel's manager
  forgets a key, and that is in the audit log; the SSH certificate offered to an impostor is for
  that session's key only, lasts 360 seconds and permits a terminal only (ISO-I9)
- **Pinned by**: `data/desktop.rs` `a_machine_is_known_by_its_key`; e2e `rdp_desktops`; `trust`
  `a_terminal_certificate_names_its_person_only_and_permits_a_terminal_only`,
  `a_released_port_or_name_hands_its_next_holder_nothing`. Not pinned end to end: a changed SSH
  host key refused in the browser terminal (T05's test author adds it)
- **Told where**: README, the browser terminal and desktop sections ("known by its key")
- **Compensating controls**: an alert on a changed key; the audit entry when one is forgotten
- **Look again**: T05 (`--local-https`), T08

### EXC-12 Browser RDP and VNC sessions are readable by the server
- **Status**: **accepted by the owner, 2026-12-03** ("Accept"). Before that: proposed (T04)
- **What isn't met**: ASVS 11.7.1, 12.3.1, 12.3.3 (the server, zone Z5, is trusted with the
  session's content); VNC also in transit between the agent and the VNC server, and through
  `magicpipes connect`, since most VNC servers don't encrypt
- **Why**: the server does the RDP TLS step and the VNC handshake for the browser; a browser
  can't speak either protocol
- **Who is exposed, to whom**: whoever uses a browser desktop, to the server's operator and to
  anyone who controls the server; for VNC, also to a host on the agent's network when `--host`
  names another machine. VNC has no kept server identity, so such a host can stand in for the
  VNC server and receive its challenge response
- **Edges**: a desktop goes to its own tunnel's machine whatever the page asks; only the kinds
  `/desktop` serves; a session ends with access, the credential and now the session's expiry
  (SEC-032); the RDP certificate is kept on first use (EXC-10)
- **Pinned by**: `trust` `a_desktop_goes_to_its_own_machine_whatever_the_page_asks`,
  `each_entry_point_reaches_only_its_own_kinds`,
  `every_revocation_ends_open_connect_ssh_terminal_desktop_and_port_sessions`; e2e `rdp_desktops`,
  `vnc_desktops`
- **Told where**: README, "The server can read browser sessions" and "The server can read VNC
  sessions". That VNC keeps no server identity isn't said
- **Compensating controls**: SSH through the gateway, or `magicpipes connect` with the native
  RDP client, is end to end from the server's view
- **Look again**: T08 (with EXC-02)

### EXC-25 What a name's previous holder left in a browser shows once
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T04). The owner chose the rule about names
  (decision 6 of 2026-12-03), built after the audit in `72b50e4`: a removed tunnel's name is held for
  whoever had it for 30 days unless an administrator releases it. This exception now covers only
  what is left after the hold: a name that changes hands once it has run out or been released
- **What isn't met**: ISO-R5 and ISO-B5 in full: a service worker a public tunnel registered
  stays in a visitor's browser when the name passes to another owner's private tunnel
- **Why**: a browser keeps a worker for an origin, and the server can remove it only when that
  browser next asks the server something; tunnels' names can be released and taken again
- **Who is exposed, to whom**: a visitor who opened the previous holder's public tunnel, at
  their first visit to the next tunnel of that name, to the previous holder: (a) the worker's own
  cached page is shown once under the tunnel's address (a fake form is possible); (b) with a
  worker that relays navigations, the first tab never finishes loading; (c) if the visitor holds
  a cookie from an earlier tunnel of the name and may not use the new one, the refusal page names
  their address, which the worker can read (SEC-038, on T05's fix list)
- **Edges**: the worker reads nothing of the private application and can't finish a sign-in:
  codes and cookies are bound to the tunnel (SEC-027), the state cookie is the server's
  (SEC-019), the sign-in clears the origin's storage and the server replaces the worker on the
  first request for its script. Shown in Chrome only; Firefox and Safari were not tried
- **Pinned by**: `trust` `browser_a_names_previous_holder_gains_nothing_from_its_service_worker`,
  `browser_a_relaying_worker_does_not_keep_the_visitor_out`,
  `browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing`,
  `a_cookie_or_code_from_a_names_earlier_tunnel_is_no_use_on_the_next`
- **Told where**: ARCHITECTURE.md "Private tunnels". Not in the README
- **Compensating controls**: `Clear-Site-Data` once per browser and tunnel; the audit log shows
  a name's removals and registrations (SEC-007)
- **Look again**: T08; T09 if another browser can be driven

### EXC-03 A writable web terminal is a shell as the agent's user for whoever holds the link
- **Status**: **accepted by the owner, 2026-12-03** ("accept"). Before that: proposed (T05)
- **What isn't met**: ASVS 6.x for that entry point (no account, no second factor, no lock-out
  beyond the start rate): the key in the link is the only credential
- **Why**: the feature is "share a terminal with a link"; the user turns it on per tunnel
  (`--shell --write`)
- **Which tunnels**: a terminal is a web tunnel like any other. **On a public one, the link is
  all it takes. On a private one, a visitor must first sign in and share a tag with the tunnel,
  and then still needs the link**: the key alone gets nobody in (clarified with the owner,
  2026-12-03)
- **Who is exposed, to whom**: the agent's machine and everything its user can read or run, to
  whoever holds the link (and, on a private tunnel, is also admitted to it): files, `config.json` (the agent's token), `SSH_AUTH_SOCK`, cloud
  credentials in the environment. On Linux also the agent's own environment (SEC-053)
- **Edges**: nothing starts without the key (no key, a wrong one and an empty one start no
  program); the key is in the URL's fragment, never in a query string or a log; the handshake's
  `Origin` must equal `Host`; programs started per minute and clients at once are bounded; since
  SEC-042 the program's own environment has none of the agent's tokens
- **Pinned by**: `trust` `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret`;
  e2e `web_terminal`; `agent/shell/mod.rs` `origins`
- **Told where**: README, "--write lets visitors type" ("share it like a password")
- **Compensating controls**: a private tunnel in front of it (sign-in as well as the key);
  the key is made by `secret` (190 bits: lead LR-33)
- **Look again**: T08 (the README should say a key holder has everything the agent's user has)

### EXC-04 Read-only web terminals are anonymous
- **Status**: **accepted by the owner, 2026-12-03** ("accept"). Before that: proposed (T05)
- **What isn't met**: authentication for a session that starts a program on the user's machine
- **Why**: a read-only terminal is for showing output (a log, a monitor) to anyone with the address
- **Which tunnels**: only a terminal on a **public** tunnel is anonymous. On a private tunnel
  only people who signed in and share a tag with it reach the terminal, as for any private
  tunnel, and this exception doesn't apply (clarified with the owner, 2026-12-03)
- **Who is exposed, to whom**: the program's output, and the machine's capacity for up to 60
  program starts a minute, to anyone who can reach the tunnel
- **Edges**: input is discarded; `--max-clients` (5 by default) and 60 starts a minute bound it;
  the program gets none of the agent's tokens (SEC-042); `Origin` must equal `Host`
- **Pinned by**: e2e `web_terminal`; `trust` `a_web_terminal_starts_nothing_without_its_key_and_hands_its_program_no_secret`
  (the environment a read-only terminal's program prints); `agent/shell/mod.rs` `origins`
- **Told where**: README, web terminal section
- **Compensating controls**: `--private`
- **Look again**: T08

### EXC-09 The agent reaches sockets and folders as its own user
- **Status**: **accepted by the owner, 2026-12-03** ("accept"). Before that: proposed (T05)
- **What isn't met**: file permissions and socket ownership don't carry through a tunnel: a
  visitor reads what the agent's user can read in a served folder, and talks to a Unix socket as
  the agent's user
- **Why**: the agent is one process of one user; that is what `--serve` and socket targets mean
- **Who is exposed, to whom**: what the local user chose to publish, to the tunnel's visitors
- **Edges**: nothing outside a served folder's root, and nothing hidden in it, is served (44
  paths, 13 archive selections, a symlink swapped mid-request, on Unix); sensitive roots and
  sockets (the home, `.ssh`, the Docker socket and the like) are refused unless the user passes
  `--allow-sensitive-root` or `--allow-sensitive-socket`; a server can't name a path or a socket
  (ISO-A1, ISO-R4)
- **Pinned by**: `trust` `nothing_outside_a_served_folder_or_hidden_in_it_reaches_a_visitor`,
  `a_hostile_server_reaches_only_the_targets_its_user_configured`; unit tests in `agent/serve/`
  and `agent/unix.rs`. Not on Windows (SEC-050)
- **Told where**: README, serving files and Unix sockets
- **Compensating controls**: `--private`, `--no-list`
- **Look again**: T08

### EXC-10 (continued) Trust on first use: `--local-https` certificates
- **Status**: **accepted by the owner, 2026-12-07** ("Accept", with the rest of EXC-10). Before that: proposed (T05)
- **What isn't met**: ASVS 12.3.2 on the first connection to an application that speaks TLS
  with a certificate no authority signed
- **Why**: local applications use self-made certificates
- **Who is exposed, to whom**: the tunnel's visitors, to whatever answers at the target on the
  agent's own machine or network when the user runs `add`
- **Edges**: the agent keeps the certificate's SHA-256 from its user's own `add`; a different
  certificate later is refused and reported; only the local user sets it again; the server has
  no part in it
- **Pinned by**: by reading only (`agent/local_tls.rs`); **no test drives a changed local
  certificate** (T06's test author adds one)
- **Told where**: README, `--local-https`
- **Look again**: T06 (the test), T08

### EXC-16 With `--upgrade --allow-remote`, the server can have a machine install a newer release
- **Status**: **accepted by the owner, 2026-12-03** ("accept"). Before that: proposed (T05)
- **What isn't met**: ISO-A1's "no message from the server makes the agent run anything", by
  the user's own opt-in
- **Why**: an administrator keeping a fleet of machines current
- **Who is exposed, to whom**: a machine whose user opted in, to the server: it decides when
  that machine upgrades
- **Edges**: only with the opt-in; only a release whose manifest a trusted key signed; only
  newer, for this platform, from the agent's own release source (never an address the server
  sends); at most one ask a minute. Open edge: a server can keep the agent downloading and
  rolling back (SEC-054)
- **Pinned by**: `trust` `a_server_can_ask_for_an_upgrade_only_to_a_signed_newer_release_its_user_allowed`;
  `core/upgrade.rs` `offers_say_whether_to_upgrade`. In debug builds only; that the test key is
  unreachable in a release build is by reading (`cfg!(debug_assertions)`)
- **Told where**: README, upgrades
- **Look again**: T07 (the release keys and pipeline), T08

### EXC-21 The agent-to-application leg is plain TCP unless the application speaks TLS
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T05)
- **What isn't met**: ASVS 12.3.1, 12.3.3 between the agent and its target, on another host of
  the LAN too when `--host` names one
- **Why**: local applications mostly listen in plain HTTP on loopback
- **Who is exposed, to whom**: the tunnel's traffic, to whoever can read or change packets
  between the agent and its target: nobody on loopback, the LAN with `--host`
- **Edges**: the agent dials only the target its user configured; `--local-https` is the
  alternative (EXC-10)
- **Pinned by**: `trust` `a_hostile_server_reaches_only_the_targets_its_user_configured`
- **Told where**: README, `--local-https` as the alternative
- **Look again**: T08

### EXC-18 A few client addresses can hold an agent connection's data streams
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T06). Covers SEC-055. The alternative is a share per tunnel (a design
  change with numbers of its own)
- **What isn't met**: ISO-Q2 between sibling tunnels of one agent: a flood of one tunnel can
  take every data stream of the agent's connections
- **Why**: an agent's tunnels share its few connections to the server, and each connection
  carries 224 data streams; a client address may hold 64
- **Who is exposed, to whom**: the visitors of every tunnel of one agent, to anyone who can
  hold requests open on one of its tunnels from four addresses (or one IPv6 /62) per agent
  connection: 14 addresses at the default four connections. On a public tunnel that is anyone;
  on a private one, someone admitted to it
- **Edges**: one address never holds more than 64 streams; control traffic (pings, RPCs,
  registrations) has streams of its own and gets through; other agents are not affected; the
  flood ends when the requests do (the application's or the server's timeouts)
- **Pinned by**: `trust` `an_agents_control_traffic_gets_through_when_its_data_streams_are_all_held`
  (64, 64, 64, 32 and 224 in all). `a_flooded_tunnel_leaves_its_sibling_on_the_same_agent_its_share`
  stays ignored as the record of the cost. Archive downloads have the same shape since SEC-052
  (three addresses hold one tunnel's six)
- **Told where**: README, "Connections to the server" and the `agent_busy` error (224 and 64).
  **Not said**: that a sibling tunnel on the same agent is shut out
- **Compensating controls**: more agent connections (up to 8); a private tunnel; a separate
  machine for a tunnel that must stay up
- **Look again**: T08 (the README sentence; a share per tunnel on the roadmap)

### EXC-22 Each agent connection may make the server hold about 184 MiB
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T06); measured and corrected in T08 (SEC-082), measured again in T09:
  on macOS the documented figure held in every case that could be measured (download only
  123 to 130 MiB alone and 176 MiB once inside a full suite run; upload only 77 to 90 MiB).
  **Not verified on Linux** (lead LR-59)
- **What isn't met**: ISO-Q3 for memory: what one member can make the server hold is bounded
  only by a large product; and per member for ports, names and new certificates (SEC-080)
- **Why**: large receive windows are most of an agent connection's throughput
- **Who is exposed, to whom**: the server and every tenant on it, to a member with machines of
  their own. Per agent connection: 128 MiB of receive window, plus about 256 KiB for each of
  224 streams whose visitor reads slowly: **about 184 MiB** as documented since T08 (it was
  295 to 342 MiB measured before SEC-082's fix, against a documented 128). 736 MiB per machine
  at the default four connections, times `max_agents_per_user` machines (25 by default):
  **about 18 GiB for one member**, if every buffer fills. By the reviewer's reading the true
  bound per connection is 200 to 215 MiB (an agent that never reads uploads; chunks that pin
  their read buffer), which would make it about 21 GiB
- **Edges**: the memory is held only while the agent's application sends and the visitors
  don't read; the per-machine and per-member counts are configuration
  (`agents.max_connections`, `max_agents_per_user`); one machine holds at most its share of
  ports, tunnels and certificate orders
- **Pinned by**: `trust` `one_agent_connection_makes_the_server_hold_no_more_than_its_receive_window`
  (asserts at most the documented 184 MiB more for 225 visitors that read nothing),
  `uploads_nobody_reads_hold_no_more_than_the_documented_bound` (a measurement, run alone),
  `one_machine_holds_at_most_its_share_of_ports_and_tunnels`,
  `one_machine_orders_at_most_its_share_of_new_certificates`;
  `one_member_cannot_take_every_public_port_with_several_machines` stays ignored as the record
  of SEC-080
- **Told where**: README, both example configurations and ARCHITECTURE.md give the bound per
  connection since T08. **Not said**: the product per member
- **Compensating controls**: lower `max_agents_per_user` and `agents.max_connections`; a memory
  limit on the server's container
- **Look again**: when the figure is measured on Linux; when the owner decides a limit per
  member (SEC-080)

### EXC-07 With per-name certificates, every tunnel's hostname is public
- **Status**: **accepted by the owner, 2026-12-03** ("Accept"). Before that: proposed (T07)
- **What isn't met**: ISO-C6 for names: a tunnel's hostname, private ones too, is published in
  certificate transparency logs when the server orders one certificate per name
- **Why**: that is how publicly trusted certificates work; a wildcard needs DNS-01
- **Who is exposed, to whom**: every tunnel's name, to anyone who reads the logs (and so the
  names of public tunnels to anyone looking for targets)
- **Edges**: only the hostname is published, never the target, owner or tags; a wildcard
  certificate or the server's own authority publishes no per-tunnel name
- **Pinned by**: nothing a test can show (the logs are the certificate authority's)
- **Told where**: README, "Names in public logs" (added in T07)
- **Compensating controls**: a wildcard certificate (DNS-01) or a private authority; `--private`
- **Look again**: T08

### EXC-19 Plain HTTP to this machine for providers and webhooks; a test release key in debug builds
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T07), corrected: the candidate said "for tests", but release builds
  allow plain HTTP to this machine too. Covers SEC-078
- **What isn't met**: ASVS 12.2.1 and an allow-list of outbound destinations (13.2.x) for an
  administrator's webhooks and providers: `http://` to `127.0.0.1`, `localhost` and `[::1]` at
  any port and path, and `https://` to any address, private ranges included
- **Why**: a receiver or a provider on the server's own machine, and tests
- **Who is exposed, to whom**: services bound to the server's loopback or reachable from it,
  to an administrator or someone holding an administrator's session: a signed JSON POST to a
  path they choose, and the status of the answer
- **Edges**: plain HTTP goes nowhere but this machine named plainly (private ranges, the
  metadata address, `127.0.0.2`, numeric and mapped forms, `localhost.example.com` and userinfo
  tricks are refused before connecting); redirects are not followed; answers are bounded;
  silent peers are given up on; a failed delivery reads the same whether the port was open or
  closed (SEC-072; a time-out still reads differently). `MAGICPIPES_TEST_RELEASE_KEY` is read
  only in debug builds (by reading; no release build was made to show it)
- **Pinned by**: `oidc.rs` `plain_http_goes_only_to_this_machine_named_plainly`,
  `outbound_requests_do_not_follow_redirects`, `an_answer_is_read_up_to_its_limit_and_no_further`,
  `a_peer_that_never_answers_is_given_up_on`; `control/notify.rs`
  `a_webhook_reaches_any_port_and_path_on_this_machine` (what the exception costs),
  `a_failed_webhook_does_not_tell_an_open_port_from_a_closed_one`
- **Told where**: README, "Webhooks" ("HTTP to this machine"). It doesn't say an administrator
  can reach any local port with it
- **Compensating controls**: only administrators set webhooks and providers; every change is
  in the audit log
- **Look again**: T08 (a setting that turns plain HTTP to this machine off)

### EXC-26 Shared limits that enough client addresses can fill
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T07), extended in T09. A register of the edges that fixes left, each
  small and each stated where the limit is documented. Since T09 it includes what is left of
  SEC-064, SEC-077 and SEC-083 (the listeners' places), now that one network can't hold them.
  It does **not** cover SEC-091 (raw ports share one pool, with no share per client at all),
  which is Medium and open
- **What isn't met**: ISO-Q4 and ISO-Q1 in full: a bounded table or allowance shared by
  everyone can be used up by an attacker with enough distinct client addresses
- **Why**: without accounts, a client is its address; a bounded table has to drop someone
- **Who is exposed, to whom, and the number of addresses it takes**:
  - Device logins (SEC-023): with about 1,000 networks (IPv6 /48s, so a /38) each holding one
    waiting login, newcomers push out an arbitrary one. The person starts `magicpipes login`
    again
  - The sign-in limiter (SEC-067): with the client table kept full of blocked clients (about
    100,000 failed tries every 5 minutes) and the attacker spending each blocked bucket's one
    attempt as it opens, a client that never failed in a targeted bucket gets in about one try
    in sixty. API tokens, sessions already open and other buckets are not affected
  - Sign-in links (SEC-068): someone who knows more than 100 verified addresses and has 40
    client addresses uses up the links' share and reserve for an hour. Invitations,
    confirmations and alerts keep their own 200
  - Archive downloads (SEC-052): three client addresses hold one tunnel's six downloads, four
    the agent's eight
  - The DNS responder (SEC-065): forged queries for a name that has a live challenge use the
    whole rate
  - The listeners (SEC-077, SEC-083): as many separate networks as there are places, each
    within its share of 64 (an IPv4 address or an IPv6 /48 is one network): 157 for the
    tunnels' 10,000 places, 16 for the management host's 1,024, where it also takes a new
    connection per place every 2 s. Newcomers are then dropped after their handshake
- **Edges**: every table and allowance is bounded and fails closed; the attacker's own entries
  stay blocked; none of these reads or changes anything
- **Pinned by**: `control/device.rs` `a_thousand_networks_holding_one_login_each_can_push_out_anyones`,
  `a_waiting_login_outlasts_clients_with_many_addresses`; `mgmt/mod.rs`
  `fresh_networks_in_a_blocked_bucket_share_one_attempt`,
  `a_client_that_never_failed_is_not_locked_out_by_its_overflow_bucket`
  (`an_attempt_spent_as_it_opens_does_not_keep_an_innocent_client_out` stays ignored as the
  record of SEC-067's cost); `control/email.rs`
  `an_account_with_no_link_this_hour_gets_one_after_thirty_addresses_used_the_share`,
  `a_few_addresses_cannot_use_up_the_servers_mail`; `trust`
  `one_visitor_cannot_hold_every_archive_download_of_an_agent`; `certs/dns.rs`
  `each_source_has_a_share_and_challenges_keep_a_reserve`; `listen.rs`
  `four_networks_within_their_shares_still_hold_every_tunnel_place` (what the exception
  costs on the tunnels' side), `one_network_cannot_hold_every_tunnel_place_with_requests_that_never_finish`
  (its edge: one network can't)
- **Told where**: ARCHITECTURE.md "Bounded resources" and the README's limits, in part
- **Compensating controls**: a reverse proxy or firewall that limits connections per network
  in front of the server; single sign-on (no password limiter involved)
- **Look again**: T08

### EXC-02 The server ends TLS, so its operator can read tunnel traffic
- **Status**: **accepted by the owner, 2026-12-03** ("Accept"). Before that: proposed (T08). The candidate's text was too narrow ("nothing is end to end
  except SSH through the gateway"); corrected from the reviewer's reading
- **What isn't met**: parity row "The operator cannot read traffic"; NIST SP 800-207 tenet 2
  only up to the server
- **Why**: the server routes by hostname, signs people in to private tunnels, adds the
  identity headers and renders terminals and desktops in the browser, all of which need the
  clear text
- **Who is exposed, to whom**: every tunnel's visitors and applications, to whoever runs the
  server (Z5, T8) or takes it over: requests and answers of HTTP tunnels, browser terminal
  and desktop sessions, a writable terminal's key
- **Edges**: what stays end to end: `ssh -J` through the gateway, native SSH and RDP clients
  through `magicpipes connect`, and any port tunnel whose own protocol is encrypted. The
  server never chooses a target on the agent's machine (ISO-A1, ISO-R4)
- **Pinned by**: nothing a test can show (a property of the design)
- **Told where**: ARCHITECTURE.md "Security model"; README (browser sessions, the SSH CA); the
  CLI on `--write`
- **Compensating controls**: run your own server (the product is self-hosted); end-to-end
  protocols through port tunnels and `connect`. A TLS-passthrough tunnel kind would match
  ngrok's agent-side TLS: a roadmap proposal (ledger 9v)
- **Look again**: when a passthrough kind is considered

### EXC-15 No device posture
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T08)
- **What isn't met**: parity row "Device posture"; NIST SP 800-207 tenets 4 (in part) and 5;
  ASVS 8.2.4, 8.4.2 (Level 3)
- **Why**: a posture check needs a client program on every visitor's device; MagicPipes
  admits browsers and standard SSH and RDP clients as they are
- **Who is exposed, to whom**: private tunnels, to a signed-in person's unmanaged or
  compromised device
- **Edges**: access is still identity and tags on every request, plus a network allow-list on
  ports; nothing is admitted because of a device
- **Pinned by**: none (an absent feature)
- **Told where**: ARCHITECTURE.md "Known limitations" (added in T09). **Not in the README**,
  where an administrator would look
- **Compensating controls**: posture at the identity provider (conditional access there); a
  network allow-list. ngrok has none either; Zscaler and Cloudflare do
- **Look again**: with the roadmap

### EXC-23 Credentials are as wide as their user
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T08)
- **What isn't met**: parity row "Credentials scoped to one application"; least privilege for
  credentials
- **Why**: one identity, one set of tags: every credential stands for its user
- **Who is exposed, to whom**: everything a user may reach or manage, to whoever obtains one
  of their credentials: an API token carries the whole role, a connect pass every tunnel the
  user may reach, an SSH key every SSH tunnel. An API token can also add an SSH key, enroll a
  machine and make another token, so stealing one can outlast its revocation (lead LR-02)
- **Edges**: no credential reaches more than its user (ISO-I7); revoking the user, or the
  credential, ends its sessions at once (ISO-I6); an administrator's token connects to
  nothing by role (ISO-I8)
- **Pinned by**: T01's route matrix and T04's `each_entry_point_reaches_only_its_own_kinds`
  for the edges. Not pinned: that a token can mint lasting credentials (a test would record
  the cost)
- **Told where**: README describes tokens' scope only by implication
- **Compensating controls**: short token lifetimes; service agents with their own tags for
  automation. Proposal: tokens that can't mint lasting credentials (ledger 9v)
- **Look again**: with that proposal

### EXC-24 ASVS Level 2 requirements not met, with no attack traced
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T08), compiled from every turn's review against the 5.0.0 text
- **What isn't met**: ASVS 5.0.0 at Level 2: 3.4.1 (HSTS without `includeSubDomains`), 3.4.7
  (no CSP reporting), 3.4.8 (no COOP on the callback page), 6.1.2 and 6.2.11, 6.2.4 and
  6.2.12 (no check against common or breached passwords), 6.3.3 (with EXC-05 and EXC-20),
  7.1.2, 7.3.1 (no inactivity timeout for sessions and tunnel cookies), 11.1.1 to 11.1.4 and
  11.2.2 (no key inventory, rotation procedure or algorithm agility), 11.4.4, 12.1.4 (no OCSP
  stapling), 12.1.5 (no ECH), 12.3.5 and 13.2.1 (agents authenticate with a long-lived bearer
  token, not mutual TLS), 13.3.1 (secrets in files, no vault), 14.1.1, 14.1.2 and 14.2.4 (no
  data classification), 15.1.1 (no remediation time frames), 15.1.2 (no SBOM), 16.1.1 and
  16.2.3 (no inventory of log events), 16.4.3 (the audit log is in the server's own database)
- **Why**: a self-hosted single binary: several of these ask for an organization's process
  or infrastructure (a vault, a log system, a key policy) that the operator has, not the
  product
- **Who is exposed, to whom**: no attack was traced for any of them in eight turns
- **Edges**: **not in this exception**, because they have findings or exceptions of their
  own: 2.4.1 and 15.2.2 (the resource findings), 3.5.x (SEC-013, fixed in T09), 7.2.1, 12.3.1 and 12.3.3
  (EXC-21, EXC-12), 13.2.4 and 13.2.5 (SEC-049, SEC-078), 16.4.2 (SEC-066)
- **Pinned by**: none (absent features)
- **Told where**: `SECURITY.md` at the repository's root (since 2026-12-03) says which level
  the product was checked against and points here
- **Compensating controls**: the operator's own vault, log shipping and password policy at
  the identity provider (single sign-on avoids the password requirements)
- **Look again**: each release; 15.1.1 closes with `SECURITY.md`, 15.1.2 with SEC-075

### EXC-11 On Windows, other local users are not kept out
- **Status**: **accepted by the owner, 2026-12-07** ("Accept"). Before that: proposed (T08) with the text below, which is worse than what the documents say
  today. **Nothing on Windows was tested in this audit**; SEC-050 and the Windows half of
  SEC-051 stay open (Medium, deferred: no Windows machine). The owner may prefer to fix them
  (ledger 9e)
- **What isn't met**: ISO-A-series for Windows; ASVS 5.3.2, 13.2.2 on Windows
- **Why**: the Unix protections (a socket in a 0700 directory, `O_NOFOLLOW` on every path
  component, peer credentials) have no direct Windows equivalent in the code today
- **Who is exposed, to whom**: the agent's user on a Windows machine, to another local user of
  that machine: the agent's pipe uses the default ACL and the first-instance flag, so a user
  who creates the pipe first can receive the CLI's requests and answer them (SEC-051); state
  files rely on the profile's default ACL; static folder serving refuses a link only in the
  last path component, so a folder another local user can write to can be made to serve
  files outside it (SEC-050; that part fixed on a Windows 11 machine on 2026-12-23, outside the audit: reproduced there first, then fixed and tested by the fix's author; not yet reviewed by the auditor, and not pushed)
- **Edges**: nothing remote; a machine with one user, or only trusted ones, is not exposed
- **Pinned by**: none in the audit (no Windows machine; the release smoke test was the only Windows run). Since 2026-12-23, for served folders: the Windows unit tests in `agent/serve/` (SEC-050); for the pipe's list and the state folder's: `platform` `pipes_and_private_folders_are_for_this_account_alone`
- **Since the acceptance** (2026-12-23, on a Windows 11 machine, by one account, not reviewed by the auditor): the pipe is made for the agent's account, the system and administrators only; the state folder likewise, with what it holds; a command checks who made the pipe before it sends anything (SEC-051). What is left of this exception is that none of it was tried against a second local account, and that the server's `data_dir` on Windows still relies on the folder it is in
- **Told where**: the README, under "Get the binaries" (added 2026-12-03 on the owner's decision:
  run the agent on Windows only where every local user is trusted, and what another local user
  can do); ARCHITECTURE.md (the pipe and ACL parts)
- **Compensating controls**: run the agent on Windows only on a machine with no other local
  users you don't trust
- **Look again**: when SEC-050 and SEC-051 are tested on the Windows machine

## Told where: what the T09 review found

The last review read every entry's "Told where" against the README, ARCHITECTURE.md and the CLI
text as they are after T09. Some entries above say "not in the README" for things fixers have
since added (EXC-08's reflection, EXC-17, EXC-25, the symlink half of EXC-11): those notes are
out of date and the person is told. Where the person taking the risk is **still not told**, or
only in a document they don't read: EXC-06 (only `docs/USERS.md`; refused registrations leave
no audit row), EXC-11 (the pipe's ACL is in ARCHITECTURE.md only), EXC-15 (ARCHITECTURE.md
only), EXC-24 (nowhere: no `SECURITY.md` yet), and parts of EXC-01 (members see a public
tunnel's owner's email), EXC-05 (the admin token takes no second factor), EXC-18 (a sibling
tunnel on the same machine can be shut out), EXC-19 (a webhook reaches any port on the server's
machine), EXC-20 (administrators can't require codes), EXC-21 (plain HTTP to a LAN `--host`),
EXC-22 (the total per member) and EXC-23 (how wide a token is). The ledger's "For the owner"
9aa lists them. All 62 tests named under "Pinned by" exist; the ignored ones are the Chrome
tests and four records of what an exception costs (SEC-014, SEC-055, SEC-080, SEC-067).
