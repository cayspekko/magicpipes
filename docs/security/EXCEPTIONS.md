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
| EXC-01 | Public tunnels are anonymous: anyone with the address gets in, subject only to an allow-list on ports | T01 | proposed (T01), below |
| EXC-02 | The server ends TLS, so its operator can read tunnel traffic, a writable terminal's key included. Nothing is end to end except SSH through the gateway | T08 | candidate |
| EXC-03 | A writable web terminal (`--shell --write`) is a shell as the agent's user for whoever holds the link | T05 | candidate |
| EXC-04 | Read-only web terminals are anonymous: anyone with the link holds a session and can start up to 60 programs a minute | T05 | candidate |
| EXC-05 | The admin token always works, takes no second factor and has no control in the UI | T03 | proposed (T03), below |
| EXC-06 | That a private tunnel exists is visible: a sign-in redirect where an unknown name gets 404, and "no access" against "not found" once signed in | T01 | proposed (T01), below |
| EXC-07 | With per-name ACME certificates, every tunnel hostname is in public certificate logs | T07 | candidate |
| EXC-08 | A UDP allow-list is not authentication: a source address can be forged | T04 | candidate |
| EXC-09 | The agent reaches sockets and folders as its own user; file permissions don't carry through. `--allow-sensitive-socket` and `--allow-sensitive-root` lift the refusals | T05 | candidate |
| EXC-10 | Trust on first use: `--local-https` certificates, RDP certificates, SSH host keys for the browser terminal | T04, T05 | candidate |
| EXC-11 | Windows: the IPC pipe's default ACL, state files under the profile's ACL, only the last path component protected against symlinks | T05 | candidate |
| EXC-12 | Browser RDP and VNC sessions are readable by the server; VNC also through `magicpipes connect`, since most VNC servers don't encrypt | T04 | candidate |
| EXC-13 | Tunnels and the management host share a registrable domain, so browsers treat them as one site, unless the base domain is on the Public Suffix List. `public.allow_cookie_domain` removes one of the mitigations | T02 | proposed (T02), below |
| EXC-14 | Removal at the identity provider lags: up to `sso_recheck_secs` with a refresh token, up to `session_max_age_secs` without. No SCIM, no back-channel logout. API tokens and machines outlive it until the account is disabled | T03 | proposed (T03), below |
| EXC-15 | No device posture: access is who you are and your tags, plus the network for ports | T08 | candidate |
| EXC-16 | Where a machine's user opted in (`--upgrade --allow-remote`), the server can have it install a genuine newer release | T05 | candidate |
| EXC-17 | Visitors of one tunnel share pooled connections to its application, so an application must not tie identity to a connection | T02 | proposed (T02), below |
| EXC-18 | Four client addresses can hold one agent connection's 224 data streams, and 14 all four connections' | T06 | candidate |
| EXC-19 | Plain HTTP to this machine is allowed for providers and webhooks, and debug builds trust `MAGICPIPES_TEST_RELEASE_KEY`, both for tests | T07 | candidate |
| EXC-20 | A second factor is each person's choice; an administrator can't require it | T03 | proposed (T03), below |
| EXC-21 | The agent-to-application leg is plain TCP unless the application speaks TLS (`--local-https`), including to another host on the LAN with `--host` | T05 | candidate |
| EXC-22 | Each agent connection may buffer up to 128 MiB on the server, 512 MiB at the default four | T06 | candidate |
| EXC-24 | ASVS Level 2 requirements the product doesn't meet and no attack was traced for: no breached or common password check (6.2.4, 6.2.12), no inactivity timeout for sessions and tunnel cookies (7.3.1), unlimited concurrent sessions (7.1.2), no written key-management policy and no versioned algorithms (11.1, 11.2.2), no OCSP stapling or ECH (12.1.4, 12.1.5), no CSP reporting or COOP on the callback page (3.4.7, 3.4.8) (T02 and T03 reviews; lead LR-14) | T08 | candidate |
| EXC-23 | Credentials are as wide as their user: an API token carries the whole role, a connect pass every tunnel its user may reach, an SSH key every SSH tunnel; none narrows to one tunnel or to read-only, and an API token can add an SSH key, a machine or another token (lead L02, T01) | T08 | candidate |

## Proposed and decided

### EXC-01 Public tunnels are anonymous
- **Status**: proposed (T01)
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
- **Status**: proposed (T01)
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
- **Status**: proposed (T02). **Not ready to sign as it stands**: two High findings sit at its
  edge (SEC-012, SEC-013) and need the owner's decisions first
- **What isn't met**: ISO-B4 (SEC-014), and, until decided, ISO-B3 (SEC-013); ASVS 3.5.4 only in
  a weakened form
- **Why**: tunnels are subdomains of one base domain, which is what lets one wildcard record and
  one wildcard certificate serve them. Browsers separate sites by registrable domain
- **Who is exposed, to whom**: every visitor of any tunnel (Z0, Z1), and the applications behind
  tunnels, to any page under the base domain (T3; T2 with a public tunnel of her own). Shown in
  Chrome by `browser_keeps_tunnels_apart`: a script on one tunnel sets cookies that reach every
  sibling and the management host; 300 of them push out the management session and the tunnel
  cookies (sign in again; no access gained); `SameSite` cookies separate nothing between tunnels
- **Edges**: a script on one tunnel cannot read a response from another tunnel or the management
  host (ISO-B1), cannot change anything on the management host (ISO-B2: CSRF tokens, `__Host-`
  cookies, `Sec-Fetch-Site`), cannot read or replace MagicPipes' own cookies; `Set-Cookie` headers
  from applications never name a shared domain or a domain with another hostname below it
  (SEC-017); 120 KB of cookies does not lock a visitor out of the management host. **Not inside
  this exception**: acting on a sibling tunnel as its visitor (SEC-013) and a name's next holder
  inheriting the origin (SEC-012). `public.allow_cookie_domain = true` gives up the `Set-Cookie`
  edges, and the README's line for the option doesn't yet say it also skips SEC-017's check
- **Pinned by**: `trust` `browser_keeps_tunnels_apart` (B1 and B2 lines; ignored while SEC-013
  and SEC-014 show in it; T03 splits it), `our_cookies_never_reach_an_application_and_its_cookies_stay_on_its_host`,
  `an_applications_cookie_never_reaches_a_hostname_below_its_own`
- **Told where**: README "Choosing the names" and "What an application behind a tunnel still does
  itself" (added in T02), the `[public] allow_cookie_domain` row; ARCHITECTURE.md "Cookies don't
  cross tunnels"
- **Compensating controls**: a base domain on the Public Suffix List separates tunnels from each
  other and from the management host; a management host on another registrable domain keeps it
  out of reach of tossed cookies and eviction
- **Look again**: when the owner decides SEC-012 and SEC-013; T08

### EXC-17 Visitors of one tunnel share pooled connections to its application
- **Status**: proposed (T02)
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
- **Status**: proposed (T03)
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
- **Status**: proposed (T03). SEC-030 (removing the provider *here* leaves its sessions) is not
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
- **Status**: proposed (T03)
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
