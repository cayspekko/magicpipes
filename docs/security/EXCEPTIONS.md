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
| EXC-05 | The admin token always works, takes no second factor and has no control in the UI | T03 | candidate |
| EXC-06 | That a private tunnel exists is visible: a sign-in redirect where an unknown name gets 404, and "no access" against "not found" once signed in | T01 | proposed (T01), below |
| EXC-07 | With per-name ACME certificates, every tunnel hostname is in public certificate logs | T07 | candidate |
| EXC-08 | A UDP allow-list is not authentication: a source address can be forged | T04 | candidate |
| EXC-09 | The agent reaches sockets and folders as its own user; file permissions don't carry through. `--allow-sensitive-socket` and `--allow-sensitive-root` lift the refusals | T05 | candidate |
| EXC-10 | Trust on first use: `--local-https` certificates, RDP certificates, SSH host keys for the browser terminal | T04, T05 | candidate |
| EXC-11 | Windows: the IPC pipe's default ACL, state files under the profile's ACL, only the last path component protected against symlinks | T05 | candidate |
| EXC-12 | Browser RDP and VNC sessions are readable by the server; VNC also through `magicpipes connect`, since most VNC servers don't encrypt | T04 | candidate |
| EXC-13 | Tunnels and the management host share a registrable domain, so browsers treat them as one site, unless the base domain is on the Public Suffix List. `public.allow_cookie_domain` removes one of the mitigations | T02 | candidate |
| EXC-14 | Removal at the identity provider lags: up to `sso_recheck_secs` with a refresh token, up to `session_max_age_secs` without. No SCIM, no back-channel logout. API tokens and machines outlive it until the account is disabled | T03 | candidate |
| EXC-15 | No device posture: access is who you are and your tags, plus the network for ports | T08 | candidate |
| EXC-16 | Where a machine's user opted in (`--upgrade --allow-remote`), the server can have it install a genuine newer release | T05 | candidate |
| EXC-17 | Visitors of one tunnel share pooled connections to its application, so an application must not tie identity to a connection | T02 | candidate |
| EXC-18 | Four client addresses can hold one agent connection's 224 data streams, and 14 all four connections' | T06 | candidate |
| EXC-19 | Plain HTTP to this machine is allowed for providers and webhooks, and debug builds trust `MAGICPIPES_TEST_RELEASE_KEY`, both for tests | T07 | candidate |
| EXC-20 | A second factor is each person's choice; an administrator can't require it | T03 | candidate |
| EXC-21 | The agent-to-application leg is plain TCP unless the application speaks TLS (`--local-https`), including to another host on the LAN with `--host` | T05 | candidate |
| EXC-22 | Each agent connection may buffer up to 128 MiB on the server, 512 MiB at the default four | T06 | candidate |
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
