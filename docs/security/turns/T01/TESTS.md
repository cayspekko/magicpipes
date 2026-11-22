# T01 trust tests

Workstream W1, authorization and tenancy. Written by the trust test author on
`claude/magicpipes-security-audit-d49c74` from base `2c5803b` (with `544f253` on top). No product
code changed: only tests, the harness under `crates/magicpipes-cli/tests/`, and one
`#[cfg(test)]` test in `crates/magicpipes-server/src/mgmt/mod.rs`.

Run them:

```bash
cargo test --locked -p magicpipes-cli --test trust                      # the passing ones
cargo test --locked -p magicpipes-cli --test trust -- --ignored         # the five candidates
cargo test --locked -p magicpipes-server --bin magicpipesd every_route_has_a_row_in_the_matrix
```

## Added

All in `crates/magicpipes-cli/tests/trust.rs` unless the Where column says otherwise.

| Test | Where | Covers | Result |
|---|---|---|---|
| `every_route_has_a_row_in_the_matrix` | `crates/magicpipes-server/src/mgmt/mod.rs` (`#[cfg(test)]`) | ISO-C4: the matrix is complete (reads `router()`'s source; a route without a row, or a row without a route, fails) | passes |
| `every_route_answers_each_principal_as_the_matrix_says` | trust.rs, rows in `tests/common/routes.rs` | ISO-C4, ISO-I7, I8 (`/auth/tunnel` row): 151 routes x 15 principals (Eve, Alice, Mallory, Root, admin token, Alice's and Mallory's API tokens, three agent tokens, a connect pass, a tunnel cookie, a disabled member's session and API token, an expired API token), 2,000+ requests; app counted untouched | passes |
| `a_refusal_about_another_members_object_reads_as_not_found` | trust.rs | ISO-C4, P3, P4: 25 API and 17 page requests by Mallory about Alice's and `svc-1`'s tunnel, machine, account, API token, SSH key, hostname, compared byte for byte (ids aside) with a nonexistent id; nothing changed afterwards; controls | passes |
| `an_agent_reaches_only_its_own_tunnels_through_every_rpc` | trust.rs | ISO-C1, S5, P3, P4: `hostile-agent` with Mallory's token: Register by id, Check, CertStatus, Unregister against Alice's HTTP, custom-hostname and `svc-1`'s tunnels answer as for a missing id; custom hostname refused; no data stream reaches her; controls by Alice's machine | passes |
| `a_taken_port_is_refused_without_naming_whose_it_is` | trust.rs | ISO-C1, ISO-C6, S2 | **fails: candidate T01-1** |
| `a_tunnels_tags_come_only_from_what_its_publisher_holds` | trust.rs | ISO-C2, S5, P3, P4: other members' and `svc-1`'s group tags refused, unknown tags refused, personal tags allowed (documented), a tag taken from Alice can't go back on by name, by id or on a new tunnel, a reconnect's tags are ignored | passes |
| `a_machines_token_cannot_turn_a_private_tunnel_public` | trust.rs | ISO-C1, S5 | **fails: candidate T01-2** |
| `a_connection_joins_only_its_own_agents_runs` | trust.rs | ISO-C5, S5, P2, P7: Mallory's machine and Alice's second machine sending Alice's instance as `x-magicpipes-instance` or `x-magicpipes-replaces` neither join nor displace her run and get none of 32 requests; Mallory can't turn replicas on; the instance id appears in no API, page or metric; a new run on Alice's own token replaces hers visibly | passes |
| `with_replicas_on_another_run_serves_beside_and_shows_in_the_run_count` | trust.rs | ISO-C5, S5, P7: pins the opt-in's edge (see Leads settled) | passes |
| `members_cannot_give_themselves_what_only_administrators_give` | trust.rs | ISO-C3, P4: 16 API bodies and 16 page forms (with Mallory's CSRF token, extra fields, picker `create=`) for role, status, tags, machine tags, enrollments for others or with tags, tags, rules, hostnames, users, invitations, password resets; extra fields on her own token are ignored; state checked after; control by an administrator | passes |
| `nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels` | trust.rs | ISO-C6, S2, L03, L04, EXC-01: 19 pages and 19 API paths (with `/metrics`, audit, history, health, the tunnel and machine pages) read as Mallory, with Mallory's connect pass and as Eve, searched for private names, hostnames, ids, machine names and ids, personal tag, every target and the check path; checks report only a status line; controls | passes |
| `an_administrator_reaches_no_private_tunnel_by_his_role` | trust.rs | ISO-I8, S7: Root's session and pass reach neither a private HTTP nor a private TCP tunnel, the app sees nothing; three ways in (a tag to himself, a tag's access back on, a password reset of Alice) each work and each is in the audit log with actor and detail | passes |
| `an_invitations_tags_are_in_the_audit_log` | trust.rs | ISO-I8, S7 | **fails: candidate T01-3** |
| `a_member_cannot_publish_names_that_pass_for_the_product` | trust.rs | S2, ISO-C1 | **fails: candidate T01-4** |
| `each_credential_does_only_its_own_job` | trust.rs | ISO-I7: enrollment token once; agent gateway refuses admin token, API token, connect pass, session cookie; an API token follows a demotion and ends with a disabled account; a management session opens no private tunnel | passes |
| `the_management_session_never_reaches_an_application` | trust.rs | ISO-I7, ISO-I5 | **fails: candidate T01-5** |
| `a_signed_in_member_learns_only_that_a_private_name_exists` | trust.rs | L01, EXC-06: 403 against 404 at `/auth/tunnel` for a tunnel name and a custom hostname, identical pages (host aside) naming nothing of the tunnel; public, TCP and unknown names 404; signed-out view; control | passes |
| `a_public_tunnel_admits_anyone_and_an_allow_list_still_applies` | trust.rs | EXC-01 edges: Eve reaches a public tunnel, the API lists nothing to her; a public port's allow-list cuts off a client outside it; control | passes |

## Candidates

### T01-1 A taken public port's refusal names the other member's tunnel

- **Expected**: Mallory's machine asking for a public TCP port that Alice's tunnel holds is refused
  without learning anything about Alice's tunnel (ISO-C6: a tunnel's name is shown only to those
  who may discover or manage it; a port tunnel isn't discoverable by its name otherwise).
- **What happened**: `Error(ErrorBody { code: "port_unavailable", message: "tcp port 29059 is used by tunnel 'alices-secret-db'" })`.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust a_taken_port_is_refused_without_naming_whose_it_is -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/registry.rs:338` (`claim_port` puts `t.row.name` in the message).
- **Attacker and what they need**: T2 Mallory or T4, any agent token. Walking the port range with
  `--remote-port` yields the name of every public port tunnel, with its port. Names often say what
  is behind them (`alices-secret-db`). Low to Medium ("other tenants' names disclosed").

### T01-2 An agent token turns its machine's private tunnel public

- **Expected** (ISO-C1, "it can't reopen as public what the server holds private"; S5, a stolen
  token must not widen who gets in): re-registering an existing private tunnel with
  `visibility: public` is refused.
- **What happened**: a second run with Alice's agent token (from `laptop-a/config.json`) sent
  `Register { id: <wiki>, visibility: Some(Public) }` and got `Tunnel(... visibility: Some(Public), ...)`.
  While the thief's run held the machine, `wiki.t.test` was public: whatever the thief serves there
  goes to anyone, under a hostname Alice's colleagues trust. When Alice's real agent came back it
  found its private tunnel public and withdrew it (`docs/USERS.md` "It still checks that a private
  tunnel came back private"), so the tunnel was then deleted (404 `tunnel_not_found`): her app was
  never exposed, but her tunnel was gone.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust a_machines_token_cannot_turn_a_private_tunnel_public -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/registry.rs:82` and `:196`: for an
  existing tunnel, an explicit `visibility` replaces the stored one, checked only against the
  enrollment's `allow_public` and `members_can_publish`.
- **Attacker and what they need**: T4, a copy of a machine's agent token whose enrollment allows
  public tunnels (members' default). Note for the auditor: the real CLI uses the same path when its
  user runs `magicpipes add <port> --name wiki --public` over a private tunnel, so a fix is a design
  decision (for example: only the owner's session or the API may make a private tunnel public), or
  this becomes an exception. Since the token already lets its holder replace the machine's run and
  answer signed-in visitors on that hostname, the added harm is reaching anonymous visitors and
  the deletion that follows. Medium.

### T01-3 The audit log doesn't say which tags an invitation gave

- **Expected** (ISO-I8: every step by which an administrator could give access is in the audit
  log): an invitation carrying tags records them, as `user.tags` does for a direct assignment.
- **What happened**: Root invited `root+2@example.com` with `team:a`; the new account opened Alice's
  `wiki`. The log has `invitation.create` with detail `root+2@example.com member` and
  `invitation.accept` with detail `password`; nothing names `team:a`, and no `user.tags` entry for
  the new account exists.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust an_invitations_tags_are_in_the_audit_log -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/control/email.rs:271` (detail is email and role
  only); the tags are applied in `crates/magicpipes-server/src/store/email.rs:182`
  (`accept_invitation`) without an audit entry.
- **Attacker and what they need**: T8 Root, or any administrator, giving an account (their own
  second address) access tags with no trace of which. Low to Medium (an audit gap, not access).

### T01-4 Members can publish `login.`, `auth.`, `sso.` and similar names

- **Expected** (S2: Mallory must not take "names that pass for the product (`login`, `auth`, the
  management label, lookalikes)"): such names are refused like `admin` or `manage`.
- **What happened**: Mallory's machine registered public tunnels `login`, `auth`, `signin`,
  `sign-in`, `sso`, `account`, `accounts`, `id` and `oauth` under the base domain; the reserved
  `admin`, `manage`, `magicpipes`, `localhost` (control) were refused.
- **Command**: `cargo test --locked -p magicpipes-cli --test trust a_member_cannot_publish_names_that_pass_for_the_product -- --ignored`
- **Likely cause**: `crates/magicpipes-core/src/names.rs:8` (`RESERVED` lacks sign-in words).
  The management host's own label is reserved only when it equals a tunnel's hostname
  (`registry.rs`, `hostname == management.hostname`); the test server's management host is
  `localhost`, so a lookalike of a management label under the base domain was not tried.
- **Attacker and what they need**: T2 Mallory, a member whose machine may publish (the default).
  A page at `login.<base>` with the product's look harvests passwords of colleagues (the
  management host and tunnels share a site, EXC-13). Medium. A reserved list can't cover every
  lookalike; the owner may prefer an administrator-approved list or a visible warning.

### T01-5 The management session cookie is passed on to tunnel applications

- **Expected** (ISO-I7 "Management session: never sent to or accepted by a tunnel"; ISO-I5
  "MagicPipes' cookies never reach an application"): a `__Host-mp_session` cookie arriving at a
  tunnel host is removed before the request goes to the app, as `__Host-mp_tunnel` is.
- **What happened**: a request to Alice's public `site` and to her private `wiki` (with a valid
  tunnel cookie) carrying `__Host-mp_session=...; theirs=1` reached the app with
  `cookie=__Host-mp_session=<her live session>; theirs=1`. It is not *accepted* by the tunnel (a
  private tunnel still answers 401 to it, see `each_credential_does_only_its_own_job`).
- **Command**: `cargo test --locked -p magicpipes-cli --test trust the_management_session_never_reaches_an_application -- --ignored`
- **Likely cause**: `crates/magicpipes-server/src/data/gate.rs:40-41` (`strip_cookies` knows only
  the tunnel and state cookies).
- **Attacker and what they need**: an application owner (Mallory with `evil-app`) whose visitor's
  client sends the management cookie to the tunnel host. Browsers never do (`__Host-` cookies are
  host-only and the hosts differ), so it takes a script or non-browser client, or a future change
  to the cookie's scope. Low (defence in depth). ISO-I5 is T02's invariant; found here through I7.

## Leads settled

| Lead | Outcome | Evidence |
|---|---|---|
| L01 `/auth/tunnel` tells a signed-in member which private hostnames exist | **Exception candidate, within EXC-06 as written.** Signed in, Mallory learns that a private *web* tunnel exists at a hostname, for tunnel names and custom hostnames alike; the page names nothing else (no owner, name, tag, target) and reads the same for both. Public, TCP and unknown names all get 404. Two other channels tell more and are not in EXC-06: any machine learns that *any* name is taken (`name_taken`, private TCP and SSH included), and T01-1 names the tunnel on a taken port | `a_signed_in_member_learns_only_that_a_private_name_exists`; `an_agent_reaches_only_its_own_tunnels_through_every_rpc` (asserts `name_taken`); T01-1. Each refusal also writes `tunnel.denied` to the audit log (`registry.rs:540`), so probing is visible, and fills it (bounded by retention; T06) |
| L02 API tokens, connect passes and SSH keys can't be narrowed | **Exception candidate (design), proposal for the owner.** An API token is its user's current role, follows a demotion and ends with the account; nothing narrows it to a tunnel or to read-only (`api.rs` `NewToken` has only `name`, `expires_in_days`). A connect pass reaches every tunnel its user may reach. Narrower credentials would be a new feature (README rule 8) | `each_credential_does_only_its_own_job` (role follows, account end); matrix rows for `/api/v1/tokens` and `/api/v1/passes`; SSH keys not exercised (no gateway here, T04) |
| L03 The server's checks reach private tunnels without a user | **Dismissed.** A check reports only `HTTP <code> for <path>` (or an SSH banner, a VNC greeting, "Answered an RDP connection request"): `control/checks.rs:180-218`; nothing of the body. Results show only on the tunnel's page, which needs Manage (Mallory gets the same 404 as for a missing tunnel). The check path is set by the owner's agent (`--probe-path`), never by an administrator, so an administrator can't aim a check at a page and gets only a status line anyway | `nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels` (asserts the check line and that the page holds no app body); `a_refusal_about_another_members_object_reads_as_not_found` (`/tunnels/{id}`) |
| L04 `/metrics`, history, alerts, digest email and webhooks carry names | **Dismissed for what could be run; email and webhooks by reading.** `/metrics` is administrators' only (403 to members' tokens and sessions); history and checks are on Manage-only pages; health and alerts show members nothing of Alice's. Alert email goes to people who `may_see` the subject (`control/notify.rs:415`, `control/alerts.rs:559`); webhooks are configured by administrators and get every alert, which is their purpose | matrix (`/metrics` row); `nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels` (`/health`, `/health?period=24h`, `/metrics`, `/api/v1/audit` as Mallory, her pass and Eve) |
| EXC-01 Public tunnels are anonymous | **Bounded as documented, with one edge to write down.** Eve reaches a public tunnel and the API tells her nothing; a public port's allow-list still applies. Every *member* discovers every public tunnel, with its owner's email, in `/api/v1/shared` and "Shared with you" (`control/views.rs:199`, `authz.rs` Discover rule). README (around line 790) tells people a public tunnel is reachable by anyone with its address; it doesn't say members see it listed with the owner's email | `a_public_tunnel_admits_anyone_and_an_allow_list_still_applies`; `nothing_a_member...` (asserts Mallory's shared list is exactly the public tunnel) |
| EXC-06 That a private tunnel exists is visible | **Bounded as documented for the sign-in paths;** wider through registration (see L01). Told to people: `docs/USERS.md` accepts it for anonymous clients; nothing tells members that machines learn every name | `a_signed_in_member_learns_only_that_a_private_name_exists` |
| ISO-C5 opt-in (P7) | **Edge pinned.** With replicas on (only the owner or an administrator can turn them on; Mallory can't), a thief's run with the token serves beside the owner's and takes part of the traffic without closing anything: S5's "quiet share". What still shows is `runs: 2` on the machine. Without replicas, a new run visibly replaces the old (its connection closes) | `with_replicas_on_another_run_serves_beside_and_shows_in_the_run_count`; `a_connection_joins_only_its_own_agents_runs` |

## Could not test

| Invariant or lead | Why | What it would take |
|---|---|---|
| L01 for names under a wildcard hostname | Needs a `[[tls.authorities]]` CA in the test server's configuration | An `Env` built as `names_under_a_wildcard_get_certificates_from_the_servers_ca` (e2e.rs) does, then the same `/auth/tunnel` comparison |
| ISO-I8: a tag rule and an administrator-made OpenID Connect provider (linking by email) as ways in | Need `FakeOidc` and a sign-in through it; the steps are audited in code (`tag_rule.create` `control/rules.rs:176`, `settings.oidc.create` `control/settings.rs:381`, `user.link` `control/oidc.rs:221`) | `FakeOidc`, a provider created on the settings page with linking on, a sign-in as Alice's address, then the audit read-back |
| ISO-I7 for SSH keys, the browser terminal and desktops | No `[ssh]` gateway in this server; T04's scope | `Sshd` and an `[ssh]` section, then each credential at the gateway, `/terminal` and `/desktop` |
| L04 alert email and webhooks reaching only those who may see | Needs alerts to open (two failed checks or an offline machine), SMTP and a webhook receiver; checked by reading `notify.rs:415` | `FakeSmtp`, a short `check_interval_secs`, Alice's app stopped, then Mallory's mailbox searched |
| The admin token's UI session as a principal of the matrix | EXC-05 is T03's; the admin token is in the matrix as a bearer | One more principal with a session made through `/login` with the admin token |
| `connect` with a pass to a private TCP tunnel in the matrix | The matrix's `{name}` is an HTTP tunnel, which `connect` doesn't reach (404 to the pass, 401 to everyone else) | Covered instead in `an_administrator_reaches_no_private_tunnel_by_his_role` (Alice 200, Root 404) |

## Harness added

- `crates/magicpipes-cli/tests/common/cast.rs`: the cast. `Cast::new` makes `team:a`, `team:b`,
  `team:svc`; Alice (`team:a`), Bob (`team:b`), Carol (both), Mallory (none), Root (admin), each
  signed in (`Person::cookie`) with an API token (`Person::api`) and personal tag; machines
  `laptop-a`, `laptop-b`, `laptop-m` (owned) and `svc-1` (service, `team:svc`), each enrolled by a
  real `magicpipes login` in its own home so `Machine::token` is the one in its `config.json`.
  `Cast::add` runs `magicpipes add` on a machine (and its agent, stopped on drop). Also
  `CountingApp` (counts what reaches an app), `tunnel_cookie` (a browser's private-tunnel sign-in),
  `sign_in`, `api_token`, `mgmt_request`.
- `crates/magicpipes-cli/tests/common/hostile.rs`: `HostileAgent`, a stand-in agent on a real
  agent token with any `x-magicpipes-instance` / `x-magicpipes-replaces`; sends any RPC, relays
  data streams for tunnels it chooses to a local port and counts what the server opened to it.
- `crates/magicpipes-cli/tests/common/routes.rs`: the route x principal matrix (ISOLATION.md last
  section), shared by `trust.rs` and the router's unit test `every_route_has_a_row_in_the_matrix`
  in `crates/magicpipes-server/src/mgmt/mod.rs`, which `include!`s it. A new route without a row
  fails `cargo test`.
- `trust.rs` runs its server with `trusted_proxies = ["127.0.0.1/32"]` and gives each request its
  own `X-Forwarded-For`, so the failed-credential limiter (10 per address) never answers in place
  of the check being tested.

## Gates run

On macOS, Rust 1.99, after the last change:

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: passes.
- `cargo test --locked --workspace`: passes (server unit 230 with the new matrix test, `e2e` 83
  passed and 8 ignored, `trust` 12 passed and 5 ignored: the candidates above).
- `cargo test --locked -p magicpipes-cli --test trust -- --ignored`: the five candidates fail as
  described.
- `cargo deny check` not run: no dependency changed (SEC-001 stands).
