# T01 review

Security reviewer, 2026-11-21, on `claude/magicpipes-security-audit-d49c74` at `0f437f9`, diffing
from the base `2c5803b`. Not pushed. Line numbers are at `0f437f9`.

Run by me, all passing: `cargo test --locked -p magicpipes-server --bin magicpipesd` (233 passed,
the matrix test and the fixer's three unit tests among them), `cargo test --locked -p
magicpipes-cli --test trust` (16 passed, 1 ignored = SEC-006), `cargo deny check` (advisories,
bans, licenses, sources ok). Not run by me: clippy, the full workspace and e2e suite (the fixer
reports them clean on `d759f32`), `scripts/bench` (no data-path file changed), the browser test.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-001 | verified | `Cargo.lock` only: `lettre 0.11.24`, `email-encoding 0.4.3`; `cargo deny check` passes. No new crate, license or source. |
| SEC-002 | verified | `claim_port` (`control/registry.rs:359`) names the holder only when `st.may(who, Manage, t)`, through `authorize`. Both callers pass the agent (`:232`, `:309`); UDP takes the same function. The other refusals in `registry.rs` (`name_taken`, hostname served by another machine, out of range, OS bind error) name nothing of another tenant; `hostnames.rs:218` names a tunnel to administrators only. Ran the trust test and `a_taken_port_names_its_tunnel_only_to_its_own_agent`. What remains by design: a taken port and a taken name are still observable (EXC-06's edge, below). |
| SEC-003 | verified, with a concern | The in-place path is closed: `registry.rs:208` refuses private to public before anything is stored or a port claimed, whatever the transport (CLI, `hostile-agent`, Kubernetes, `MAGICPIPES_TUNNELS`), by id, by name or by custom hostname (all three reach the same `existing` branch). It adds no lock, read or wire change; `public_not_allowed` is an existing code. **Concern**: the attacker's goal in the finding is still reached by `Unregister` then `Register { name, visibility: Public }`: candidate T01-R-1. A sibling widening, a public port's allow-list emptied in place, was never covered: candidate T01-R-2. |
| SEC-004 | verified, with a concern | `invitation.create` now names the tags (`control/email.rs:271`); acceptance writes `user.tags` for the new account, attributed to the invitation's `created_by`, from the tags read inside the accepting transaction (`store/email.rs:206`), for both the password and the provider way in. Tag rules at sign-in now write `user.rule_tags` on change (`control/rules.rs:221`). **Concerns** (Low): the `user.rule_tags` entry's actor is `anonymous` (`Principal::Anonymous`), which reads in the log as an unauthenticated change; email-domain rules still give tags with no per-person entry (fixer left it, defensibly: `tag_rule.create` names domain and tag). Audit writes after the commit are logged on failure, not retried: an audit gap on a database error, not access. |
| SEC-005 | verified, with a concern | `SIGN_IN_NAMES` (`registry.rs:24`) is checked on the new-tunnel path only (`:280`), after `names::validate` lowercases, and the custom-hostname fallback skips them. Existing tunnels keep their names through a reconnect and a re-add (unit test with a row written to the store and a restart). **Concern** (Low): S2 names "the management label" and lookalikes; neither is covered. With management `mp.example.com` and base `t.example.com`, a member still gets `mp.t.example.com`; `login1`, `sso-corp`, `my-login` pass. The fixer lists this as a proposal; I list it as T01-R-5 so it stays tracked. |

## Tests

| Test | Sound? | Note |
|---|---|---|
| `every_route_has_a_row_in_the_matrix` | yes | Parses `router()`'s source; there is only one `Router::new()` and no `.nest`/`.merge` anywhere, so no route escapes it today. A future sub-router would; the test asserts `> 100` routes, which catches a broken parse but not a missing sub-router. |
| `every_route_answers_each_principal_as_the_matrix_says` | yes | Rows were not re-derived by me; spot-checked `/api/v1/tags` (members 403), `/api/v1/agents/{id}` PATCH (Mallory 404). |
| `a_taken_port_is_refused_without_naming_whose_it_is` | yes | Has a control (a free port works). Would fail again without the `may` check. |
| `a_machines_token_cannot_turn_a_private_tunnel_public` | yes, narrow | Fails without the `:208` check (it did on `07d6eae`). Has a control (Eve kept out before). Doesn't try `Unregister` then `Register` (T01-R-1), nor a port's allow-list (T01-R-2). |
| `an_invitations_tags_are_in_the_audit_log` | yes | Accepts either the `invitation.create` detail or a `user.tags` entry; both now exist, so deleting one of the two fixes still passes. Acceptable for the invariant as written. |
| `a_member_cannot_publish_names_that_pass_for_the_product` | yes, narrow | Control: `admin`, `manage`, `magicpipes`, `localhost` refused. No lookalike or management-label case (T01-R-5). |
| Unit `a_taken_port_names_its_tunnel_only_to_its_own_agent` | yes | Both sides: another agent (no name) and the owner (name). |
| Unit `sign_in_names_are_refused_to_new_tunnels_only` | yes | Covers the upgrade path and that a removed name can't come back. |
| Unit `tags_a_sign_in_gets_through_rules_are_in_the_audit_log` | yes | Gain, no-change and loss each checked. |
| Unit `a_private_port_tunnel_has_no_port` (changed) | yes | An assertion was changed by the fixer because the behaviour changed (private to public now refused). Not a trust test; justified in FIXES.md. |
| e2e `public_websockets_close_when_access_changes` (extended) | yes | Now asserts exit 6 / `public_not_allowed` and that the tunnel stayed private before remove and re-add. Not a trust test. |

No fixer commit changed an assertion in `tests/trust.rs`: each of the five trust tests lost only
its `#[ignore]` line (`git diff 07d6eae..HEAD -- crates/magicpipes-cli/tests/trust.rs`).

## Candidates

### T01-R-1 A stolen agent token still turns a private hostname public: remove, then add
Medium · **Attacker**: T4, a copy of a machine's agent token whose enrollment allows public tunnels
(members' default) · **Path**: `Rpc::Unregister { id }` → `control/registry.rs:465` `unregister`
(allowed: the agent manages its own tunnel, `:469`; no audit entry, only a `tracing` line) →
`Rpc::Register { name: "wiki", visibility: Some(Public) }` → new-tunnel path `:262`; the name and
`wiki.<base>` are free again, `requested_access(.., None)` (`:49`) allows public →
**What they get**: exactly SEC-003's outcome: `wiki.<base>`, a hostname Alice's colleagues trust as
private, answers anyone with the thief's content while the thief's run holds the machine; its tags
are gone; nothing in the audit log records either step (`registry.rs` audits only
`tunnel.delete`, `tunnel.denied`, `tunnel.sign_in`). · **Breaks**: ISO-C1 ("can't reopen as public
what the server holds private"), S5 · ASVS V8 (8.4.1) · CWE-285 · **How to test**: extend
`a_machines_token_cannot_turn_a_private_tunnel_public`: after the refused in-place change, the thief
sends `Unregister` for `wiki`'s id and `Register { name: "wiki", visibility: Public }`; assert the
second is refused (or that `wiki.<base>` is never public: `env.tunnel_get(host, "/", "", false)`
stays 401/404), and that the log names the removal. The fixer's Proposal 2 (a name that was private
stays private for that agent until its owner releases it) is one fix; auditing agent
registrations and removals is a cheaper partial one.

### T01-R-2 A registration empties a public port's allow-list in place, opening it to everyone
Medium · **Attacker**: T4 with a machine's agent token; the machine has a public TCP or UDP port
with `--allow-cidr` · **Path**: `Rpc::Register { id, visibility: None or Some(Public), allow: [] }`
→ `registry.rs:63` returns the stored visibility and tags for `None` → `:226` `row.allow = allow`
unconditionally, so `[]` replaces the stored list, even on what is meant to be a reconnect →
`publish` (`control/mod.rs:468`) → `cidr::allowed` (`magicpipes-core/src/cidr.rs:71`) treats an
empty list as "anyone" · **What they get**: Alice's port, limited to her office network, answers
the whole internet, with no audit entry. The server refuses exactly this for a new port (`:79`,
"this would open a port to the whole internet ... use --allow-any"), but not for an existing one;
it's the port sibling of SEC-003, which the fix didn't cover. · **Breaks**: ISO-C2 ("a reconnect
can't change visibility, tags or checks": the allow-list is the port's equivalent), S5, EXC-01's
edge ("subject only to an allow-list") · CWE-285 · **How to test**: unit test in
`control/tests.rs`: register `public_port("db")` with `allow: ["10.0.0.0/8"]`, then register
`{ id, visibility: None, allow: vec![] }`; assert refusal or that `f.data.lookup_port(Kind::Tcp,
port)`'s allow-list is unchanged. A trust test with `hostile-agent` on `laptop-a`'s token and a
client outside the list (as `a_public_tunnel_admits_anyone_and_an_allow_list_still_applies` does)
shows the effect. A fix changes what `magicpipes add` over an existing port does, so it needs the
owner, as SEC-003 did.

### T01-R-3 "Reset password" leaves the SSH keys and machines an intruder added
Medium · **Attacker**: anyone who briefly held Alice's session (with its CSRF token) or an API token
of hers (T3/T5 territory; the precondition is a prior compromise) · **Path**: `POST
/api/v1/ssh-keys` (`mgmt/api.rs:391` → `control/ssh.rs:107`) and `POST /api/v1/enrollments`
(`api.rs:167` → `control/tags.rs:235`, the member branch) with the stolen token; then an
administrator "takes the account back" with `reset_password` (`control/users.rs:622`), which sets a
password, ends sessions, deletes API tokens and clears TOTP (`:631-635`) and nothing else · **What
they get**: the key still opens the SSH gateway as Alice: `data/ssh.rs:348` accepts any key whose
user is active and never compares it with `sessions_valid_after`; the enrolled machine still
connects (`agent_active` checks only `disabled`, `control/directory.rs`) and publishes private
tunnels carrying Alice's tags and personal tag, under her name, to her colleagues. The doc comment
on `reset_password` says "this is how an account is taken back", and `docs/USERS.md:340` repeats it.
· **Breaks**: ISO-I7 (a credential outliving the account's recovery) · ASVS V6/V7 (credential and
session revocation on recovery) · CWE-613 · **How to test**: trust test: Mallory-as-thief uses
Alice's API token to add an SSH key and create an enrollment, enrolls `laptop-x`; Root resets
Alice's password; assert the key is gone (`GET /api/v1/ssh-keys` as Alice's new session) and
`laptop-x` is revoked or at least listed for review. The SSH half needs `[ssh]` in the test server
(T04's `Sshd`); the machine half doesn't. Fix options (for the owner): reset also removes SSH keys
and machines enrolled since the last password change, or the reset page lists them with a
one-click removal.

### T01-R-4 A failed directory reload keeps revoked access working
Low · **Attacker**: anyone whose access an administrator just took away (a tag removed, `access`
off, account disabled), at a moment the database read fails · **Path**: the change is committed
(`store.set_user_tags` and siblings), then `refresh` (`control/directory.rs:199`) calls
`Directory::load`; on error it logs (`:203`) and keeps the old `st.dir`, then `publish`es routes
from it · **What they get**: private tunnels keep admitting them, and the management UI says
"Done", until some later change reloads successfully. CLAUDE.md "Fail closed: if a stored policy
... cannot be read ... deny". Not attacker-triggerable on its own; it turns a transient database
error into continued access. · **Breaks**: CLAUDE.md fail-closed rule · ASVS 8.3.2 (changes applied
immediately) · CWE-636 · **How to test**: a unit test with a store wrapper (or a table made
unreadable) that fails `Directory::load` after `set_user_tags(&admin, alice, &[])`; assert Alice's
principal in the published table no longer holds `team:a`, or that the call reports failure. A fix:
on reload failure, publish a table with no users (deny all private access) and retry.

### T01-R-5 Members still publish lookalikes of the product's names
Low · **Attacker**: T2 Mallory, a member whose machine may publish · **Path**: `registry.rs:271-286`:
only the exact `SIGN_IN_NAMES`, `names::RESERVED` and the management hostname by equality are
refused · **What they get**: `mp.t.example.com` where the management host is `mp.example.com` (S2's
"the management label"), `login1`, `sso-corp`, `signin-acme`: a page that passes for the
product's sign-in on the same site (EXC-13). · **Breaks**: S2 · CWE-1021-adjacent (UI
misrepresentation), CWE-451 · **How to test**: in `a_member_cannot_publish_names_that_pass_for_the_product`
with a management hostname like `mp.<parent>` and the tunnel name `mp`; and `login1`. The first is
cheap to refuse (the management hostname's first label); the rest is the owner's Proposal 3.

## Unconfirmed

- **An API token mints longer-lived access** (L02). `POST /api/v1/tokens`, `/ssh-keys`,
  `/enrollments` all accept a bearer API token, so one leaked token makes credentials that outlive
  deleting it. Reset revokes the API tokens; T01-R-3 covers what it doesn't. Whether that's
  acceptable is the L02 design question; settled by the owner.
- **Email-domain rules trust the address's verification.** `Directory::load` gives a rule's tag to
  every user with `email_verified` at the domain. How an SSO-created account becomes verified
  (`control/oidc.rs:178`, `vouched_for`) is T03's; if a provider can assert an unverified address
  as verified, that is a way into tagged tunnels. Settled by a T03 test with `FakeOidc` returning
  `email_verified: false` for a domain with a rule.
- **Agent registrations and removals are not audited.** Not a broken invariant (ISO-I8 is about
  administrators), but S5's thief leaves no trace in the log. Settled by the owner: worth an
  `tunnel.create`/`tunnel.remove` entry with the run's address?
- **Inline `is_admin()` checks** (`mgmt/api.rs:446`, `control/tags.rs:217`, `:238`,
  `control/views.rs:284`, `mgmt/ui.rs:189`, `:419`, `:624`) beside `authorize`. Each equals
  `authorize(Manage, Org)` today, and the control-plane calls behind them also authorize, so no
  path found; but CLAUDE.md wants one function. Info.

## ASVS

ASVS 5.0.0 text was not fetched; assessed at requirement level from the published structure as I
know it, numbers as in 5.0.0. Scope: the files in the assignment only.

| Requirement | Verdict | Evidence |
|---|---|---|
| 8.1.1 Authorization rules documented (function and data level) | met | `docs/USERS.md` "Principals, actions and resources"; `authz.rs:1-11`, decision table `:135` |
| 8.1.2 Field-level rules documented | met | `TunnelView` only to Manage (`control/views.rs:191`), `SharedTunnelView` five fields (`:199`); ISOLATION.md C6 |
| 8.1.3 (L3) Environmental/contextual attributes documented | n/a | No such attributes are used; EXC-15 (no device posture) |
| 8.1.4 (L3) How context is used in decisions | n/a | Same |
| 8.2.1 Function-level access only with explicit permission | met | Matrix test, 151 routes × 15 principals; `extract.rs` `AdminUser`/`AdminPosted` |
| 8.2.2 Data-specific access (IDOR/BOLA) | met, with T01-R-1/R-2 | `st.may(.., Manage, ..)` on every tunnel lookup (`views.rs:217`, `registry.rs:172-190`, `:426`, `:469`, `:486`, `:507`); `a_refusal_about_another_members_object_reads_as_not_found`. The two candidates are a token's holder acting within its own machine's rights, not cross-tenant |
| 8.2.3 Field-level access (BOPLA) | met | Serde structs list only writable fields (`AgentChange`, `UserChange`, `NewToken`); `members_cannot_give_themselves_what_only_administrators_give` |
| 8.2.4 (L3) Adaptive controls | not met (accepted design) | EXC-15, EXC-20 |
| 8.3.1 Enforced at a trusted service layer | met | Every `control/` entry point calls `authorize`; UI checks are additional. Inline `is_admin()` noted (Unconfirmed) |
| 8.3.2 (L3) Changes to authorization data applied immediately | met, with T01-R-4 | `refresh()` after every user/tag/rule/agent change (checked in `users.rs`, `tags.rs`, `rules.rs`, `email.rs`, `oidc.rs`, `sessions.rs`); API tokens follow a demotion (`each_credential_does_only_its_own_job`). On reload failure the old grants stay (T01-R-4) |
| 8.3.3 (L3) Decisions use the originating subject's permissions | met | `may_serve` asks as the machine's owner without the admin role (`hostnames.rs:137-143`); checks run by the server see only a status line (L03 dismissed) |
| 8.4.1 Multi-tenant isolation | met, with T01-R-1/R-2 | C1–C6 trust tests pass; SEC-002 closed the port-name leak |
| 8.4.2 (L3) Admin interfaces: layered, continuous verification | not met | EXC-05 (admin token, no second factor), EXC-20 (second factor optional); T03's to settle |
| 2.1.1 / 2.1.2 / 2.1.3 Validation, combined-item and limit rules documented | met | README and `magicpipesd.example.toml` document names, tags, ports, `max_tunnels_per_agent`, `max_ports_per_agent`, `max_new_certificates_per_day`, invitation and token limits |
| 2.2.1 Positive input validation | met | `names::validate`, `hostnames::syntax`, `tags::normalize_list`, `cidr::parse_list`, `check_path` (`registry.rs:526`), target control characters stripped (`:134`) |
| 2.2.2 Validation at a trusted layer | met | All in `control/`, whatever the transport |
| 2.2.3 Related items consistent | met, with T01-R-2 | Kind, hostname and now visibility are fixed in place; allow-list widening isn't |
| 2.3.1 Business flows in order | met | Invitation: open, then accept once in a transaction (`store/email.rs:182`); enrollment token once (I7 test) |
| 2.3.2 Business limits enforced | met | Per-agent tunnels, ports, certificate orders (`registry.rs:262`, `:349`, `:295`); per-user machines (`tags.rs:263`), API tokens, SSH keys, invitations |
| 2.3.3 Transactions all-or-nothing | met | `accept_invitation` one transaction; `register` checks everything before `insert_tunnel`/`update_tunnel` under the state lock |
| 2.3.4 Locking against double use of limited resources | met | Port claims and name checks under the registry mutex; `edit_user_tags` under the state lock |
| 2.4.1 / 2.4.2 Anti-automation | n/a here | T06 (limits and floods); `tunnel.denied` audit writes on each probe noted in TESTS.md |
| 4.1.1 Content-Type matches content | met | API answers via `axum::Json`; `/metrics` sets text/plain (`api.rs:96`) |
| 4.1.2 Only user-facing endpoints redirect HTTP to HTTPS | n/a here | Listener config, T07 |
| 4.1.3 Intermediary-set headers can't be overridden | met | `trusted_proxies` gating (CLAUDE.md); trust tests run with it and per-request `X-Forwarded-For`. Code in `forwarded.rs` not reviewed (T03/T06) |
| 4.2.x HTTP message structure | n/a here | hyper; request smuggling is T02's |
| 4.3.x GraphQL | n/a | None |
| 4.4.x WebSocket (TLS, Origin, session tokens) | not reviewed | Terminal and desktop sockets are T04's; the agent upgrade authenticates by agent token (I7 test) |
| Top 10:2025 A01 Broken Access Control | met, with T01-R-1/R-2 | As V8 |
| Top 10:2025 A06 Insecure Design | candidates | T01-R-1, T01-R-3 are design gaps (recovery, re-creation) |
| API1 BOLA | met | As 8.2.2 |
| API3 BOPLA | met | As 8.2.3 |
| API5 BFLA | met | Matrix test |
| API9 Improper inventory | met | `every_route_has_a_row_in_the_matrix` fails on an undeclared or stale route |

## Exceptions checked

| EXC | Bounded as documented? | Told to the user where? | Edges tested by |
|---|---|---|---|
| EXC-01 Public tunnels are anonymous | Yes for anonymous clients; two edges beyond the text: every member lists every public tunnel with its owner's email (`control/views.rs:198-210`), and a public port's allow-list can be emptied by the machine's token (T01-R-2) | README "Private tunnels" (public = anyone with the address); nothing says members see the owner's email | `a_public_tunnel_admits_anyone_and_an_allow_list_still_applies`, `nothing_a_member_or_a_stranger_can_see_names_another_members_tunnels`; T01-R-2 has no test |
| EXC-06 A private tunnel's existence is visible | Yes for `/auth/tunnel` (403 against 404, nothing else named); wider through registration: any machine learns any name or custom hostname is taken (`registry.rs:182`, `:189`), all kinds included; ports no longer name the holder (SEC-002) | `docs/USERS.md` for anonymous clients; nothing tells members that machines learn every name | `a_signed_in_member_learns_only_that_a_private_name_exists`, `an_agent_reaches_only_its_own_tunnels_through_every_rpc` (asserts `name_taken`) |

## Not reviewed

- `mgmt/accounts.rs` and `mgmt/ui.rs` handler by handler: relied on the matrix test and read only
  the `is_admin()` sites and `agent_tags_page`. HTML escaping is T03's.
- `control/checks.rs`, `metrics.rs`, `history.rs`, `alerts.rs`, `notify.rs` beyond `may_see`
  (`alerts.rs:559`) and the lead evidence in TESTS.md.
- `store/users.rs`, `store/rules.rs` line by line; `store/tags.rs` only `delete_tag` and the
  foreign keys (all tag assignments cascade, invitations included).
- `gateway.rs` and the header handling of `x-magicpipes-instance` / `-replaces` (read
  `sessions.rs` `attach` only).
- Panics on remote input in the scope: the `.lock().unwrap()` calls on the state mutex are
  everywhere (a panic under it poisons the registry); I found no `unwrap`/indexing on remote data
  in the code I read, but did not sweep every file for it.
- ASVS text itself (not fetched), and anything the assignment puts in other turns.
