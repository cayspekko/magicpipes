# T01 fixes

Fixer, 2026-11-21, on `claude/magicpipes-security-audit-d49c74` from `fadff77`. Not pushed.

| Finding | Outcome | Commit | Test |
|---|---|---|---|
| SEC-001 | fixed | `5f3013b` | `cargo deny check` |
| SEC-002 | fixed | `d3af1c3` | `trust` `a_taken_port_is_refused_without_naming_whose_it_is`; unit `a_taken_port_names_its_tunnel_only_to_its_own_agent` |
| SEC-003 | fixed (changes what users can do; see "Proposals") | `d11badf`, `d759f32` | `trust` `a_machines_token_cannot_turn_a_private_tunnel_public`; e2e `public_websockets_close_when_access_changes` (extended) |
| SEC-004 | fixed | `7770b84`, `7f57820` | `trust` `an_invitations_tags_are_in_the_audit_log`; unit `tags_a_sign_in_gets_through_rules_are_in_the_audit_log` |
| SEC-005 | fixed | `ae4c8a8`, `9b144ec` | `trust` `a_member_cannot_publish_names_that_pass_for_the_product`; unit `sign_in_names_are_refused_to_new_tunnels_only` |
| SEC-006 | not on this turn's list (T02) | | `the_management_session_never_reaches_an_application` stays ignored |

Each trust test lost only its `#[ignore]` line; no assertion was changed. The failures were
reproduced by the auditor on `07d6eae`; I did not rerun them before fixing (SEC-001: `cargo deny
check` was seen failing in the advisories section by the gates; the update made it pass).

## SEC-001

- **Cause**: `Cargo.lock` pinned `lettre 0.11.23`.
- **What changed**: `cargo update -p lettre`: `lettre 0.11.23 -> 0.11.24`, and with it
  `email-encoding 0.4.2 -> 0.4.3` (same crate, already a dependency; no new crate, license or
  source). `Cargo.lock` only.
- **Siblings checked**: `cargo deny check` reports `advisories ok, bans ok, licenses ok, sources ok`.
- **Docs updated**: none needed.
- **What remains**: whether -0561/-0563 were reachable before the fix is still T03's question.

## SEC-002

- **Cause**: `claim_port` (`crates/magicpipes-server/src/control/registry.rs`) put the holder's
  `t.row.name` in the refusal whoever asked.
- **What changed**: `claim_port` takes the asking principal and names the tunnel only if
  `st.may(who, Action::Manage, t)` (the agent's own tunnel: "used by your tunnel 'x'"); anyone
  else gets "tcp port N is taken; ask for another, or leave the port out to get a free one", same
  code `port_unavailable`. Both callers (new tunnel; existing tunnel changing port) pass `who`.
- **Siblings checked**: UDP goes through the same `claim_port` (kind-parameterised). The
  out-of-range refusal and the OS bind error name no tunnel. `name_taken` by name or by custom
  hostname say "another agent/machine/tunnel" without naming it (the name asked for is the
  asker's own input). `allocate_port` names nothing. `hostnames.rs` `create_hostname` names a
  tunnel ("tunnel 'x' serves ... already, under a wildcard") but is administrators only
  (`authorize(Manage, Org)` first), so not an isolation leak.
- **Docs updated**: none (message text only; the code is unchanged).
- **What remains**: that a port is taken is still visible (it has to be: someone else holds it);
  so is that a name is taken (`name_taken`). Both are the existing "a name/port is one agent's"
  design, not the tunnel's identity.

## SEC-003

- **Cause**: `register` for an existing tunnel replaced the stored visibility with whatever an
  explicit `visibility` said, limited only by the enrollment's `allow_public` and
  `members_can_publish`.
- **What changed**: `registry.rs` `register`: if the stored tunnel is private and the request
  resolves to public, refuse with `public_not_allowed` ("tunnel 'x' is private; to make it public,
  remove it first (`magicpipes remove x`) and add it again"), before anything is stored or a port
  claimed. Public to private stays in place. Same route the registry already takes for kind and
  hostname changes. No wire change: the error code already exists and older agents know it.
  - `crates/magicpipes-cli/src/agent/ops.rs`: the agent's own hint for `--allow-cidr` over a
    private port no longer says "add --public"; it says remove and add again.
  - `crates/magicpipes-server/src/control/tests.rs` `a_private_port_tunnel_has_no_port`: it made
    a private tunnel public again in place; it now asserts the refusal and gives the port to
    another tunnel instead (an existing unit test's assertion changed because the behaviour did).
  - `crates/magicpipes-cli/tests/e2e.rs` `public_websockets_close_when_access_changes`: did
    `add --public` over the private tunnel; now asserts exit 6 / `public_not_allowed`, that the
    tunnel stayed private, then removes and re-adds it.
- **Siblings checked**: no management page or API sets a tunnel's visibility (only the registry
  does; `grep visibility` in `mgmt/` and `control/`). A reconnect sends no visibility, so stored
  settings stay. Tags on an existing private tunnel are already checked against what the
  publisher holds on every registration (the passing `a_tunnels_tags_come_only_from_what_its_publisher_holds`).
  With replicas on, a second run can no longer flip it either (the check is per registration,
  whatever run sends it). Kubernetes ingresses and `MAGICPIPES_TUNNELS` that change an existing
  tunnel from private to public now get the same refusal.
- **Docs updated**: `README.md` (Private tunnels), `docs/USERS.md` (Tunnels, visibility),
  `skills/magicpipes/SKILL.md` (`public_not_allowed` row).
- **What remains** (for the auditor): the token's holder can still `Unregister` the tunnel and
  register a new public one with the same name, since an agent manages its own tunnels. That
  drops the tunnel's tags and gives it a new id (Alice's agent then re-registers by name and,
  because the name is her machine's, makes it private again in place). Closing that needs a
  design decision; see "Proposals".

## SEC-004

- **Cause**: `invite` audited only address and role; `Store::accept_invitation` inserted the
  invitation's tags into `user_tags` with no audit entry.
- **What changed**:
  - `control/email.rs` `invite`: `invitation.create` detail is now `<email> <role>, tags <t1 t2>`
    when it carries tags.
  - `store/email.rs`: `Accepted::Account` carries the accepted `InvitationRow` with the tags it
    applied (read inside the same transaction), so the audit names exactly what was given.
  - `control/email.rs`: both ways to accept (password, provider identity) write `user.tags` on the
    new account with those tags, attributed to the invitation's `created_by`, as a direct
    assignment is.
- **Siblings checked**:
  - Tag rules at sign-in (OIDC and proxy sign-in, both through `match_tag_rules`): the rule's
    creation was audited with its tag, but who received it was not. `control/rules.rs` now writes
    `user.rule_tags` (`<issuer>: <tags>`) whenever what a person matched through a source changes,
    gains or losses. Unit test added.
  - Email-domain rules apply at once from the directory with no per-person event; the rule's own
    `tag_rule.create` names the domain and tag. Left as is.
  - `prune_rule_matches` (expiry) only takes tags away; not audited per person. Left as is.
  - `create_user` and `create_sso_only_user` give no tags; tags set right after on the page or
    API go through `set_user_tags` (audited `user.tags`). `enrollment.create` already names tags;
    `agent.tags` is audited. The personal tag is written by the store at account creation only.
- **Docs updated**: `README.md` (tag rules; invitations).
- **What remains**: none known.

## SEC-005

- **Cause**: `names::RESERVED` (`magicpipes-core/src/names.rs`) held only infrastructure names.
- **What changed**: `control/registry.rs` `SIGN_IN_NAMES` (`login`, `log-in`, `logon`, `auth`,
  `signin`, `sign-in`, `signon`, `sign-on`, `sso`, `account`, `accounts`, `id`, `idp`,
  `identity`, `oauth`, `oidc`, `saml`), refused with `invalid_name` only when a new tunnel is
  created (and skipped when a name is derived from a custom hostname's first label, which then
  falls back to a random name). Kept in the server, not in `names::validate`, for two reasons:
  `validate` is also used to look up an existing tunnel by name (server and agent), so putting it
  there would break re-adds and restores of tunnels holding those names after an upgrade; and only
  the server needs the list (CLAUDE.md: core only if both binaries need it).
- **Siblings checked**: the management host's own label stays refused by equality. A reconnect
  by id and a re-add by name of a pre-existing `login` tunnel keep working (unit test with a row
  written straight to the store, then a restart). No e2e, smoke test or doc example uses these
  names.
- **Docs updated**: `README.md` (reserved names, after the `add` examples), `docs/ARCHITECTURE.md`
  (Hostname ownership).
- **What remains**: lookalikes (`rnanage`, `log1n`, other languages) aren't covered; see "Proposals".

## Proposals for the owner

1. **SEC-003, behaviour change to confirm.** `magicpipes add --public` over an existing private
   tunnel now fails with `public_not_allowed` and asks for `remove` then `add`. The owner should
   confirm this is acceptable for users (it was allowed in 0.2.0). Alternative, larger: let only
   the owner's session or an administrator (page/API) make a private tunnel public, which is a new
   feature.
2. **SEC-003, remove-and-recreate.** To also stop a stolen agent token from deleting a private
   tunnel and recreating it public under the same name: e.g. a name that was private stays
   private for new registrations by that agent until its owner releases it in the UI. Product
   decision; not done.
3. **SEC-005**: whether administrators may add to the reserved list or approve names
   (`[agents] reserved_names` or an approval step). Not done.

## Not run

- `scripts/bench`: no data-path file was changed (`data/`, `listen.rs`, `mux.rs`,
  `agent/forward.rs`, `agent/serve/` untouched), so not required.
- Browser tests (`browser_signs_in_to_private_tunnels`): no sign-in, cookie, redirect or CSP
  change; not run.
- Windows clippy (CI's): not available here.
- `scripts/smoke-test.sh`: not run; no tunnel kind or CLI command added.
- Ran, all clean on `d759f32`: `cargo clippy --locked --workspace --all-targets -- -D warnings`,
  `cargo test --locked --workspace` (trust: 16 passed, 1 ignored = SEC-006; e2e 83 passed, 8
  ignored as before), `cargo deny check`.
