# T10 fixes

Fixer, 2026-11-30, on `claude/magicpipes-security-audit-d49c74` from `c6e063d` (the fix list).
Not pushed. One commit per fix-list row, then this report. Both fix-list tests were seen failing
before any change (`cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored
a_sign_in_refused_as_its_provider_goes a_sign_in_rule_of_an_unknown_kind`: SEC-092 "email verified
true, disabled false (idle false)", SEC-093 `email_domains: ["example.com", "blocked.example"]`).

| # | Finding | Outcome | Commit | Test |
|---|---|---|---|---|
| 1 | SEC-092 | fixed as the finding says ("both writes happen inside the session's transaction"); **its trust test stays ignored: I argue its stage can't hold with that fix** (below) | `d9a39f5` | `control/oidc.rs` `a_sign_in_refused_as_its_provider_goes_changes_nothing` (still ignored, unchanged); new `a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing` (passes) |
| 2 | SEC-093 | fixed, with a sibling in the same store | `04121e7` | `store/settings.rs` `a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain` (not ignored now, passes); new `saving_the_sign_in_rules_keeps_a_rule_of_an_unknown_kind` |

## SEC-092

- **Cause**: `ControlPlane::sso_session` (`control/oidc.rs`) wrote the email's verification
  (`Store::mark_email_verified`) and the sign-on (`Store::finish_sso_login`: last sign-in, temporary
  password ended, an idle account enabled, `vouched_at`) each in its own transaction, and only then
  made the session in `create_session_through`, whose transaction checked the provider. A refusal
  there left the first two committed.
- **What changed**:
  - `store/users.rs`: `create_session_through` takes `verify_email` and, in its one transaction,
    checks the provider, verifies the email (only if not already), records the sign-on (the body of
    the old `finish_sso_login`, now the free function `record_sso_login`), inserts the session, and
    **checks the provider again after every write**; if it is gone, the transaction is dropped
    (rolled back) and the result is `None`. It returns `SsoSession { cookie, verified, woke }`.
    `finish_sso_login` remains only under `#[cfg(test)]` (existing store tests use it).
  - `control/oidc.rs` `sso_session`: computes whether the provider vouches for the account's address
    (same condition as before) and passes it; writes the `user.enable` audit entry and calls
    `refresh` once after the session, from `woke`/`verified`. The comment at the old `:218` now says
    what the code does. The early `has_provider` check stays, so nothing is prepared for a sign-in
    whose provider is already gone.
  - `control/sso.rs`: one test call gains the new argument (`false`); no assertion changed.
- **Why the trust test still fails, and why I think its stage is what's wrong**: the test deletes the
  provider with a trigger `BEFORE UPDATE ON users`. With the fix, that `UPDATE` is inside the
  sign-in's transaction, so the trigger's `DELETE` is too. The final check sees no provider and
  rolls back, which undoes the account's changes (what the finding asks) **and the deletion**, so
  the test's stage assertion `"the stage: the provider went"` fails. Any fix that puts the writes
  in one transaction with the check, as the finding prescribes, has this effect; the only way to
  keep a trigger's deletion and undo the account's changes is to commit and then write the old
  values back by hand (and a deleted temporary password can't be written back). In the server the
  stage can't happen: the store has one connection behind a mutex, so a provider's removal is a
  separate call that runs wholly before or after the sign-in's transaction. Run it as
  `cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored a_sign_in_refused_as_its_provider_goes`:
  it now fails at `oidc.rs` "the stage: the provider went", no longer at the account's assertion.
  A version of the stage that keeps the deletion would need the removal to happen through a second
  connection *between* two transactions, which the fix no longer has. The new test
  `a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing` uses the same trigger and
  asserts what remains assertable: refused, the account unchanged (unverified, disabled, idle), no
  session; and, as its control, the same sign-in with the trigger dropped verifies and enables.
  The auditor decides whether the trust test's stage should change.
- **Siblings checked**: `accept_invitation_with` (`control/email.rs`): the invitation is accepted in
  one transaction with the provider check (`Accepted::NoProvider`); fine. `sso_account`: linking
  (`link_identity_through`) and creating (`create_sso_user_through`) each check the provider in their
  own transaction; an account linked or created just before the provider goes stays (SEC-061's
  accepted shape; no session results). `match_tag_rules` after the session uses
  `set_rule_matches_through`, which checks in its transaction (SEC-046). The authenticating-proxy and
  GitHub paths go through the same `sso_session` (`oidc.rs:145`, `:203`, `:210`).
- **Docs**: none needed (no user-visible change; ARCHITECTURE.md doesn't describe these calls).
- **Measurements**: not the data path.
- **What remains**: the trust test's stage (above).

## SEC-093

- **Cause**: `Store::sign_in_rules` (`store/settings.rs`) matched `bootstrap_admin` and sent every
  other kind to `email_domains`.
- **What changed** (`store/settings.rs`): `email_domain` is matched by name; any other kind is
  skipped with a `warn` naming the kind (escaped). Sibling in the same store: `set_sign_in_rules`
  deleted every rule before writing today's two kinds, so an older release saving the Settings page
  would have deleted a later release's rule (a blocked domain, say), which fails open too; it now
  deletes only `bootstrap_admin` and `email_domain`. New test
  `saving_the_sign_in_rules_keeps_a_rule_of_an_unknown_kind`.
- **Siblings checked** (stores that read a kind or a role from the database):
  - `store/mod.rs` `tunnel_row`: `Kind::parse(&kind).unwrap_or_default()`: a tunnel of a kind this
    release doesn't know is read as **HTTP**. Not fixed: it isn't an access widening by itself
    (visibility is read fail-closed, `Visibility::Private`), but serving a future kind as HTTP is the
    same shape. Skipping such a tunnel touches registration, ports and the agent's view; left for
    the auditor to register if wanted.
  - `store/users.rs` `user_row` and `store/email.rs` `invitation_row`: an unknown role reads as
    `Member`, the least of today's two roles. A later, narrower role (a viewer) would be widened to
    member. Not fixed: the fail-closed answer (deny the account, or refuse the invitation) is a
    product decision; left for the auditor.
  - `store/settings.rs` `oidc_provider_rows`: an unknown provider kind is skipped (fine, tested).
  - `store/notify.rs` `alert_email`: unknown reads as `Off` (fine: least).
- **Docs**: none needed.
- **Measurements**: not the data path.

## Proposals for the owner

None. Both fixes are code-only: no wire, schema, dependency or architecture-rule change.

## Gates

On `04121e7`:

- `cargo clippy --locked --workspace --all-targets -- -D warnings`: clean.
- `cargo deny check`: advisories ok, bans ok, licenses ok, sources ok.
- `cargo test --locked --workspace`, two full runs:
  - Run 1: `trust` failed one test, `a_cookie_from_the_second_of_a_sign_out_ends_with_it`, at
    `crates/magicpipes-cli/tests/common/mod.rs:344` (`wait_for_server_port`: "port … never opened",
    the test server did not start listening within 15 s). Its full message (server log) was lost:
    I had filtered the output with `grep`. The run stopped there, so the server unit tests didn't
    run in it. The test signs in with a password and never reaches the code changed here. Run
    alone three times afterwards: passes 3 of 3. Unexplained; for the auditor's gates.
  - Run 2 (`--no-fail-fast`): all pass. bench 1 and 2, CLI unit 67, `e2e` 87 / 8 ignored, `flood`
    1, `trust` 110 / 17, core 54, server unit 336 / 3 ignored (SEC-062's, SEC-067's, and SEC-092's
    trust test; SEC-093's no longer ignored, plus 3 new tests).

## Not run

- Browser tests: not needed (no sign-in page, cookie, redirect or CSP changed; the sign-in's
  session creation is in the store).
- `scripts/bench`: not needed (no data-path change).
