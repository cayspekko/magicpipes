# T10 review

Reviewer, 2026-11-30, on `bfe474e` (fixes `c6e063d..HEAD`: `d9a39f5` SEC-092, `04121e7` SEC-093,
`bfe474e` FIXES.md). Part C only, as the assignment says: this turn's two fixes, and one question
about the audit's whole product diff. I changed no code, tests or other document. This is the
audit's last review.

**What I ran (macOS, debug)**:

- `cargo test --locked -p magicpipes-server --bin magicpipesd`: 336 passed, 3 ignored, 0 failed
  (the fixer's count).
- `cargo test --locked -p magicpipes-server --bin magicpipesd -- sign_in`: 12 passed, 1 ignored,
  including `a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing`,
  `a_sign_in_finishing_after_its_provider_went_leaves_nothing_behind` (SEC-046),
  `a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain` and
  `saving_the_sign_in_rules_keeps_a_rule_of_an_unknown_kind`.
- `cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored a_sign_in_refused_as_its_provider_goes`:
  fails at `control/oidc.rs:401`, "the stage: the provider went", as FIXES.md says. It no longer
  fails at the account's assertion.
- A SQLite check of the cross-connection case (Python `sqlite3`, WAL, a deferred transaction as
  `rusqlite::Connection::transaction` opens). The script is in the session scratchpad, not the
  repository. See "SEC-092 in detail".

I did not run the whole workspace suite, clippy, `cargo deny`, the Chrome tests or the benchmarks.
Neither fix touches the data path, a page, a cookie or a redirect.

**Fixer commits and trust tests**: in `c6e063d..HEAD`, the fixer removed one `#[ignore]`
(SEC-093's test, which now passes). Its only other change to an existing test is a new argument
`false` in a `create_session_through` call in `control/sso.rs:273`, with the assertion unchanged.
SEC-092's trust test is untouched and still ignored. In `1efb5a7..HEAD` under
`crates/magicpipes-cli/tests`, every `assert` line removed comes back verbatim (the flood test moved
to `tests/flood.rs`). No trust-test assertion was weakened.

## Fixes

| Finding | Verdict | Why |
|---|---|---|
| SEC-092 (`d9a39f5`) | **verified** | The cause is gone. `create_session_through` (`store/users.rs:461`) now does all of these in one transaction: checks the provider, verifies the email (`email_verified_at IS NULL` guard, same effect as the old `COALESCE`), records the sign-on (`record_sso_login`: last sign-in, temporary password deleted, idle account enabled, `vouched_at`), inserts the session, checks the provider again, and only then commits. Any `?` or `None` before the commit drops the transaction, which rolls it back. The window the finding named was between three separate calls on the store's one connection, and it no longer exists. **Side effects after the commit only**: the `user.enable` audit row and `refresh` now follow a committed session, not a sign-in later refused. `refresh` also runs once instead of twice. **Siblings**: the authenticating-proxy and GitHub paths go through `sso_session`. `finish_sso_login` and `mark_email_verified` have no remaining SSO caller (`finish_sso_login` is `#[cfg(test)]`; `mark_email_verified` is now used only by the email link, `control/email.rs:573`). **Added risk**: none found. The store mutex is held for a few more UPDATEs on the control thread, with no `.await` inside. The new error path (below) fails closed. **The fixer's argument about the trust test**: it holds in substance, and is overstated in one respect (below). |
| SEC-093 (`04121e7`) | **verified** | `sign_in_rules` (`store/settings.rs:157-161`) matches `email_domain` by name. Any other kind is skipped with a `warn`, and the kind is `escape_debug`-ed. A row with an unknown kind can only exist after a later release rebuilds the table without its CHECK. The read runs in `effective_config` (`control/settings.rs:120`, on a reload) and on the Settings page (`:313`), so the warning comes once per reload or page view, not once per request. **The sibling** `set_sign_in_rules` now deletes only the two kinds it writes. Saving the Settings page in this release therefore keeps a later release's rule instead of deleting, for example, a blocked domain. A release older than this one still deletes every kind, which is a property of past releases and can't be fixed here. The Settings page shows and saves only the known kinds, which matches. The fixer reports two siblings and doesn't fix them: an unknown tunnel kind is read as HTTP (`store/mod.rs` `tunnel_row`), and an unknown role is read as `Member` (`user_row`, `invitation_row`). I agree they have the same shape. The role case is the one that would widen access (a future narrower role read as member). Both need a product decision and are the auditor's to register. |

### SEC-092 in detail: the ignored trust test

FIXES.md says the trust test's stage "can't hold" once the writes share a transaction with the check.

- **For the test as written, that is right.** The test removes the provider with a `BEFORE UPDATE
  ON users` trigger. A trigger runs inside the statement that fires it, so the `DELETE` is part of
  the sign-in's transaction. The final `has_provider` sees no provider, the transaction is dropped,
  and the rollback undoes the account's changes (which the finding asks for) and also the
  `DELETE`. So "the stage: the provider went" (`oidc.rs:401`) must fail under any fix that does
  what the finding prescribes. I ran it, and it fails there and only there. It would pass its
  account assertion: the fixer's
  `a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing` uses the same trigger,
  asserts that the account is unchanged and no session exists, and adds a control (trigger dropped:
  verifies and enables). It is not vacuous. With the old code, the trigger fires in
  `mark_email_verified`'s own transaction, which commits, so the test would fail. Remove only the
  final re-check and the sign-in's transaction commits with the changes, and the test fails too.
- **"Can no longer be set" is too strong.** A removal on a *second connection*, committed after
  the sign-in's transaction has read the provider and before its first write, keeps the deletion.
  That is the case that matters during an upgrade without downtime, when two `magicpipesd`
  processes share the database. In the server itself the stage can't happen: there is one
  connection behind a mutex (`store/mod.rs:567-574`), so a removal runs wholly before or after the
  sign-in's transaction, as the fixer says. I checked the cross-connection case with SQLite
  directly. In WAL mode, a deferred transaction read the provider, another connection deleted it
  and committed, and the first connection's `UPDATE users` then failed with "database is locked"
  (SQLITE_BUSY_SNAPSHOT, which `busy_timeout` doesn't retry). After the rollback the user row was
  unchanged and the provider was gone. With the fix in place, that interleaving gives
  `Err(SignInError::Internal)` (logged), not `Refused`, and changes nothing. It fails closed.
  Staging it in a test needs a second thread and a hook between the transaction's first read and
  first write, which would be product code. So the fixer is right that no deterministic test-only
  stage keeps the deletion.
- **My reading**: the fix closes SEC-092. If the auditor wants the trust test to pass rather than
  stay ignored, the honest change is to its stage, not its assertion: drop the "provider went"
  check, or replace the trigger with a direct call to `create_session_through(..., verify_email:
  true, ...)` after the provider's row is deleted. The latter is the finding's real window, with the
  provider gone by the time the transaction starts. That is the auditor's decision (a trust test's
  stage), not mine.
- **A note, not a concern**: the second `has_provider` check, at the end of the transaction, only
  catches a removal made inside the transaction (a trigger). A removal from another connection is
  already caught by SQLite's snapshot rule, as above. It costs one indexed read and is harmless.

## Tests

| Test | Sound? | Note |
|---|---|---|
| server `control::oidc` `a_sign_in_whose_provider_goes_inside_its_transaction_changes_nothing` (new) | yes | It has a control. It fails without the fix and without the final re-check (read above). It doesn't cover the cross-connection interleaving, which can't be staged without a hook. |
| server `control::oidc` `a_sign_in_refused_as_its_provider_goes_changes_nothing` (trust, ignored) | stage obsolete | Its account assertion holds with the fix. Its stage assertion can't hold under any single-transaction fix (above). |
| server `store::settings` `a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain` (trust, now run) | yes | It has a control (a known `email_domain` beside it), and it failed before the fix (auditor and fixer). |
| server `store::settings` `saving_the_sign_in_rules_keeps_a_rule_of_an_unknown_kind` (new) | yes | It saves twice, so the known kinds are also shown to be replaced. It would fail with the old unconditional `DELETE`. |

## Part C: does a T09 concern now show wrong?

The question: with everything the audit changed in place, is anything in `git diff 2c5803b..HEAD`
(product paths) that the T09 review flagged as a concern now shown wrong by this turn's tests?

**No T09 concern is shown wrong.** This turn's tests confirm one, leave the others untouched, and
refine one sentence:

| T09 concern | What T10's tests show |
|---|---|
| SEC-013: a browser that sends neither `Origin` nor `Sec-Fetch-Site` passes the edge rule | Not exercised this turn. Stands as documented residual. |
| SEC-077: a /48 now shares 64 connections (IPv6 CGNAT) | Not exercised. Stands, for the owner. |
| SEC-088: `failure()` may be read before it is set (U-1, lead LR-57) | `every_session_ended_by_an_io_error_is_logged_as_failed`: 100 of 100 logged on macOS. That doesn't show the concern wrong. The race needs the driver's future dropped before `failed.set` runs, and a reset reaches the mux first every time here. Stays an Info lead. Cosmetic either way. |
| SEC-089: file I/O under `hosts` on publish | Not exercised. Stands, Info. |
| U-2 / EXC-22: 184 MiB per connection unverified | Partly settled, on macOS only: with `Patient` around the stand-in agent, `every_buffer_full_holds_no_more_than_the_documented_bound` grew 103-112 MiB in three solo runs, within 184. Linux (musl) is still unmeasured, so "unverified on Linux" stands. |
| T09-R-2 (now SEC-091): one member's port tunnel can hold every `[ports]` connection | **Confirmed**, not shown wrong. `one_members_port_tunnel_cannot_hold_every_port_connection` fails with `max_connections = 8` and passes with 9. Open, for the owner. |
| T09-R-1 / T09-R-3 (SEC-092 / SEC-093) | Confirmed by their tests, now fixed (above). |
| SEC-088's rationale, "a peer cannot cause ENOBUFS directly; it is the local kernel's shortage" | **Refined, not refuted.** T10's LR-61 work shows that traffic driven through one tunnel on loopback can starve the whole Mac of network buffers, so unrelated senders get ENOBUFS (12 of 12 cut downloads). In the product, only session sockets are wrapped in `Patient`. A public client's connection or an agent's connection to its local application ends on ENOBUFS. So on a macOS server or agent under such load, one tunnel's flood can cut another tunnel's connections. Loopback counts both ends against one machine, Linux doesn't show the behaviour, and the realistic deployment is Linux, so I propose no finding. The test suite is now arranged so this flood doesn't run beside other tests (`tests/flood.rs`). |

Also read once more in the audit-wide diff, for this turn's two commits only: no new wire field, no
migration, no new dependency, no `unwrap` on remote input, no secret in a log or URL. The SEC-093
warning logs a database value, escaped.

## Candidates

None.

## Unconfirmed

- **SEC-092, cross-process**: my SQLite check shows the fail-closed behaviour of the storage engine.
  I did not run two `magicpipesd` processes against one database through a real sign-in. Settled by
  an upgrade-overlap test that removes a provider on one process while the other signs someone in.
  Expected: refused or internal error, account unchanged.
- **Fixer's siblings** (unknown tunnel kind read as HTTP, unknown role read as `Member`): not traced
  past the read. Whether they're worth findings depends on whether a later release plans a narrower
  role or a new tunnel kind.

## ASVS

| Requirement | Verdict | Evidence |
|---|---|---|
| 6.8 (identity providers), the SEC-092 path | met | `store/users.rs:461` one transaction, re-checked; test above |
| 16.5.3 (fail securely), the SEC-093 path | met | `store/settings.rs:157-161`; test above |

Requirement numbers are from the findings. I did not fetch the ASVS 5.0.0 text.

## Exceptions checked

Out of Part C's scope. No exception was changed this turn. EXC-22's macOS number now has a
measurement (103-112 MiB against 184). Its Linux edge is still untested (U-2).

## Not reviewed

- Part 2 of the reviewer role (the workstream's code beyond the two fixes), and the full ASVS pass:
  the assignment narrows this review to the fixes.
- Whole-workspace test runs, clippy, `cargo deny`, Chrome tests, benchmarks.
- Linux: nothing in this review was run there.
- The test author's harness changes (`tests/flood.rs`, `common/hostile.rs`) beyond checking that no
  assertion was dropped.
