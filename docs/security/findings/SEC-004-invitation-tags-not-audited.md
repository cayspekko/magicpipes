# SEC-004 The audit log doesn't record which tags an invitation gave

- **Severity**: Medium (ISO-I8 broken: a way for an administrator to give access that the log
  doesn't describe; no access without an administrator)
- **Status**: verified (T01)
- **Found**: T01, by test (candidate T01-3)
- **Breaks**: ISO-I8, scenario S7 · ASVS V16 (security events logged) · CWE-778
- **Attacker**: T8: an administrator, inviting an address of their own with the tags of the
  tunnels they want to read
- **Where**: `crates/magicpipes-server/src/control/email.rs:271` (`invitation.create` detail is
  the address and role only); `crates/magicpipes-server/src/store/email.rs:182`
  (`accept_invitation` applies the tags without an audit entry)

## What happens

Root invites `root+2@example.com` with `team:a`. The new account opens Alice's private `wiki`.
The audit log has `invitation.create` (`root+2@example.com member`) and `invitation.accept`
(`password`); nothing names `team:a`, and there is no `user.tags` entry for the new account. A
direct assignment does write `user.tags`.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust an_invitations_tags_are_in_the_audit_log -- --ignored
```

## What it should do

The log names the tags an invitation carries when it is made, and the tags the account received
when it is accepted, as `user.tags` does. Check the other ways an account gets tags without a
direct assignment (tag rules at sign-in, first sign-in through a provider, proxy sign-in, the API
beside the page) for the same gap.

## Fix

`7770b84`, `7f57820`: `invitation.create` names the tags; accepting writes `user.tags` for the new account, attributed to the inviter; tags gained or lost through tag rules at sign-in write `user.rule_tags`. Unit test `tags_a_sign_in_gets_through_rules_are_in_the_audit_log`. README updated.

## Verification

Verified in T01 by the auditor on `90a456e`, 2026-11-21: the reviewer's verdict is in `turns/T01/REVIEW.md`; the auditor reran clippy, `cargo test --locked --workspace` (trust: 16 passed, 1 ignored), `cargo deny check` and the six ignored browser tests, all passing; this finding's test passes without its `#[ignore]`. Reviewer's concern, kept as lead LR-01: `user.rule_tags` is written with the actor `anonymous`.
