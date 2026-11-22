# SEC-024 Audit entries for what a sign-in through a provider changes name `anonymous` as the actor

- **Severity**: Info (the reader of the log is misled; the source is in the detail)
- **Status**: verified (T03, T04) for what a person's sign-in or invitation changes; `session.ended` and the idle `user.disable`, which the server does on its own, are the owner's (an actor for the server)
- **Found**: T03, by test (candidate T03-4; lead LR-01 from T01's review)
- **Breaks**: ASVS V16 (log entries say who) · CWE-778
- **Attacker**: none
- **Where**: `crates/magicpipes-server/src/control/rules.rs:221` (`Principal::Anonymous`); the
  same in `control/oidc.rs` and `control/sso.rs` for `user.link`, `user.create` and `session.ended`

## What happens

`actor: "anonymous", action: "user.rule_tags", detail: "https://idp.example.test: team:eng"`. It
reads as a change made by nobody signed in.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd tags_a_rule_gives -- --ignored
```

## What it should do

The actor says where the change came from (the provider or the proxy, or the person signing in),
without a schema change that isn't additive.

## Fix

`abe1cda`: `user.rule_tags`, `user.link`, `user.create`, `user.enable` name the person.

## Verification

T03: reviewer verified (`turns/T03/REVIEW.md`); the auditor reran the gates and this finding's test on `50b2ffd` (`turns/T03/VERDICT.md`).

T04, `090d43d`: `invitation.accept` through a provider is written as the new account. T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`).
