# SEC-024 Audit entries for what a sign-in through a provider changes name `anonymous` as the actor

- **Severity**: Info (the reader of the log is misled; the source is in the detail)
- **Status**: open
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

## Verification
