# SEC-093 A sign-in rule of a kind this release doesn't know is read as an allowed email domain

- **Severity**: Info (no path today: it opens when a later release adds a rule kind and an older release runs on the same database, during an upgrade without downtime or after a rollback)
- **Status**: verified (T10)
- **Found**: T09, by the reviewer (candidate T09-R-3; lead LR-22, first seen in T03)
- **Breaks**: `CLAUDE.md` "Fail closed" · ASVS 16.5.3 · CWE-636
- **Attacker**: none today
- **Where**: `crates/magicpipes-server/src/store/settings.rs:157-160`: `_ => rules.email_domains.push(value)`

## What happens

A stored rule whose kind is unknown falls into the default arm and becomes an allowed domain, which lets that domain's addresses create member accounts. A future "blocked domain" kind would be read by an older release as allowed.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd -- --ignored a_sign_in_rule_of_an_unknown_kind
```

Reproduced by the auditor on `fb5f342` (T10). The table has a CHECK on the kind, so an unknown kind can only be there after a later release rebuilds the table; the test does that rebuild first. As first written: No test yet. Proposed: a store test that inserts `kind = 'future'` and asserts that `sign_in_rules().email_domains` doesn't contain its value.

## What it should do

An unknown kind is skipped and logged, as the fail-closed rule says.

## Fix

`04121e7` (T10): a rule of a kind this release doesn't know is skipped with a warning; and saving the sign-in rules deletes only the two kinds this release writes, so a later release's rule is kept (before, saving the Settings page would have deleted it).

## Verification

T10: reproduced failing by the auditor on `fb5f342`; `a_sign_in_rule_of_an_unknown_kind_is_not_an_allowed_domain` and `saving_the_sign_in_rules_keeps_a_rule_of_an_unknown_kind` pass in the auditor's full runs on `bfe474e`. Reviewer: verified. The same shape elsewhere, not changed (lead LR-62): a tunnel of an unknown kind is read as HTTP, an unknown role as Member.
