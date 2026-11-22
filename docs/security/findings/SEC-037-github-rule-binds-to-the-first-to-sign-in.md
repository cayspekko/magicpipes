# SEC-037 A GitHub rule binds to whichever organization of that name signs in first, and the page doesn't show which

- **Severity**: Low (the remainder of SEC-031: the attacker must hold the name and sign in before
  any rightful member does)
- **Status**: verified (T05); binding a rule when it is made is the owner's (unbinding lets the next sign-in bind it again)
- **Found**: T04, by the reviewer (candidate T04-R-4, on SEC-031's fix)
- **Breaks**: `CLAUDE.md` "One access rule" (a tag reaches someone no administrator meant) ·
  ISO-C3 · ASVS 8.2.1 · CWE-639
- **Attacker**: someone who took a GitHub organization or team name its rightful owner gave up,
  before the upgrade or before the rule was made
- **Where**: `crates/magicpipes-server/src/control/rules.rs` `meets` (`Meets::Binding` when
  `bound_ids` is NULL), `store/rules.rs` `bind_tag_rule`; migration 18 leaves every existing rule
  unbound; `mgmt/accounts.rs` (the Tags page doesn't show the bound id)

## What happens

SEC-031's fix binds a rule to the numeric ids of the first organization or team it matches.
Every rule that existed at the upgrade is unbound, so the first sign-in after it decides. If
that is the attacker's, they get the tag, the rightful organization never matches again, and an
administrator can't see why: the binding is in the audit log (`tag_rule.bind`) but not on the page.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd the_rules_list_says_which_organization -- --ignored
```

Reproduced by the auditor on `ddc51d4`. As first written: No test yet. A rule for `acme`; organization `acme` with id 2 signs in first, then id 1: today
id 2 gets the tag and id 1 doesn't, and the Tags page shows the same for both cases.

## What it should do

An administrator can see what a GitHub rule is bound to (the organization's or team's id, and
when it bound) and unbind it, on the Tags page; a new rule can be given the id when it is made.
Binding at creation from the administrator's own GitHub view is the owner's to choose (it adds a
call to GitHub).

## Fix

`ebe2725`, `54bdcc0`: the rules list (API `bound_ids`, the Tags page) shows what a GitHub rule is bound to, and an administrator can unbind it (`POST /tags/rules/{id}/unbind`, `DELETE /api/v1/tag-rules/{id}/binding`), audited as `tag_rule.unbind`. No schema change.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`). The reviewer did not look at the page in a browser; the fixer did (light and dark, 1180, 1024 and 320 px), without real key presses.
