# SEC-031 GitHub organization and team rules match by name, and GitHub frees a renamed organization's name

- **Severity**: Low (needs a rule that names an organization since renamed or deleted)
- **Status**: verified (T04) for a rule once bound; what binding to the first match leaves is SEC-037
- **Found**: T03, by review (second pass, candidate T03-R-6); no test yet
- **Breaks**: ISO-I8's neighbour: who a tag reaches · ASVS V10 (claims that identify) · CWE-290
- **Attacker**: T1 or T2 with a GitHub account, who registers the freed organization name (and a team in it)
- **Where**: `crates/magicpipes-server/src/github.rs`, `control/rules.rs` (rules keep and compare names)

## What happens

By the reviewer's reading (not yet run): a tag rule names the GitHub organization `acme`. The
organization is renamed; GitHub lets anyone create `acme` again. Its new owner signs in with
GitHub and receives the rule's tag, and with it every private tunnel shared with that tag.

## How to see it

No test yet (T04 writes a unit test): a rule made for one organization id must not match another
organization that has the same name.

## What it should do

A rule is tied to the organization's and team's numeric ids as GitHub reports them when the rule
is made or first matched, and a different id under the same name doesn't match. Storing an id
beside the name is an additive schema change; anything more is a proposal.

## Fix

`840a56d`: claims carry GitHub's numeric ids (`acme#1`, `acme/platform#1/7`); a rule binds to the ids of the first organization or team it matches and matches only those afterwards (`tag_rule.bind` in the audit log). Migration 18 adds `tag_rules.bound_ids`, at the end of `MIGRATIONS`; 0.2.0 ignores the column.

## Verification

T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`).
