# SEC-030 Removing a sign-in provider leaves the sessions it gave and the tags its rules gave

- **Severity**: Low (up to `session_max_age_secs`, 12 hours by default, after an administrator
  believes that way in is shut)
- **Status**: verified (T04); what the fix left is SEC-039 and lead LR-25
- **Found**: T03, by review (second pass, candidate T03-R-5); no test yet
- **Breaks**: ISO-I6 · ASVS 7.4.1, 7.4.3 · CWE-613
- **Attacker**: a provider that turned out hostile or mistaken (Z7), or T2 who got in through it
- **Where**: `crates/magicpipes-server/src/control/settings.rs:430-441` (`delete_oidc_provider`
  ends no session and clears no rule match); `control/sso.rs:94-97`; `control/rules.rs:228-233`

## What happens

By the reviewer's reading (not yet run): after the provider is removed, sessions made through it
last their age, tunnel cookies and connect passes from them keep working, and the tags its rules
gave count until they are pruned. GitHub sessions are never rechecked. The README doesn't say so.

## How to see it

No test yet (T04 writes it): sign in through a `FakeOidc` provider with a tag rule, remove the
provider as an administrator, then use the session, a tunnel cookie and the rule's tag.

## What it should do

Removing a provider ends what it alone vouched for: the sessions made through it (and what was
issued from them) and its rules' matches, at once; or the page says exactly what stays and for
how long. The fixer says which needs no decision.

## Fix

`36aec40`: removing a provider forgets its rules' matches and, for each person signed in through it, ends those sessions and everything they issued (tunnel cookies, codes, passes); their other sessions stay. `end_sso_session` does the same for one session. A provider removed from the configuration file still leaves its sessions until they expire (for the owner).

## Verification

T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`).
