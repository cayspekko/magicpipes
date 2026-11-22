# SEC-010 When the directory can't be reloaded after a change, revoked access keeps working

- **Severity**: Low (not triggered by an attacker; a database error at the wrong moment)
- **Status**: open
- **Found**: T01, by review (candidate T01-R-4); no test yet
- **Breaks**: `CLAUDE.md` "Fail closed" · ASVS 8.3.2 · CWE-636
- **Attacker**: someone whose access an administrator just removed, at a moment the read fails
- **Where**: `crates/magicpipes-server/src/control/directory.rs` `refresh` (about `:199`: on a
  `Directory::load` error it logs and keeps the old directory, then publishes routes from it)

## What happens

By the reviewer's reading (not yet run): a change to users, tags or roles is committed, then
`refresh` reloads the directory. If the reload fails, the old directory stays, private tunnels
keep admitting the person, and the page says the change was made.

## How to see it

No test yet (T02 writes it): a unit test that makes `Directory::load` fail after
`set_user_tags(&admin, alice, &[])` and asserts that Alice's principal in the published table no
longer holds the tag, or that the call reports the failure.

## What it should do

Deny when the policy can't be read: the change reports failure, and the published table admits
nobody to private tunnels until a reload succeeds (and one is retried).

## Fix

## Verification
