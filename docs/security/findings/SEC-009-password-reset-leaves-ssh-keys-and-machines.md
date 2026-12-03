# SEC-009 "Reset password" leaves the SSH keys and machines an intruder added

- **Severity**: Medium (needs an earlier compromise of the account's session or API token; then
  access outlives the documented way to take the account back)
- **Status**: open. **The owner decided on 2026-12-03**: after a reset, list the account's SSH keys and machines for review with a way to remove each, and always delete unused enrollment tokens (ledger "Decided after the final report"); not built yet. `agent.enroll` is audited since T02
- **Found**: T01, by review (candidate T01-R-3); no test yet
- **Breaks**: ISO-I7 · ASVS V6, V7 (credentials and sessions ended on recovery) · CWE-613
- **Attacker**: whoever briefly held Alice's session or one of her API tokens
- **Where**: `crates/magicpipes-server/src/control/users.rs` `reset_password` (about `:622`: sets
  a password, ends sessions, deletes API tokens, clears TOTP, nothing else);
  `crates/magicpipes-server/src/data/ssh.rs` (about `:348`: any key of an active user);
  `control/directory.rs` `agent_active`

## What happens

By the reviewer's reading (not yet run): with Alice's API token an intruder adds an SSH key
(`POST /api/v1/ssh-keys`) and enrolls a machine (`POST /api/v1/enrollments`). An administrator
then resets Alice's password, which the code and `docs/USERS.md` call the way an account is taken
back. The key still opens the SSH gateway as Alice, and the machine still connects and publishes
private tunnels under her name with her tags.

## How to see it

No test yet (T02 writes the machine half; the SSH half needs `[ssh]` in the test server, T04's
harness): the thief uses Alice's API token to add an SSH key and an enrollment and enrolls
`laptop-x`; Root resets Alice's password; assert the key is gone and `laptop-x` no longer
connects, or that both are shown for review where the reset is done.

## What it should do

Taking an account back ends every credential that could have been added while it was held, or
shows them to the administrator at that moment with a way to remove them. Which of the two (and
whether a reset should revoke a person's long-standing machines) is the owner's choice; the
fixer proposes, and implements only what needs no decision.

## Fix

`503cd92`: `agent.enroll` audit entry only. The test stays ignored.

## Verification

Not verified.
