# SEC-009 "Reset password" leaves the SSH keys and machines an intruder added

- **Severity**: Medium (needs an earlier compromise of the account's session or API token; then
  access outlives the documented way to take the account back)
- **Status**: fixed after the audit (reviewed after the audit, `turns/after-audit/REVIEW.md`), `8072ad6`, as the owner decided on 2026-12-03 (ledger "Decided after the final report", 7): a reset lists the account's SSH keys and machines for review with a way to remove each, and always deletes unused enrollment tokens. It does not remove the keys and machines itself. `agent.enroll` is audited since T02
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

### After the audit (`8072ad6`; reviewed after the audit, `turns/after-audit/REVIEW.md`)

The owner chose the second of the two readings above ("shows them to the administrator at that
moment with a way to remove them"), and that unused enrollment tokens always go.

- `reset_password` (`control/users.rs`) now also deletes the enrollment tokens that nobody has
  used yet and that would make a machine of the user's, or that the user created
  (`Store::delete_unused_enrollments`): a device login approved and not yet collected is one of
  them. The audit entry says how many.
- What stays is listed: `POST /api/v1/users/{id}/password` answers with `ssh_keys` and `machines`
  beside the password (each with `created_at`; a machine also with where it connects from), and
  the page that shows the new password once lists both under it.
- A way to remove each: `GET` and `POST /users/{id}/access` (the page "SSH keys and machines", an
  administrator's, reached from the password page in a new tab so the password stays, and from
  the person's row menu at any time), `GET /api/v1/users/{id}/access`, and
  `DELETE /api/v1/users/{id}/ssh-keys/{key}`; a machine goes through the existing
  `DELETE /api/v1/agents/{id}`. Deleting a key ends the connections that used it, as a person's
  own delete does. The page's form revokes only a machine of the user it is about.
- Every decision goes through `authz::authorize(who, Manage, Org)`; the four routes have rows in
  the route x principal matrix.

**What it does not do**: a reset still leaves an intruder's SSH key and machine working until an
administrator removes them from the list. The two tests written for the strict reading,
`a_password_reset_ends_what_an_intruder_added` and
`a_password_reset_ends_an_ssh_key_an_intruder_added`, therefore still fail and stay ignored, with
that as their reason; they were not changed to pass.

**Choices the decision did not settle** (the conservative one taken, for the owner to confirm):
the tokens deleted include those an administrator made *for* the user and those the user made for
anyone (an administrator whose own password is reset loses the unused tokens they made for
others); the review page opens in a new tab.

Tests for the chosen behaviour: `trust`
`a_password_reset_lists_what_an_intruder_added_and_an_administrator_removes_it`,
`an_ssh_key_listed_after_a_password_reset_ends_when_an_administrator_deletes_it` (the SSH
gateway's half) and
`the_page_after_a_password_reset_lists_ssh_keys_and_machines_and_leads_to_removing_them`;
`control` `a_password_reset_deletes_unused_enrollment_tokens_and_lists_what_stays`. The two pages
were looked at in a browser from saved copies (light and dark at 1180 px, light at 1024 and
320 px; empty, one, and 9 keys with 8 machines with the longest names allowed): no table is wider
than its box at 1180 or 1024, at 320 the tables scroll inside their boxes and the page does not,
and the buttons take keyboard focus with a visible outline.

## Verification

Not verified: nobody but the author has reviewed the change made after the audit.
