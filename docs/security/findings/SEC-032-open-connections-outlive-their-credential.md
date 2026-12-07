# SEC-032 An open terminal, desktop or `connect` connection outlives the session or pass that opened it

- **Severity**: Low (needs an earlier theft of a session or pass; every revocation still ends it)
- **Status**: verified (T04); `needs-bench` on Linux. A consequence for API tokens is the owner's to confirm; the same gap for ordinary streaming responses is SEC-035
- **Found**: T04, by test (candidate T04-1; lead L19)
- **Breaks**: ISO-I6 · ASVS V7 (7.3.2, absolute lifetime) · CWE-613
- **Attacker**: someone who held a session or pass briefly and opened a terminal, desktop or connection
- **Where**: `crates/magicpipes-server/src/data/terminal.rs:287-291`, `data/desktop.rs:65-72`,
  `data/connect.rs:106-111`, `:186-194` (re-checked on a publish for access and `valid_after`,
  never for expiry); `mgmt/terminal.rs` doesn't pass the session's expiry on

## What happens

With `session_max_age_secs = 20`, after the session is refused by `/account`, the terminal still
runs commands, the desktop still echoes and the `connect` connection still carries bytes. The
same for an API token's 15-minute pass, by reading: the README says revoking the token stops it
within 15 minutes, but an open connection goes on.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust an_open_terminal_desktop_or_connection -- --ignored
```

## What it should do

An open terminal, desktop or `connect` connection ends when the session or pass that opened it
expires, without a timer per connection that isn't bounded and without waiting on the traffic
threads.

## Fix

`54ed7b6`: one timer per open terminal, desktop and `connect` connection, at the session's or pass's expiry; and a WebSocket to a private tunnel ends at its tunnel cookie's expiry. **Consequence**: a `magicpipes connect` connection opened with an API token ends with its short pass, 5 to 15 minutes after it opened; 0.2.0 let it run. The alternatives (a longer pass, or following the token instead of the pass) are the owner's.

### After the audit (`1695463`; reviewed after the audit, `turns/after-audit/REVIEW.md`)

The owner chose option (b) of ledger 6a: a longer pass for API tokens, 8 hours.

- `POST /api/v1/passes` gives a pass for 8 hours (`API_PASS_SECS`), and never past the API
  token's own expiry (`connect_pass_for_token`): the fix above ends a connection with its pass,
  so a pass that outlived its token would let a connection do so too.
- `magicpipes connect` trades the token for a new pass once it has held one for 15 minutes (or
  the pass has under 5 minutes left, as before), so every connection it opens has at least 7
  hours 45 minutes. Against an older server it behaves as it did.
- Nothing in `data/connect.rs` changed: a connection still ends when its pass expires, and at
  every revocation that ended it before.

**The cost, for the owner to know**: deleting an API token no longer stops `connect` through a
pass already given within 15 minutes; such a pass, and a connection opened with it, can last up
to 8 hours more. "Sign out everywhere", a password reset, disabling the account, taking the tag
away or removing the tunnel end them at once, as before. Option (c), connections that follow the
token itself, would close this and stays on the roadmap.

**Choices the decision did not settle** (the conservative one taken): the pass is capped at the
token's expiry; 8 hours is a constant, not a setting; `[users] session_max_age_secs` does not
shorten it (an API token is not a sign-in and already outlives one).

Tests: `trust` `a_connection_opened_with_an_api_token_has_eight_hours_and_never_longer_than_the_token`;
`control` `an_api_tokens_connect_pass_lasts_eight_hours_and_never_past_its_token`; the CLI's
`a_tokens_pass_is_traded_again_once_held_a_while_or_about_to_end`.

## Verification

T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`). The WebSocket part has no test (T05's test author).

After the audit: not verified. Nobody but the author has reviewed the 8-hour pass.
