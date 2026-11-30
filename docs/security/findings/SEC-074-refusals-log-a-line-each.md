# SEC-074 Each refused connection to a port or the gateway writes a warning: a flood sets the log's volume

- **Severity**: Low (disk and log noise chosen by an unauthenticated client; other refusals are at debug level and leave nothing)
- **Status**: verified (T08)
- **Found**: T07, by reading (the test author's worker; lead L38)
- **Breaks**: ASVS 16.2.x, 16.4.x · `CLAUDE.md` "Bound everything" · CWE-779
- **Attacker**: T1 Eve, opening connections past a port's or the gateway's limit
- **Where**: `crates/magicpipes-server/src/data/ports.rs:213`, `data/ssh.rs:147` (`warn!` "too many connections; refusing" once per refused connection, with no rate limit). Also by reading: a mail server's reply text reaches `warn` lines raw (`control/email.rs:442`, `:514`, `control/notify.rs:469`), and agent names are cleaned of control characters but not of bidirectional overrides or U+2028

## What happens

Past the limit, every further connection writes one warning line. Refusals on the tunnels' listener are at debug level, and a private tunnel's refusals aren't logged at all, so the log is loud where an attacker chooses and silent elsewhere.

## How to see it

By reading. A unit test with the fix: a hundred refusals write a bounded number of lines that say how many were refused.

## What it should do

A refusal that can repeat without limit is logged at most once an interval, with the count since the last line. A mail server's reply is logged with control characters escaped.

## Fix

`cf0d4bd`: refusals anyone can repeat write one line an interval with their count; names and mail replies can't break a line.

`9ec86b0` (T08): a device login's machine name goes through `users::clean_name`; the mail server's reply is logged escaped; and the same two shapes elsewhere (a tunnel's target, a tag's description, provider and GitHub errors in the log, the CLI's `shown` for U+2028, U+2029 and direction marks).

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); the auditor reran this finding's test on `c3310ae` (`turns/T07/VERDICT.md`).

T08: `a_device_logins_machine_name_cannot_turn_the_prompt_or_the_audit_line_around` and `a_mail_servers_reply_cannot_write_a_line_of_the_log` pass in the auditor's runs on `31b9b38`; reviewer: verified.
