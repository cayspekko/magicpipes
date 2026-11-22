# SEC-073 Mail can be configured to cross the network in clear, without a word

- **Severity**: Info (the operator's own setting, `tls = "none"`; sign-in links and invitations then travel unencrypted to a relay on another host)
- **Status**: open (no test yet: the fixer adds one with the fix)
- **Found**: T07, by reading (the test author's worker; lead L36)
- **Breaks**: ASVS 12.2.1, 12.3.x · CWE-319
- **Attacker**: someone on the path between the server and its mail relay
- **Where**: `crates/magicpipes-server/src/mail.rs:47-66`, `config.rs:189-283`: `tls = "none"` is accepted for any host. `starttls` is required TLS (`starttls_mail_is_never_sent_without_tls` passes)

## What happens

With `tls = "none"` and a relay that isn't this machine, every sign-in link, invitation and confirmation crosses the network in clear. Nothing warns.

## How to see it

By reading. A unit test with the fix: the settings check for `none` and a host that isn't loopback.

## What it should do

Saving or starting with `tls = "none"` and a host other than this machine says so: a warning in the log at start-up and on the Settings page beside the field. Refusing it is the owner's.

## Fix

## Verification
