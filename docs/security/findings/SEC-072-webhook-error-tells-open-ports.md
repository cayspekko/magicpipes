# SEC-072 A webhook's error text tells an administrator which ports behind the server are open

- **Severity**: Low (an administrator, or someone with an administrator's session, maps TCP ports on any host the server reaches; EXC-19 already lets them send requests there)
- **Status**: verified (T08): open, closed and silent ports read the same. Timing still differs (an instant refusal against the whole time-out), accepted with the finding
- **Found**: T07, by test (candidate T07-21; lead L36)
- **Breaks**: API Security API7 · Proactive Controls C10 · ASVS 15.3.x · CWE-918, CWE-209
- **Attacker**: an administrator's session
- **Where**: `crates/magicpipes-server/src/oidc.rs:900`, `:903` (the error names the step that failed), `control/notify.rs:240`, `:576-590` (`test_webhook` returns it to the page and the API, and the last delivery's text is kept and shown); `allowed_url` (`oidc.rs:58-61`) lets HTTPS go to any address. Provider discovery and the GitHub check share the same `send`

## What happens

A delivery to an open port that doesn't speak TLS says "TLS with 127.0.0.1:P: received corrupt message"; to a closed one, "connecting to 127.0.0.1:P: Connection refused".

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_failed_webhook_does_not_tell -- --ignored
```

## What it should do

What the page and the API show for a delivery that didn't reach a receiver is one text whatever the stage (the detail goes to the server's log). Timing still differs; refusing private and loopback addresses for HTTPS is the owner's (it would break receivers on an internal network).

## Fix

`40bd2fc`: an outbound request that got no answer says so in one text whatever the stage; the detail goes to the server's log, without the URL's path.

`49a7db2` (T08): one text for every failure before an answer, a time-out included; the stage goes to the server's log.

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); the auditor reran this finding's test on `c3310ae` (`turns/T07/VERDICT.md`).

T08: `a_failed_webhook_does_not_tell_a_silent_port_from_a_closed_or_open_one` passes in the auditor's runs on `31b9b38`; reviewer: verified.
