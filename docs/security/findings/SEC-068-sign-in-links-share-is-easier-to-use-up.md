# SEC-068 The sign-in links' own share of the mail is used up by thirty addresses

- **Severity**: Low (nobody gets an emailed sign-in link for up to an hour; where emailed links are the only way in, that is a lock-out. SEC-058's fix made invitations safe and this easier)
- **Status**: verified (T07); what remains: someone who knows more than 100 verified addresses can use up the reserve too
- **Found**: T06, by the reviewer (a concern on SEC-058's fix)
- **Breaks**: ISO-Q4 · ASVS 2.4.1 · CWE-770
- **Attacker**: T1 Eve with 30 addresses and the addresses of 25 real accounts
- **Where**: `crates/magicpipes-server/src/control/email.rs:48` and the new link share (300 an hour): 10 requests per client address, 12 per account an hour

## What happens

Thirty addresses asking ten times each, for 25 accounts, use the hour's 300 sign-in links; before SEC-058's fix it took about 50 addresses to use up all mail. A link's allowance is also spent when the message is then refused by the total.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd an_account_with_no_link_this_hour -- --ignored
```

Reproduced by the auditor on `b8199ab`. As first written: No test yet. A unit test in `control/email.rs`: after 30 addresses used the links' share, an account that had no link this hour asks from a new address and must get one.

## What it should do

An account that has had no link in the hour still gets one when the shared share is used up, within the server's total; and an allowance is spent only for a message that is sent.

## Fix

`f458efa`: an account's first sign-in link of the hour has a reserve of its own (100), taken after the links' share; an allowance is given back when no message is sent.

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); the auditor reran this finding's test on `c3310ae` (`turns/T07/VERDICT.md`).
