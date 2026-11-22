# SEC-058 About fifty addresses use up the server's 500 messages an hour

- **Severity**: Low (no invitation, sign-in link or address confirmation goes out for up to an hour, repeatable)
- **Status**: open
- **Found**: T06, by test (candidate T06-31; lead LR-15 from T03's tests)
- **Breaks**: ISO-Q4 · `CLAUDE.md` "One public client must not be able to use up a resource shared with others" · ASVS 2.4.1 · CWE-770
- **Attacker**: T1 Eve, with about 50 addresses (IPv6 /64s of one /58 will do) and the addresses of about 170 real accounts
- **Where**: `crates/magicpipes-server/src/control/email.rs:53-54`: `PER_SERVER`, one allowance of 500 an hour for every kind of message, checked in `deliver`

## What happens

Requests for sign-in links, ten per address, to verified accounts, three each, count 500 of 500; the next invitation an administrator sends is refused `rate_limited`.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_few_addresses_cannot_use_up -- --ignored
```

## What it should do

Messages that anyone can cause without signing in (sign-in links) can't use up the allowance that an administrator's invitations and a signed-in person's confirmations draw on: separate shares within the same total, so the documented 500 an hour still bounds what the server sends.

## Fix

## Verification
