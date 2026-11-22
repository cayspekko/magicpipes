# SEC-023 A client with more addresses than the device table has places pushes out someone's waiting login

- **Severity**: Low (a failed `magicpipes login` or `connect` approval, which can be retried)
- **Status**: open (T06, with lead L30; may end as an exception: the alternative lets 1,000
  addresses keep everyone out)
- **Found**: T03, by test (candidate T03-3; lead L16)
- **Breaks**: ISO-Q4 · ASVS V2 (2.4.1) · CWE-770
- **Attacker**: T1 Eve with about 1,000 addresses or IPv6 /64s, repeating within the victim's 10 minutes
- **Where**: `crates/magicpipes-server/src/control/device.rs:110-126` (`evict_for`)

## What happens

The device-flow table holds 1,000 waiting logins. Once every client holds one, a newcomer evicts
the oldest login of whichever single holder the map lists last, which may be anyone's. The
documented promise (a client holding several loses its own first) holds:
`a_waiting_login_outlasts_clients_that_keep_the_table_full`.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_waiting_login_outlasts_clients_with_many -- --ignored
```

## What it should do

Decided in T06 with the other bounded tables: either a rule that keeps a waiting login for its
time without letting a thousand addresses shut everyone out, or an exception that this test pins.

## Fix

## Verification
