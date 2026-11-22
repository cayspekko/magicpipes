# SEC-023 A client with more addresses than the device table has places pushes out someone's waiting login

- **Severity**: Low (a failed `magicpipes login` or `connect` approval, which can be retried)
- **Status**: verified (T06); its documented edge (about a thousand networks holding one login each) has no test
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

T06, `7c51bb3`: a full device-login table makes room from the network that holds the most, so a waiting login outlasts a flood from few networks.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).

T07: the documented edge is pinned by `control/device.rs` `a_thousand_networks_holding_one_login_each_can_push_out_anyones` (passes): with 1,000 networks (an IPv6 /38) holding one login each, newcomers push out an arbitrary login, the victim's after hundreds to a few thousand. Listed under EXC-26 (proposed).
