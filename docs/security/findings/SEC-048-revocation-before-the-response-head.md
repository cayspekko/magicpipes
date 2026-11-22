# SEC-048 A private tunnel's response outlives a revocation published before its head arrived

- **Severity**: Low (SEC-035's remainder: the visitor needs a request whose answer starts late, such as a slow upload of their own or a long poll)
- **Status**: verified (T06, T07); `needs-bench` on Linux
- **Found**: T05, by the reviewer (candidate T05-R-1, on SEC-035's fix); the auditor read the path
- **Breaks**: ISO-I6 · ASVS 8.3.1 · CWE-367
- **Attacker**: a visitor about to lose access to a private tunnel
- **Where**: `crates/magicpipes-server/src/data/proxy.rs`: `gate::check` admits the request; `dp.generation.subscribe()` is called only when the response head has arrived (where `Admitting` is built), and a new `watch` receiver counts everything published before it as seen; `Admitting::still_admitted` looks at the table only after a later change

## What happens

A revocation published while the request is in flight (between the admission and the response head) is never checked for that response. It streams until some other publish on the server, or the cookie's expiry. The WebSocket path and the terminal's loop check the table first and have no such gap.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_revocation_while_a_private_tunnels_answer -- --ignored
```

Reproduced by the auditor on `dfd24f0`. As first written: No test yet. The streaming application answers `/events` only after 3 seconds; Carol requests it; an administrator removes her tag during the wait; the stream must stop within 20 seconds. Control: without the removal it flows.

## What it should do

The first frame checks the table whatever the generation says (or the receiver is taken before the admission), so no publish between admission and head is missed.

## Fix

`8263ead`, `2933ef4`: the response watches for publishes from before its admission; a remote desktop checks access once it is reached.

## Verification

T06: reviewer verified (`turns/T06/REVIEW.md`); the auditor reran the gates and this finding's test on `3bd4470` (`turns/T06/VERDICT.md`).

T07, `c0a9c08`: the route is looked up again after subscribing to publishes, so no publish between the two is missed. T07: by reading (no test can reach the window); the reviewer checked every interleaving (`turns/T07/REVIEW.md`).
