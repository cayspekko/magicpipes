# SEC-038 On a name's next private tunnel, the previous holder's worker reads who visited from the 403

- **Severity**: Info (an email address, once per visitor; part of SEC-012's remainder)
- **Status**: verified (T05); `needs-bench` on Linux (the refusal branch only)
- **Found**: T04, by the reviewer (candidate T04-R-5, on SEC-027's fix)
- **Breaks**: ISO-B5 · CWE-200
- **Attacker**: T2 Mallory, who held the name publicly between Alice's private tunnel (which Carol
  used) and her own private tunnel that doesn't admit Carol, with a service worker from the
  public period
- **Where**: `crates/magicpipes-server/src/data/gate.rs` `check`: a cookie from the name's earlier
  tunnel, of someone who may not use this one, gets the 403 "You're signed in as …" before the
  `service-worker` update check, so the worker isn't replaced and its `fetch('/')` reads the page

## What happens

SEC-027's fix keeps one use for an earlier tunnel's cookie: saying who asks, to refuse them with
the 403 that the T01 test `a_released_name_hands_its_next_holder_nothing` asserts. That page
names the visitor, and the worker Mallory left on the origin can read it. The response clears
the cookie, so it happens once.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_cookie_from_a_names_earlier_tunnel_names_nobody -- --ignored
```

Reproduced by the auditor on `ddc51d4`. As first written: No test yet. The `Reader` worker of `scripts/browser-isolation.mjs` with Mallory's second tunnel
private and Carol not admitted: today it reads `signed in as carol@example.com`.

## What it should do

A cookie from another tunnel names nobody in what is sent back: the visitor is treated as not
signed in (the sign-in, which replaces a worker), or the refusal doesn't carry the address.

## Fix

`b4c249b`: a cookie from the name's earlier tunnel gets a refusal that names nobody.

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`).
