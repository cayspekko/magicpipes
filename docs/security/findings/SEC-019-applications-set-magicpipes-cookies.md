# SEC-019 An application can set MagicPipes' own cookies on its tunnel host

- **Severity**: Low by itself; a step of SEC-012
- **Status**: verified (T03); `needs-bench` on Linux
- **Found**: T02, by review (candidate T02-R-3); no test yet
- **Breaks**: ISO-I5, ISO-B4 · ASVS 3.3.3 · CWE-565
- **Attacker**: T3: an application, or Mallory's public application on a name that will change hands
- **Where**: `crates/magicpipes-server/src/data/proxy.rs` `clean_response_headers` (about `:611`)
  and `data/gate.rs` `keep_cookies_to_the_tunnel` (about `:214`) don't look at cookie names;
  `data/gate.rs` `exchange` (about `:305`) checks only that a state cookie of the nonce's name exists

## What happens

By the reviewer's reading (not yet run): an application's `Set-Cookie: __Host-mp_state_N=1;
Max-Age=...` or `__Host-mp_tunnel=...` passes to the browser. So a public application can leave a
long-lived sign-in state cookie for a nonce it chose, for when the name turns private (a step of
SEC-012), and a private application can clear or replace its visitor's tunnel cookie, or sign the
visitor in as the application's owner with the owner's own cookie value.

## How to see it

No test yet (T03 writes it): `evil-app` answers with those `Set-Cookie`s; assert the client never
receives a cookie named `__Host-mp_*` from an application's response. And: a state cookie whose
value the server didn't issue is refused at the exchange.

## What it should do

Applications' `Set-Cookie` headers for MagicPipes' own names are dropped, and the sign-in state
cookie's value is one only the server can make (bound to its nonce), which the exchange checks.

## Fix

`225bb99`: `Signer::state(host, nonce)` is the state cookie's value and the exchange compares it; `drop_our_set_cookies` drops applications' `Set-Cookie` for `__Host-mp_*` names on every proxied response.

## Verification

T03: reviewer verified (`turns/T03/REVIEW.md`); the auditor reran the gates and this finding's test on `50b2ffd` (`turns/T03/VERDICT.md`).
