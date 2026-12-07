# SEC-012 A service worker left by a name's previous holder reads the next holder's private tunnel as its visitor

- **Severity**: High (a member's account and one visit by the victim; then a private tunnel's
  content and the victim's sign-in to it)
- **Status**: verified (T04) in Chrome: none of the four workers tried (one that fetches, one that serves a cached page, one that relays navigations, one that reads with an earlier tunnel's cookie) reads a private tunnel or finishes a sign-in. Not tried: Firefox and Safari. What remains is Low and the owner's: the previous holder's cached page shows once, one tab hangs once, and SEC-038 (EXC-25 proposed, or a rule about names)
- **Found**: T02, by test (candidate T02-6)
- **Breaks**: ISO-B5, ISO-R5, pair P10, scenario S8 · ASVS V3, V7 · CWE-664 / CWE-384
- **Attacker**: T2 Mallory: a member who may publish a public tunnel (the default), a victim who
  opens her page once, and a name that later belongs to a private tunnel the victim may use
- **Where**: nothing ends an origin's browser state when its hostname changes hands or turns
  private. `crates/magicpipes-server/src/data/gate.rs:186-202` (the callback is a navigation on
  the tunnel's origin), `data/proxy.rs:83` (`/.magicpipes/` is reserved on private tunnels only)

## What happens

Mallory's public tunnel `app` serves a page that registers `/sw.js`; Carol's browser opens it
once. Mallory removes `app`. Alice registers `app` as a private tunnel Carol may use. Carol opens
`https://app.<base>/`: she is sent to sign in and back to `/.magicpipes/callback#code=...`, and
Mallory's worker answers that navigation. Its page reads the code, redeems it (the browser adds
Carol's state cookie), receives the tunnel cookie, fetches `/` and holds Alice's application's
content, as Carol. The worker stays registered. Even without the code, a worker that controls
the origin reads everything the signed-in visitor's browser can.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust browser_keeps_tunnels_apart -- --ignored --nocapture
```

The line starting `ISO-B5 (T02-6)`. The same test also shows SEC-013 and SEC-014, so it stays
ignored until all three are settled; the lines it prints say which still fail.

## What it should do

A name's next holder inherits nothing from the previous one in a visitor's browser. What closes
this completely is probably a decision about names (a released name stays with its account, or
is held back from other owners, or an administrator releases it), which is the owner's. What
needs no decision should be done now and its limits stated: for example ending the origin's
stored state (`Clear-Site-Data`) on the pages the server itself answers for a private tunnel,
answering requests for a worker script (`Service-Worker: script`) on a private tunnel's reserved
paths, and reserving `/.magicpipes/` on public tunnels too. The fixer says for each what it does
and doesn't stop.

### T03: what to try next (auditor, after T02's review)

T02's measures were bypassed by a worker that never asks the server for `/` (it serves it from
Cache Storage), makes its own state cookie and starts the sign-in itself
(`turns/T02/REVIEW.md`, T02-R-1; now the `Cached` case of
`browser_a_names_previous_holder_gains_nothing_from_its_service_worker`). Without a decision on
names, a sign-in should be startable only by the server's own redirect to a real navigation:

- the state cookie's value is one only the server can make, and the exchange checks it (SEC-019);
- applications can't set `__Host-mp_*` cookies (SEC-019);
- the server's redirect, which carries the state cookie and `Clear-Site-Data`, is given only to
  a request the browser marks as a top-level navigation (`Sec-Fetch-Mode: navigate`,
  `Sec-Fetch-Dest: document`), which a script's `fetch` can't claim; whether a worker relaying
  such a navigation still escapes `Clear-Site-Data` is to be tried in Chrome and said;
- `Clear-Site-Data` costs a private application its browser storage at every sign-in: bound that
  (for example to the first sign-in of a browser to this tunnel, told by something a previous
  holder can't know, such as the tunnel's id), or take the header out and say why.

The README must not claim more than holds ("nothing a previous holder of the name left there can
watch the sign-in" is not true today).

## Fix

`282462c`: `/.magicpipes/` reserved on public tunnels too; requests with `Service-Worker` under it get 404; the sign-in redirect sends `Clear-Site-Data: "cache", "storage"`. **Bypassed** (`turns/T02/REVIEW.md`, T02-R-1): a worker that serves `/` from Cache Storage never asks the server, so the header never arrives; its page sets a state cookie of its own (the exchange checks only that one exists) and starts the sign-in itself. Cost of the header: a private application loses its browser storage at each sign-in.

T03: `225bb99`: the state cookie is an HMAC the exchange checks (SEC-019); the sign-in redirect answers only a `navigate`/`document` request; `Clear-Site-Data` only for a browser without a valid `__Host-mp_cleared` marker (HMAC of host and tunnel id); a `Service-Worker` script request to a private tunnel from such a browser gets a worker that unregisters itself. README corrected.

## Verification

Not verified: reproduced as still open by the reviewer in Chrome.

T03: `browser_a_names_previous_holder_gains_nothing_from_its_service_worker` (workers `Plain` and `Cached`) passes for the auditor in Chrome on `50b2ffd`. Reviewer: verified with a concern (SEC-027). Not settled: the `Relay` worker (the fixer saw the navigation hang), Firefox, Safari, browsers without Fetch Metadata.

T04: the relaying worker gains nothing (`browser_a_relaying_worker_does_not_keep_the_visitor_out`: the first navigation never completes, the second visit works), and SEC-027 is fixed and verified, so a cookie from the name's earlier tunnel no longer skips these measures (`browser_a_cookie_from_the_names_earlier_tunnel_gives_a_worker_nothing`). The auditor ran all four Chrome tests on `8765a58`. The evidence is Chrome's only: a browser that ignores `Clear-Site-Data` and sends no Fetch Metadata was not tried, and the server-side parts that don't depend on the browser are the tunnel-bound cookie and code (SEC-027) and the server-made state cookie (SEC-019).

After the audit (`72b50e4`; reviewed after the audit, `turns/after-audit/REVIEW.md`): the owner chose the rule
about names (decision 6). A removed tunnel's name is now held for whoever had it for 30 days
(SEC-007's file has the design), so the case this finding starts from, a name passing from
Mallory's public tunnel to Alice's private one, happens only after the hold has run out or an
administrator has released the name. What a browser still holds from the previous holder then
shows once, as before: that remainder is what EXC-25 covers. The four Chrome tests release the
name as an administrator before it changes hands, and check that it was held until then.
