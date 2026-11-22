# SEC-035 A streaming response from a private tunnel outlives revocation and the cookie's expiry

- **Severity**: Low (needs a cookie held before the revocation; SEC-032's sibling for ordinary responses)
- **Status**: verified (T05) for a revocation after the response began; what the fix left is SEC-048. `needs-bench` on Linux
- **Found**: T04, by the reviewer (candidate T04-R-2); the auditor read the path
- **Breaks**: ISO-I6 · ASVS 8.3.2, 7.4.1 · CWE-613
- **Attacker**: someone who held a private tunnel's cookie briefly, or a visitor whose tag was removed
- **Where**: `crates/magicpipes-server/src/data/proxy.rs`: `revoked` is started only for a `101`
  response; an ordinary response's body (`Sending`, `Holding`) is streamed with no re-check, and
  `body_idle_timeout_secs` is off by default and counts idle time only

## What happens

A `text/event-stream`, a log tail or an endless download from a private tunnel's application
keeps flowing after the visitor's tag is removed, the account is disabled, "sign out everywhere",
or the cookie's expiry, for as long as the application sends. WebSockets end (T02, SEC-032).

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust a_streaming_response_from_a_private_tunnel -- --ignored
```

Reproduced by the auditor on `ddc51d4`. As first written: No test yet. An application on a private tunnel that writes a line every 200 ms; Carol reads it
with her cookie; an administrator removes her tag. Today the lines keep coming. Controls: her
next request is refused; a public tunnel's stream goes on.

## What it should do

A response still being sent from a private tunnel ends when a WebSocket would: on a publish that
no longer admits the visitor, and at the cookie's expiry. Without a task or timer per ordinary
request that finishes at once: measured with `scripts/bench`, as a data-path change.

## Fix

`573aed0`, `17528b6`: a private tunnel's response body checks, for each frame it passes on, the cookie's expiry and, when the route table changed, whether the visitor is still admitted; if not, the connection closes. No task or timer. A response that began while the tunnel was public runs to its end (for the owner).

## Verification

T05: reviewer verified (`turns/T05/REVIEW.md`); the auditor reran the gates and this finding's test on `bbbe17e` (`turns/T05/VERDICT.md`). The benchmark's tunnels are public, so the per-frame check on private ones is unmeasured.
