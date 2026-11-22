# SEC-033 In a browser without Fetch Metadata, a sibling's form still signs a visitor out of a tunnel

- **Severity**: Info (SEC-021's remainder for older browsers, such as Safari before 16.4)
- **Status**: verified (T04); `needs-bench` on Linux
- **Found**: T04, by test (candidate T04-2; lead LR-19)
- **Breaks**: ISO-B3 · ASVS 3.5.1 · CWE-352
- **Attacker**: any page visited in such a browser
- **Where**: `crates/magicpipes-server/src/data/gate.rs:271-276` (no `Sec-Fetch-Site` counts as a
  client that isn't a browser, whatever `Origin` says)

## What happens

A `POST /.magicpipes/logout` with `Origin: https://evil.<base>` and no `Sec-Fetch-Site` clears
the tunnel cookie.

## How to see it

```bash
cargo test --locked -p magicpipes-cli --test trust without_fetch_metadata_a_siblings_post -- --ignored
```

## What it should do

Without `Sec-Fetch-Site`, an `Origin` that names another origin is refused; a request with
neither header is a client that isn't a browser.

## Fix

`1104194`: without `Sec-Fetch-Site`, a sign-out needs an `Origin` equal to the tunnel's own; `null` and other origins get the page with the button; no `Origin` is a client that isn't a browser. The sign-out page's `Referrer-Policy` is now `same-origin`.

## Verification

T04: reviewer verified (`turns/T04/REVIEW.md`); the auditor reran the gates and this finding's test on `8765a58` (`turns/T04/VERDICT.md`). A browser that sends neither header on a cross-site form (Firefox before 70) still counts as no browser; that is as far as headers go.
