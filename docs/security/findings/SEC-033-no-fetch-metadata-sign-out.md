# SEC-033 In a browser without Fetch Metadata, a sibling's form still signs a visitor out of a tunnel

- **Severity**: Info (SEC-021's remainder for older browsers, such as Safari before 16.4)
- **Status**: open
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

## Verification
