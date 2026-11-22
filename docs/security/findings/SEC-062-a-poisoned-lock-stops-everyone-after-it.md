# SEC-062 A panic under a shared lock stops everyone after it until a restart

- **Severity**: Info (defence in depth: no remote input was found that panics under these locks, and 19 mutation tests of the parsers found no panic)
- **Status**: open
- **Found**: T06, by test (candidate T06-35; lead L34)
- **Breaks**: ISO-Q6 (what one panic takes down is bounded) · ASVS 16.5.x (failing safely) · CWE-667
- **Attacker**: none found
- **Where**: `.lock().unwrap()` on `std` locks that requests reach: `mgmt/mod.rs` `FailureLimiter` (every credential check), `control/registry.rs` and `control/mod.rs` `state` (every registration and publish), `control/device.rs`, `control/users.rs` `AccountLimiter`, `control/email.rs`, `listen.rs` `PerClient` (every accepted connection), `data/pool.rs`, `certs/mod.rs` (every TLS handshake), `certs/acme.rs`, `certs/provided.rs`, `oidc.rs`, core `mux.rs`; the full list is in `turns/T06/TESTS.md`, T06-35. Others already recover with `into_inner`

## What happens

After a deliberate panic while holding the lock, the next caller panics too: every credential check, every registration, every device login, until the server restarts. A handler's panic is a 500, so the server stays up with the feature gone.

## How to see it

```bash
cargo test --locked -p magicpipes-server --bin magicpipesd a_panic_under_the -- --ignored
```

## What it should do

A lock whose data stays usable after an interrupted update (counters, caches, tables that are replaced whole) is taken with recovery, as `data/mod.rs` and the store already do; for a lock where that isn't safe, the reason is written beside it. The three tested locks recover.

## Fix

## Verification
