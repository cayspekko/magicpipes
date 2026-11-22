# SEC-047 The `url` crate (2.5.8) has a published advisory, and `cargo deny check` fails

- **Severity**: Low (not reachable, by reading: only `lettre` uses the crate, for the operator's own mail server address, and nothing in the workspace calls `Url::origin()`; but the gate is the repository's rule)
- **Status**: verified (T05)
- **Found**: T05, by the gate (`cargo deny check` on `ddc51d4`, 2026-11-22; the advisory was published after T04's run)
- **Breaks**: `CLAUDE.md` "Dependencies: `cargo deny check` must pass" · ASVS V15 · Top 10:2025 A03 · CWE-1395
- **Attacker**: none traced
- **Where**: `Cargo.lock` (`url 2.5.8`, through `lettre 0.11.24` in `magicpipes-server`)

## What happens

RUSTSEC-2026-0592: a stack overflow in `Url::origin()` on nested `blob:` URLs. `cargo deny check` reports `advisories FAILED`.

## How to see it

```bash
cargo deny check          # advisories FAILED: RUSTSEC-2026-0592, url v2.5.8
```

## What it should do

`cargo deny check` passes: `url` at 2.5.9 or later by `cargo update -p url` (lock file only). If the update brings a new crate, license or source, that part is a proposal for the owner.

## Fix

`20a6876`: `Cargo.lock` only: `url` 2.5.9 and `form_urlencoded` 1.2.3. No new crate, license or source.

## Verification

T05: `cargo deny check` passes, run by the auditor on `bbbe17e`.
