# SEC-086 `curve25519-dalek` 5.0.0 has a published advisory, and `cargo deny check` fails

- **Severity**: Low (not reachable as built, by the fixer's reading: the affected AVX-512 backend is compiled only with target flags this project doesn't set; the reviewer did not check the build flags. The crate signs the SSH user certificates, so a wrong result would matter there. The gate is the repository's rule)
- **Status**: verified (T08)
- **Found**: T08, by the gate (`cargo deny check` in the fixer's run; RUSTSEC-2026-0620 was published during the turn)
- **Breaks**: `CLAUDE.md` "Dependencies: `cargo deny check` must pass" · ASVS 15.2.1 · Top 10:2025 A03 · CWE-1395
- **Attacker**: none traced
- **Where**: `Cargo.lock` (`curve25519-dalek 5.0.0`, in `magicpipes-server` only, through `russh`, `ed25519-dalek` and `ssh-key`; FIXES.md says both binaries, which the reviewer corrected with `cargo tree -i`)

## What happens

RUSTSEC-2026-0620: a wrong result from the crate's AVX-512 backend. `cargo deny check` reports `advisories FAILED`.

## How to see it

```bash
git checkout 4410997 -- Cargo.lock && cargo deny check   # fails; restore with: git checkout HEAD -- Cargo.lock
```

## What it should do

The lock file names a version without the advisory.

## Fix

`8ff71d4` (T08): `cargo update -p curve25519-dalek` to 5.1.0. Only that entry and its checksum change; no manifest, `deny.toml`, license or source changes.

## Verification

T08: `cargo deny check` passes in the auditor's run on `31b9b38` (advisories, bans, licenses, sources ok) and in the reviewer's; the reviewer read the lock file's diff. The workspace tests, the SSH certificate tests among them, pass on the new version.
