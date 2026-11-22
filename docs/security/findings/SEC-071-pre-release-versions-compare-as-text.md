# SEC-071 Pre-release versions compare as text: `-rc.10` sorts before `-rc.9`

- **Severity**: Low (a machine on rc.10 is offered the signed rc.9 as newer; forcing it needs control of the release source and a genuinely signed older pre-release)
- **Status**: verified (T07)
- **Found**: T07, by test (candidate T07-20; lead LR-38 from T05's review)
- **Breaks**: ISO-A1 ("installs only a signed, newer release") · ASVS 15.2.x · CWE-1284
- **Attacker**: someone who controls a release source (a mirror, `MAGICPIPES_RELEASE_SOURCE`); otherwise a correctness bug
- **Where**: `crates/magicpipes-core/src/release.rs:182` (`a.cmp(b)` on the pre-release text), used by `upgrade::Offer::of` (`core/src/upgrade.rs:97`)

## What happens

`0.3.0-rc.10 < 0.3.0-rc.9`. The release workflow signs any `v*` tag, pre-releases included; the default `latest` source skips them.

## How to see it

```bash
cargo test --locked -p magicpipes-core --lib a_tenth_release_candidate -- --include-ignored
```

## What it should do

Pre-release identifiers compare as SemVer says: numeric ones as numbers, a release above its pre-releases.

## Fix

`c2b19f4`: pre-release identifiers compare as SemVer says. An old agent compares as before.

## Verification

T07: reviewer verified (`turns/T07/REVIEW.md`); the auditor reran this finding's test on `c3310ae` (`turns/T07/VERDICT.md`).
