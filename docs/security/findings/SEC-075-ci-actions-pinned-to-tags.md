# SEC-075 The release pipeline trusts mutable tags: actions, the build cache and base images

- **Severity**: Low (a missing layer of defence: a compromised action, cache or base image would reach signed binaries and images; no path shown)
- **Status**: listed for the owner: a workflow can't be run or tested here, pinning by commit needs lookups this audit may not make, and changes to CI and release scripts are the owner's
- **Found**: T07, by reading (lead L35)
- **Breaks**: OWASP CI/CD Security Top 10: CICD-SEC-3 (dependency chain abuse), CICD-SEC-9 (artifact integrity) · Top 10:2025 A03, A08 · ASVS 15.1.x · CWE-829, CWE-494
- **Attacker**: someone who compromises a third-party action's repository, a main-branch CI run's cache, or a base image tag
- **Where**: `.github/workflows/ci.yml`, `.github/workflows/release.yml`: every action is pinned to a tag or branch (`actions/checkout@v4`, `Swatinem/rust-cache@v2`, `dtolnay/rust-toolchain@1.99` and others), none to a commit, including those that build the signed binaries; `rust-cache` in the release build restores caches written by main-branch CI; `Dockerfile:13`, `docker/Dockerfile.release:11` use `alpine:3` and other bases by tag; images are pushed by tag and not signed; no SBOM or provenance attestation; images carry no third-party license files, while the archives do

## What happens

By reading only. Good: no `pull_request_target`, least-privilege permissions, the signing key only in the `publish` job behind the `release` environment, a signed manifest with SHA-256 and sizes that the agent checks.

## How to see it

By reading: `grep -n 'uses:' .github/workflows/*.yml`.

## What it should do

Proposals: pin every action to a commit; no restored cache in release builds; base images by digest; an SBOM and a provenance attestation with each release; signed images; third-party licenses in the images too.

## Fix

## Verification
