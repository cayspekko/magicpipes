# SEC-075 The release pipeline trusts mutable tags: actions, the build cache and base images

- **Severity**: Low (a missing layer of defence: a compromised action, cache or base image would reach signed binaries and images; no path shown)
- **Status**: pinned after the audit (`7ff98fa`, 2026-12-03, the owner's decision 10: "pin now, sign later"); not proven by a run: a workflow only runs on GitHub, which needs a push, and that is the owner's to make. Later work, not started: an SBOM, a provenance attestation, signed images, third-party licenses in the images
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

`7ff98fa`, after the audit. Pinning only.

Each action is named by the commit its tag pointed to on 2026-12-03, with the tag kept in a comment. Looked up with `git ls-remote` from each action's public repository (for an annotated tag, the commit it points to, not the tag object):

| Action | Was | Commit | That commit is also |
|---|---|---|---|
| `actions/checkout` | `v4` | `11d5960a326750d5838078e36cf38b85af677262` | `v4.4.0` |
| `dtolnay/rust-toolchain` | `1.99` (a branch) | `263313d2989f864a2b8613f97277288638e7d8f8` | the branch's head; its `action.yml` installs Rust 1.99.1 |
| `Swatinem/rust-cache` | `v2` | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` | `v2.9.3` |
| `docker/setup-buildx-action` | `v4` | `f87e5991a6d7451dcb8d9637bfbc97413f497069` | `v4.4.1` |
| `actions/download-artifact` | `v4` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | `v4.3.0` |
| `actions/upload-artifact` | `v4` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | `v4.6.2` |
| `actions/cache` | `v6` | `55cc8345863c7cc4c66a329aec7e433d2d1c52a9` | `v6.1.0` |
| `reproducible-containers/buildkit-cache-dance` | `v3` | `5422eac04292c961a382e0f584ea0f03ad9da723` | `v3.4.0` |
| `EmbarkStudios/cargo-deny-action` | `v2` | `bb119f768ea239e765aeaef5769558d4f21213aa` | `v2.1.5` |

The build cache: `release.yml`'s `build` job, which compiles what is signed and published, no longer runs `Swatinem/rust-cache`. The `images` job never had a cache. The release's `test` job keeps it, since nothing it compiles is shipped; `ci.yml`'s caching is unchanged.

Images are named by tag and digest (the digest of the index for all platforms, from Docker Hub's registry API on 2026-12-03):

| Where | Image | Digest | Was then |
|---|---|---|---|
| `Dockerfile` (`RUST_IMAGE`) | `rust:1.99-alpine` | `sha256:44819b27be4c97b0e4d7203bd2e02c4820f97700211b6a37fb4c246a2de59383` | Rust 1.99.1, Alpine 3.24 |
| `docker/Dockerfile.release` (`BASE`) | `alpine:3` | `sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf` | 3.24.4 |
| both, first line (`# syntax=`) | `docker/dockerfile:1` | `sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183` | built 2026-11-11 |

The `# syntax=` line isn't a base image, and the audit didn't list it. It is pinned with them because it names the program that reads the Dockerfile, pulled by tag on every build. The `Dockerfile`'s build argument `RUST_VERSION` became `RUST_IMAGE`, the whole reference: beside a digest a tag decides nothing, so a version argument would have changed nothing.

The README's "CI and releases" says how to move a pin.

What pinning does not cover, by reading, and left as it is:

- Inside pinned actions: `docker/setup-buildx-action` starts a BuildKit container from buildx's default image, a tag, with the `buildx` already on the runner; `EmbarkStudios/cargo-deny-action` builds its own image on each run (its base is by digest; its `apk add` and its download of `cargo-deny` by version are not checked against a digest).
- Packages installed while building: `apk add` in the `Dockerfile`, `apt-get install musl-tools` in the release build, and the toolchain `rustup` downloads.
- The runners themselves: `ubuntu-24.04`, `macos-15` and `windows-2022` are names GitHub moves to new images.
- The cache the release's `test` job and CI restore: it can decide whether tests pass, not what ships.
- Images are still pushed by tag and not signed; no SBOM or provenance; no license files in the images (decision 10: later work).

## Verification

**Not proven by a run.** Nothing was pushed, tagged or triggered, and no image could be pulled on the machine this was written on, so no workflow and no Dockerfile has run with these pins.

What was checked, on 2026-12-03:

- Both workflow files parse as YAML, and every `uses:` in them is `owner/name@` followed by 40 hexadecimal characters (a script over both files).
- Each commit was read back from its repository's tags: the table's last column is the release tag that names the same commit.
- `dtolnay/rust-toolchain`'s `action.yml` at the pinned commit was read: it installs `1.99.1` with no `toolchain` input, as the branch did.
- Each digest's image was read from the registry: its platforms include `linux/amd64` and `linux/arm64`, and the Rust image's configuration says `RUST_VERSION=1.99.1`.
- The three gates pass on `7ff98fa` (macOS, Rust 1.99.1): `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace` and `cargo deny check`. They don't read the workflows or the Dockerfiles, so they show only that nothing else changed.

What proves it: `ci.yml` on the first push (all four jobs; the `Docker images` job is the only run of the `Dockerfile`), and a dry run of `release.yml` ("Run workflow"), whose `Images` job is the only run of `docker/Dockerfile.release` and whose four `Build` jobs now start with no cache and must finish inside their 45 minutes.
