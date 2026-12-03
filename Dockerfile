# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Build: static musl binaries in the official Rust Alpine image.
# Run:   FROM scratch with just the binaries, a CA bundle (ACME needs to verify the CA's
#        HTTPS endpoint) and a writable /data owned by an unprivileged user.
#
#   docker build -t magicpipes .                         the server (the default)
#   docker build --target agent -t magicpipes-agent .    the agent alone, for containers and
#                                                        Kubernetes (docs/KUBERNETES.md)

# Images are named by tag and digest: the digest decides what is pulled, and the tag only says what
# it was (rust:1.99-alpine was Rust 1.99.1 on Alpine 3.24 when pinned; the first line's
# docker/dockerfile:1 is the build's own front end). The README's "CI and releases" says how to
# move a pin.
ARG RUST_IMAGE=rust:1.99-alpine@sha256:44819b27be4c97b0e4d7203bd2e02c4820f97700211b6a37fb4c246a2de59383

FROM ${RUST_IMAGE} AS build
# C toolchain for ring and bundled SQLite; ca-certificates is copied into the final image.
RUN apk add --no-cache musl-dev ca-certificates
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin magicpipesd --bin magicpipes \
 && mkdir -p /out \
 && cp target/release/magicpipesd target/release/magicpipes /out/
# Fail the build if the binaries are not fully static (scratch has no libc).
RUN for b in /out/*; do \
      if ldd "$b" 2>&1 | grep -q '=>'; then echo "$b is dynamically linked" >&2; exit 1; fi; \
    done
RUN mkdir -p /rootfs/data /rootfs/tmp && chmod 1777 /rootfs/tmp

# The agent, configured by its environment: MAGICPIPES_SERVER and MAGICPIPES_TOKEN the first time
# (or MAGICPIPES_CONFIG), MAGICPIPES_TUNNELS, MAGICPIPES_HEALTH_LISTEN. It trusts the public CAs
# it was built with, so it needs no CA bundle.
FROM scratch AS agent
COPY --from=build --chown=65532:65532 /rootfs/ /
COPY --from=build /out/magicpipes /usr/local/bin/
ENV MAGICPIPES_HOME=/data
USER 65532:65532
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/magicpipes", "agent", "run"]

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build --chown=65532:65532 /rootfs/ /
COPY --from=build /out/magicpipesd /out/magicpipes /usr/local/bin/
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    MAGICPIPESD_CONFIG=/etc/magicpipes/magicpipesd.toml
USER 65532:65532
VOLUME ["/data"]
EXPOSE 80 443 8443
ENTRYPOINT ["/usr/local/bin/magicpipesd"]
