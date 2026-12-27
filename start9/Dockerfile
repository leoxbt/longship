# longship runtime image for StartOS and the Docker version, for amd64 and arm64
# (.github/workflows/image.yml publishes both).
#
# Build from the REPO ROOT (the Rust workspace is the build context):
#   docker buildx build --platform linux/amd64 -f start9/Dockerfile \
#     --build-arg GIT_COMMIT="$(git rev-parse HEAD)$(git diff --quiet || echo '-dirty')" \
#     -t longship:dev --load .
#
# The vendored SQLCipher+OpenSSL build (D1) makes the binary self-contained —
# never switch the image to a system SQLCipher.
#
# Base images are pinned by digest (the multi-arch index digests, verified
# 2026-08-27 with `docker buildx imagetools inspect <tag>`); bump the tag AND the
# digest together. `--locked` refuses a Cargo.lock that drifted from Cargo.toml.
FROM rust:1.97-slim-bookworm@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc g++ make perl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY . .
ARG TARGETPLATFORM
# The target cache is shared by every checkout that builds on one computer, all at /build.
# `locked` keeps another build from replacing the binary before the copy, and the touch keeps
# cargo from taking another checkout's newer build of our own crates for this one.
RUN --mount=type=cache,id=cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cargo-target-${TARGETPLATFORM},target=/build/target,sharing=locked \
    find crates -type f -exec touch {} + \
    && cargo build --release -p longship --locked \
    && cp target/release/longship /longship \
    && grep -m1 '^version' Cargo.toml | cut -d'"' -f2 > /longship-version

FROM debian:bookworm-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171
# Provenance: the commit this image was built from, readable inside the running
# container (`start-cli package attach longship -n longship -- cat /etc/longship-release`),
# so a shipped s9pk can be tied back to the source it was built from.
ARG GIT_COMMIT=unknown
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    # Unprivileged runtime user (M16). The StartOS package chowns its data volume
    # to this user in a root oneshot before the daemon starts.
    && groupadd --system --gid 1000 longship \
    && useradd --system --uid 1000 --gid longship --home-dir /data --no-create-home \
         --shell /usr/sbin/nologin longship \
    # A fresh Docker volume mounted here takes this owner and mode (the Docker version); without
    # the folder it would be root's and longship could not start.
    && install -d -o longship -g longship -m 0700 /data
COPY --from=builder /longship /usr/local/bin/longship
COPY --from=builder /longship-version /tmp/longship-version
RUN printf 'longship %s\ncommit %s\n' "$(cat /tmp/longship-version)" "$GIT_COMMIT" \
        > /etc/longship-release \
    && rm /tmp/longship-version
USER longship
ENTRYPOINT ["/usr/local/bin/longship"]
