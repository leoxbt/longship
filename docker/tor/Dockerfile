# The Docker version's Tor: Debian's own package and nothing else, for amd64 and arm64.
#
#   docker buildx build -t longship-tor:<tag> --load docker/tor
#
# It offers SOCKS on port 9050 to longship, which shares its private Docker network. There is
# no control port, and docker/compose.yaml publishes no port of it.
#
# The base is pinned by digest (the multi-arch index digest, verified 2026-12-24 with
# `docker buildx imagetools inspect debian:trixie-slim`); bump the tag AND the digest together.
# The tor package is not pinned: each build takes the newest one Debian has for this release.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
# The user has a fixed id of its own: the package's user gets whatever id is free, and a volume
# written under one id could not be read under the next.
RUN apt-get update && apt-get install -y --no-install-recommends tor \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 1000 torclient \
    && useradd --system --uid 1000 --gid torclient --home-dir /data --no-create-home \
         --shell /usr/sbin/nologin torclient \
    # A fresh volume mounted here takes this owner and mode.
    && install -d -o torclient -g torclient -m 0700 /data
COPY torrc /etc/tor/torrc
USER torclient
ENTRYPOINT ["/usr/bin/tor", "-f", "/etc/tor/torrc"]
