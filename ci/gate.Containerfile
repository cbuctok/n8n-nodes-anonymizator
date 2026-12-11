# The image for `make check-remote`: Node.js and the tools the shared runner
# needs, nothing of the repo itself. The runner (infra/scripts/remote-gate.sh)
# builds it on the gate node and mounts the synced working tree at run time, so
# a source change never rebuilds anything; only this file does. node_modules
# comes from the runner's prefetch step (`npm ci`, with network); the run
# itself has no network.
#
# The base is the digest-pinned image the other gate images already use (no
# new registry, layers shared). Node.js comes from nodejs.org, pinned by version
# AND SHA-256 (SHASUMS256.txt); bump both together. Node 22 runs the suite with
# the native ML-KEM cases skipped (docs/agents/testing.md).
#
# No `# gate-input:` lines: the build context is this file alone.

ARG BASE_IMAGE=python:3.12-slim@sha256:1148dbb014615300fa7e713b2f94f550c0d1c69780c0805f84f093ceee34dd0b
FROM ${BASE_IMAGE}

ARG DEBIAN_FRONTEND=noninteractive

# make: the gate is a make target. git: the runner snapshots the synced tree
# into a throwaway repo first. iproute2 (+ setpriv, from util-linux in the
# base): the prefetch blackholes private ranges as root, then drops to the
# tree's owner. curl + xz-utils: the Node.js tarball.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils make git iproute2 \
    && command -v setpriv \
    && rm -rf /var/lib/apt/lists/*

ARG NODE_VERSION=22.23.4
ARG NODE_SHA256=1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce
RUN curl -fsSLo /tmp/node.tar.xz \
        "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
    && echo "${NODE_SHA256}  /tmp/node.tar.xz" | sha256sum -c - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner \
    && rm /tmp/node.tar.xz \
    && node --version && npm --version

# Non-root, uid 1000 (with --userns=keep-id the files the gate writes in the
# mounted tree stay the build user's). The runner mounts a cache volume on each
# of these; existing mountpoints give a fresh volume a writable owner.
RUN groupadd -g 1000 tester && useradd -m -u 1000 -g 1000 -s /bin/bash tester \
    && mkdir -p /cache/gomod /cache/gobuild /cache/uv /cache/npm /cache/playwright /cache/xdg \
    && chown -R 1000:1000 /cache
USER tester

# The runner sets HOME, the cache dirs and, for the run, npm_config_offline=true.
ENV PATH=/usr/local/bin:/usr/bin:/bin \
    npm_config_update_notifier=false \
    npm_config_fund=false
