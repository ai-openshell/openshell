# syntax=docker/dockerfile:1
# SPDX-License-Identifier: Apache-2.0

FROM docker.io/library/ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b AS factory-base
# Bootstrap TLS before the first apt update. Ubuntu verifies the archive signature.
COPY --from=docker.io/library/alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
RUN printf '%s\n' \
        'Types: deb' \
        'URIs: https://snapshot.ubuntu.com/ubuntu/20261231T000000Z/' \
        'Suites: noble noble-updates noble-security' \
        'Components: main universe' \
        'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
        > /etc/apt/sources.list.d/ubuntu.sources && \
    printf '%s\n' 'APT::Update::Error-Mode "any";' 'APT::Get::Always-Include-Phased-Updates "true";' \
        > /etc/apt/apt.conf.d/99factory

# launch.sh and supervisor.sh both require Node, even for native harnesses.
# NodeSource is outside the Ubuntu archive. Pin the deb, not its live index.
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y --no-install-recommends && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl && \
    arch="$(dpkg --print-architecture)" && \
    case "$arch" in \
        amd64) digest=384f24b2dc3cf55adcfc940e4859589bf620e2f301bd41211d80a9ea2b3a3a2d ;; \
        arm64) digest=e04ee5cb025493fbf766af7d52429250b335831dcbb1de404e28897f05abe8ea ;; \
        *) exit 1 ;; \
    esac && \
    curl -fsSL --retry 3 "https://deb.nodesource.com/node_22.x/pool/main/n/nodejs/nodejs_22.24.0-1nodesource1_${arch}.deb" -o /tmp/nodejs.deb && \
    echo "$digest  /tmp/nodejs.deb" | sha256sum -c - && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends /tmp/nodejs.deb && \
    rm -rf /tmp/nodejs.deb /var/lib/apt/lists/*
