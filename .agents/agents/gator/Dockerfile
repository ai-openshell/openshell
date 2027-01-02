# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# The launcher prepends scripts/agents/factory-base.Dockerfile.
FROM factory-base AS system

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /sandbox

# Core system dependencies required by the gator workload.
# iproute2: network namespace management (ip netns, veth pairs)
# iptables: legacy bypass detection (kept for transition)
# nftables: bypass detection; log + reject rules for direct connection diagnostics
# dnsutils: dig, nslookup
RUN apt-get update && apt-get install -y --no-install-recommends \
        dnsutils \
        iproute2 \
        iptables \
        nftables \
        iputils-ping \
        net-tools \
        netcat-openbsd \
        openssh-sftp-server \
        procps \
        traceroute \
        build-essential \
        git \
        jq \
        less \
        ripgrep \
        vim-tiny \
        nano \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd -r supervisor && useradd -r -g supervisor -s /usr/sbin/nologin supervisor && \
    groupadd -r sandbox && useradd -r -g sandbox -d /sandbox -s /bin/bash sandbox

FROM system AS devtools

# Pin the GitHub CLI deb without adding another live repository.
RUN arch="$(dpkg --print-architecture)" && \
    case "$arch" in \
        amd64) digest=76a64c047e63e296c7dc193ec56918dd852b6da8f1dbeeab5e60eb1faed01b7f ;; \
        arm64) digest=dc79baf37de1cd59e48ea51176ab2e2f86822da14fc1f7aec7a9c5f6792843ac ;; \
        *) exit 1 ;; \
    esac && \
    curl -fsSL --retry 3 "https://cli.github.com/packages/pool/main/g/gh/gh_2.108.0_${arch}.deb" -o /tmp/gh.deb && \
    echo "$digest  /tmp/gh.deb" | sha256sum -c - && \
    dpkg -i /tmp/gh.deb && rm /tmp/gh.deb && \
    npm install -g npm@11.11.0

ARG CODEX_VERSION=latest
RUN npm install -g "@openai/codex@${CODEX_VERSION}" && \
    (npm cache clean --force >/dev/null 2>&1 || true) && \
    codex --version

# Provider profiles include both /usr/bin and /usr/local/bin variants for common
# tools. Create the /usr/local/bin aliases in this image so sandbox symlink
# resolution does not warn about missing alternate paths during policy reloads.
RUN ln -sf /usr/bin/gh /usr/local/bin/gh && \
    ln -sf /usr/bin/git /usr/local/bin/git && \
    ln -sf /usr/bin/codex /usr/local/bin/codex

FROM devtools AS final

ENV PATH="/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin"

RUN mkdir -p /etc/openshell
COPY policy.yaml /etc/openshell/policy.yaml
COPY bin/gh /usr/local/bin/gh-gator
COPY bin/review-feedback-ledger /usr/local/bin/review-feedback-ledger
COPY bin/resolve-gator-review-threads /usr/local/bin/resolve-gator-review-threads
COPY bin/validate-review-findings /usr/local/bin/validate-review-findings
COPY bin/approve-gator-workflow /usr/local/bin/approve-gator-workflow
COPY bin/review-team /usr/local/bin/review-team
RUN rm -f /usr/local/bin/gh && \
    cp /usr/local/bin/gh-gator /usr/local/bin/gh && \
    chmod 755 /usr/local/bin/gh /usr/local/bin/review-feedback-ledger \
        /usr/local/bin/resolve-gator-review-threads \
        /usr/local/bin/validate-review-findings /usr/local/bin/approve-gator-workflow \
        /usr/local/bin/review-team

RUN printf 'export PATH="/usr/local/bin:/usr/local/sbin:/usr/bin:/usr/sbin:/bin:/sbin"\nexport PS1="\\u@\\h:\\w\\$ "\n' \
        > /sandbox/.bashrc && \
    printf '[ -f ~/.bashrc ] && . ~/.bashrc\n' > /sandbox/.profile && \
    chown -R sandbox:sandbox /sandbox

USER sandbox

ENTRYPOINT ["/bin/bash"]
