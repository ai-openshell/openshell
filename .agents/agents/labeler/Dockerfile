# SPDX-License-Identifier: Apache-2.0
FROM docker.io/library/ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl python3 jq iproute2 iptables nftables openssh-sftp-server && rm -rf /var/lib/apt/lists/*
RUN groupadd -r supervisor && useradd -r -g supervisor -s /usr/sbin/nologin supervisor && \
    groupadd -r sandbox && useradd -r -g sandbox -d /sandbox -s /bin/bash sandbox
RUN curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && \
    apt-get install -y --no-install-recommends nodejs && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://cli.github.com/packages/githubcli-archive-keyring.gpg -o /usr/share/keyrings/githubcli-archive-keyring.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/githubcli-archive-keyring.gpg] https://cli.github.com/packages stable main" > /etc/apt/sources.list.d/github-cli.list && \
    apt-get update && apt-get install -y --no-install-recommends gh && rm -rf /var/lib/apt/lists/*
ARG CLAUDE_VERSION=2.1.118
RUN npm install -g @anthropic-ai/claude-code@${CLAUDE_VERSION}
COPY --from=ghcr.io/astral-sh/uv:0.10.12 /uv /usr/local/bin/uv
COPY policy.yaml /etc/openshell/policy.yaml
COPY run.py /opt/openshell/.agents/agents/labeler/run.py
COPY bin/ /opt/openshell/.agents/agents/labeler/bin/
COPY skills/ /opt/openshell/.agents/agents/labeler/skills/
COPY prompts/ /opt/openshell/.agents/agents/labeler/prompts/
RUN mkdir -p /sandbox && chown sandbox:sandbox /sandbox && chmod -R a+rX /opt/openshell/.agents/agents/labeler
ENV UV_PYTHON_DOWNLOADS=never PYTHONPATH=/etc/openshell/agent-payload/shared
WORKDIR /sandbox
USER sandbox
