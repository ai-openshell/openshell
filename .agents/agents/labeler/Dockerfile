# SPDX-License-Identifier: Apache-2.0
FROM docker.io/library/ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl gh python3 jq iproute2 iptables nftables openssh-sftp-server && rm -rf /var/lib/apt/lists/*
RUN groupadd -r supervisor && useradd -r -g supervisor -s /usr/sbin/nologin supervisor && \
    groupadd -r sandbox && useradd -r -g sandbox -d /sandbox -s /bin/bash sandbox
# The platform package contains the native executable. No Node or install script.
RUN case "$(dpkg --print-architecture)" in \
      amd64) arch=x64; digest=b7a68d22f35ad53f9947922424046a8d3cbe5392c7e7d16e5a89384285dafd1a53e02d278de784fd2754cefbe1c261f78e2fd187a117e3381bc7fbf9c86b46f1 ;; \
      arm64) arch=arm64; digest=5d8549c09ba510a9a56da6199d842245aa194dd9812fe03de1c4493b8279d2dc5b1def7e4fb4c4ae0c4508b4ddec0559f065fe3c6ba54819ca9a2bb326191c1a ;; \
      *) exit 1 ;; esac && \
    curl -fsSL "https://registry.npmjs.org/@anthropic-ai/claude-code-linux-$arch/-/claude-code-linux-$arch-2.1.118.tgz" -o /tmp/claude.tgz && \
    echo "$digest  /tmp/claude.tgz" | sha512sum -c - && \
    tar -xzf /tmp/claude.tgz -C /usr/local/bin --strip-components=1 package/claude && \
    chmod 755 /usr/local/bin/claude && rm /tmp/claude.tgz && claude --version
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
