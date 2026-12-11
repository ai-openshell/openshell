# SPDX-License-Identifier: Apache-2.0

# The MCP conformance image: the upstream modelcontextprotocol/conformance
# runner and its TypeScript reference clients. The mcp-conformance suite runs
# the client in a sandbox from it, and the runner on the test host from files
# tests/tmachine/artifacts.nix copies out of it. artifacts.nix builds it with
# this directory as the context.

FROM public.ecr.aws/docker/library/node:22-bookworm-slim

# Pinned after v0.1.16 for the upstream tools_call fixture fix.
ARG CONFORMANCE_REF=b9041ea41b0188581803459dbae71bc7e02fd995
ARG CONFORMANCE_SHA256=73690c726fafb70a2c258c627d1a501b3b1a1513f0fae063aa524ef7a1481e97

ARG SANDBOX_UID=1000660000
ARG SANDBOX_GID=1000660000

# Match the sandbox user OpenShell policies expect. The UID and GID are
# outside Debian's default login.defs range on purpose.
RUN groupadd -K "GID_MAX=${SANDBOX_GID}" -g "${SANDBOX_GID}" sandbox \
    && useradd -K "UID_MAX=${SANDBOX_UID}" --no-log-init -m -u "${SANDBOX_UID}" -g sandbox sandbox

WORKDIR /opt/mcp-conformance

ADD https://github.com/modelcontextprotocol/conformance/archive/${CONFORMANCE_REF}.tar.gz \
    /tmp/conformance.tar.gz
COPY patch-fixtures.mjs /opt/openshell/
RUN echo "${CONFORMANCE_SHA256}  /tmp/conformance.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/conformance.tar.gz --strip-components=1 \
    && rm /tmp/conformance.tar.gz \
    && node /opt/openshell/patch-fixtures.mjs /opt/mcp-conformance \
    && npm ci \
    && npm run build \
    && npm cache clean --force

COPY runner-shim.mjs expected-failures.yml /opt/openshell/
RUN chown -R sandbox:sandbox /opt/mcp-conformance /home/sandbox

USER sandbox
CMD ["sleep", "infinity"]
