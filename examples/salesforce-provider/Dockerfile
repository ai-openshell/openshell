# SPDX-License-Identifier: Apache-2.0

# The sf CLI runs as /usr/local/bin/node, as listed in salesforce.yaml.
FROM node:24-bookworm-slim@sha256:57701ab7c5e907b8a28c043c4ae5dad66156fc2016bc05602f07d688cf2c0202
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g --ignore-scripts @salesforce/cli@2.162.7 \
    && npm cache clean --force

ENV SF_DISABLE_TELEMETRY=true
USER node
