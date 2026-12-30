# SPDX-License-Identifier: Apache-2.0

# The default sandbox image ships without curl, which this walkthrough uses.
FROM nvcr.io/nvidia/base/ubuntu:24.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
