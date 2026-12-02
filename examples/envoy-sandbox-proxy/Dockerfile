# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Package the Linux module built with the glibc-compatible target in README.md.
FROM envoyproxy/envoy:v1.40.0@sha256:459f2a6404c340fe6afccd69d85527012d47f3c036765493e6f8f3113fa384de
COPY deploy/docker/.build/prebuilt-binaries/amd64/libopenshell_envoy_proxy.so /usr/local/lib/libopenshell_envoy_proxy.so
ENV ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/usr/local/lib
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/envoy"]
