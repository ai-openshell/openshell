#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
image="${1:?usage: build-image.sh IMAGE:TAG}"
module=deploy/docker/.build/prebuilt-binaries/amd64/libopenshell_envoy_proxy.so
if [[ ! -f "$module" ]]; then
  echo "Build and stage the Linux module as described in examples/envoy-sandbox-proxy/README.md" >&2
  exit 1
fi
source tasks/scripts/container-engine.sh
ce_build --platform linux/amd64 --load -f examples/envoy-sandbox-proxy/Dockerfile -t "$image" .
