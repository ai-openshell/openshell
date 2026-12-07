#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
: "${IMAGE_REGISTRY:?set IMAGE_REGISTRY}"
: "${IMAGE_TAG:?set IMAGE_TAG}"
source tasks/scripts/container-engine.sh
for component in "${@:-locust workload}"; do
  for image in $component; do
    name="$image"
    [[ "$image" == locust || "$image" == workload || "$image" == envoy-proxy ]] || { echo "Unknown image: $image" >&2; exit 2; }
    dockerfile="tests/performance/service-exposure/Dockerfile.${image}"
    if [[ "$image" == envoy-proxy ]]; then
      name=envoy-sandbox-proxy
      dockerfile=examples/envoy-sandbox-proxy/Dockerfile
    fi
    ce_build --platform linux/amd64 -f "$dockerfile" -t "${IMAGE_REGISTRY}/${name}:${IMAGE_TAG}" .
    ce push "${IMAGE_REGISTRY}/${name}:${IMAGE_TAG}"
  done
done
