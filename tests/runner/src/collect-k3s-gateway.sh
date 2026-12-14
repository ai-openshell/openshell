#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Prints the logs of every gateway Pod on a k3s guest, current and previous
# container, to stdout; the runner saves them. A failure can happen long
# before diagnostics are collected, so this keeps everything `kubectl logs`
# still has, untruncated. Segments the kubelet already rotated away are lost.
set -u
umask 077

{
  # Gateway Pods are named by a StatefulSet or a Deployment, depending on the installer.
  mapfile -t gateway_pods < <(timeout 10s /usr/local/bin/k3s kubectl --request-timeout=5s -n openshell get pods \
    --selector app.kubernetes.io/name=openshell,app.kubernetes.io/instance=openshell --output name 2>/dev/null)
  for pod in "${gateway_pods[@]}"; do
    for container in current previous; do
      printf '\n### Gateway %s logs (%s)\n' "$container" "$pod"
      flags=()
      [ "$container" = previous ] && flags=(--previous)
      timeout 60s /usr/local/bin/k3s kubectl --request-timeout=30s -n openshell logs "$pod" \
        -c openshell-gateway "${flags[@]}" --timestamps 2>&1
      printf '\ncommand status: %s\n' "$?"
    done
  done
} | sed -E \
  -e 's/(Bearer )[A-Za-z0-9._~+\/-]+/\1[REDACTED]/gI' \
  -e 's/((token|password|secret|authorization)[" ]*[=:][" ]*)[^ ,"]+/\1[REDACTED]/gI'
