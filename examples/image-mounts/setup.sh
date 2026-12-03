#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Set up the local Kubernetes gateway for the image-mount demo.
# The gateway port-forward stays in the foreground; run demo.sh in another terminal.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"

# k3d's bundled default image in the pinned mise version is older than the
# Kubernetes image-volume requirement. This applies only to newly created clusters.
export HELM_K3S_NODE_IMAGE="${HELM_K3S_NODE_IMAGE:-rancher/k3s:v1.36.6-k3s1}"

MISE_BIN="$(command -v mise || true)"
if [[ -z "$MISE_BIN" && -x "$HOME/.local/bin/mise" ]]; then
    MISE_BIN="$HOME/.local/bin/mise"
fi
if [[ -z "$MISE_BIN" ]]; then
    printf 'mise is required but was not found on PATH or at ~/.local/bin/mise.\n' >&2
    printf 'Install it with: curl -fsSL https://mise.run | sh\n' >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    printf 'Required command not found: docker\n' >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    printf 'Docker is not reachable. Start Docker and check your Docker context, then retry.\n' >&2
    exit 1
fi

printf 'Installing tools declared by mise...\n'
"$MISE_BIN" install --locked

if [[ "$(uname -s)" == "Linux" ]] && ! command -v k3d >/dev/null 2>&1; then
    printf 'k3d is not installed. Install k3d on Linux, then rerun this script.\n' >&2
    exit 1
fi

LOCAL_KUBECONFIG="${HELM_K3S_KUBECONFIG:-}"
if [[ -z "$LOCAL_KUBECONFIG" ]]; then
    if [[ -n "${KUBECONFIG:-}" && "$KUBECONFIG" != *:* ]]; then
        LOCAL_KUBECONFIG="$KUBECONFIG"
    else
        LOCAL_KUBECONFIG="$REPO_ROOT/kubeconfig"
    fi
fi
if [[ "$LOCAL_KUBECONFIG" != /* ]]; then
    LOCAL_KUBECONFIG="$REPO_ROOT/$LOCAL_KUBECONFIG"
fi
export HELM_K3S_KUBECONFIG="$LOCAL_KUBECONFIG"
export KUBECONFIG="$LOCAL_KUBECONFIG"

printf '\nCreating or starting the local k3d cluster...\n'
"$MISE_BIN" run helm:k3s:create

require_kubernetes_136() {
    local version="$1"
    local component="$2"
    local numeric major minor

    numeric="${version#v}"
    numeric="${numeric%%+*}"
    numeric="${numeric%%-*}"
    major="${numeric%%.*}"
    minor="${numeric#*.}"
    minor="${minor%%.*}"

    if [[ ! "$major" =~ ^[0-9]+$ || ! "$minor" =~ ^[0-9]+$ ]]; then
        printf 'Could not parse %s Kubernetes version: %s\n' "$component" "$version" >&2
        return 1
    fi
    if ((major < 1 || (major == 1 && minor < 36))); then
        printf '%s runs Kubernetes %s; image volumes need Kubernetes 1.36 or later.\n' \
            "$component" "$version" >&2
        return 1
    fi
}

report_old_cluster() {
    printf 'The current local cluster is too old for image volumes; setup will not delete it.\n' >&2
    printf 'To keep it, start a separate cluster on different ports:\n' >&2
    printf '  HELM_K3S_CLUSTER_NAME=openshell-image-demo \\\n' >&2
    printf '    HELM_K3S_LB_HOST_PORT=18080 HELM_K3S_GATEWAY_HOST_PORT=18090 \\\n' >&2
    printf '    bash examples/image-mounts/setup.sh\n' >&2
    printf 'Or, if it is safe to discard the current cluster, run %s run helm:k3s:delete and rerun setup.sh.\n' \
        "$MISE_BIN" >&2
}

server_version=$("$MISE_BIN" exec -- kubectl version -o json \
    | sed -n '/"serverVersion"/,/}/s/.*"gitVersion"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
if ! require_kubernetes_136 "$server_version" 'API server'; then
    report_old_cluster
    exit 1
fi
node_versions=$("$MISE_BIN" exec -- kubectl get nodes -o jsonpath='{range .items[*]}{.status.nodeInfo.kubeletVersion}{"\n"}{end}')
if [[ -z "$node_versions" ]]; then
    printf 'The local cluster has no nodes. Check its status and retry.\n' >&2
    exit 1
fi
while IFS= read -r version; do
    [[ -z "$version" ]] && continue
    printf 'Checking node Kubernetes version %s\n' "$version"
    if ! require_kubernetes_136 "$version" 'Node'; then
        report_old_cluster
        exit 1
    fi
done <<<"$node_versions"

printf '\nBuilding and deploying the OpenShell gateway from this checkout...\n'
"$MISE_BIN" run helm:skaffold:run

printf '\nApplying the image-mount approval rule for the demo...\n'
"$MISE_BIN" exec -- helm upgrade openshell deploy/helm/openshell \
    --namespace openshell \
    --reuse-values \
    --values examples/image-mounts/values-local-gateway.yaml \
    --wait --timeout 5m

printf '\nSetup is complete. Leave the port-forward running below.\n'
printf 'In another terminal, run: %s exec -- bash examples/image-mounts/demo.sh\n\n' "$MISE_BIN"
exec "$MISE_BIN" run helm:k3s:forward
