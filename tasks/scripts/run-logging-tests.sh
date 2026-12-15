#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Adapt the owned local Helm fixture to the testkit environment contract.
set -euo pipefail

logging_config="$(mktemp)"
logging_kill="$(mktemp)"
trap 'rm -f "$logging_config" "$logging_kill"' EXIT
kubectl --kubeconfig "${OPENSHELL_E2E_KUBECONFIG:-${KUBECONFIG:?}}" \
  --context "${OPENSHELL_E2E_KUBE_CONTEXT:?}" config view --minify --flatten --raw \
  > "$logging_config"

export OPENSHELL_TEST_KUBECONFIG="$logging_config"
export OPENSHELL_TEST_KUBE_NAMESPACE="${OPENSHELL_E2E_KUBE_NAMESPACE:?}"
export OPENSHELL_TEST_KUBE_RELEASE="${OPENSHELL_E2E_KUBE_RELEASE:?}"
export OPENSHELL_TEST_DISPOSABLE_GATEWAY=1

case "${1:-}" in
  compatibility)
    cargo nextest run --locked --manifest-path tests/suites/drivers/kubernetes/Cargo.toml \
      --package kubernetes-logging --test-threads 1
    ;;
  recovery)
    if [[ -z "${OPENSHELL_TEST_KILL_CONTAINER:-}" ]]; then
      OPENSHELL_TEST_LOGGING_NODE="$(kubectl --kubeconfig "$logging_config" get nodes -o jsonpath='{.items[0].metadata.name}')"
      case "$OPENSHELL_TEST_LOGGING_NODE" in
        k3d-*|kind-*) ;;
        *) echo "Local recovery requires a k3d/kind node or OPENSHELL_TEST_KILL_CONTAINER" >&2; exit 2 ;;
      esac
      export OPENSHELL_TEST_LOGGING_NODE
      cat > "$logging_kill" <<'HOOK'
#!/usr/bin/env bash
set -euo pipefail
exec docker exec "${OPENSHELL_TEST_LOGGING_NODE:?}" ctr -n k8s.io tasks kill --signal SIGKILL "$1"
HOOK
      chmod 700 "$logging_kill"
      export OPENSHELL_TEST_KILL_CONTAINER="$logging_kill"
    fi
    cargo nextest run --locked --manifest-path tests/suites/destructive/Cargo.toml \
      --package kubernetes-logging-recovery --test-threads 1
    ;;
  *) echo "usage: $0 compatibility|recovery" >&2; exit 2 ;;
esac
