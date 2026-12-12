#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run against a disposable cluster with the candidate images already loaded.
set -Eeuo pipefail
trap 'printf "Naming upgrade test failed at line %s\n" "$LINENO" >&2' ERR

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
context="${OPENSHELL_E2E_KUBE_CONTEXT:?set the disposable Kubernetes context}"
cli="${OPENSHELL_BIN:?set the path to the candidate OpenShell CLI}"
candidate_tag="${IMAGE_TAG:?set the candidate image tag}"
candidate_registry="${OPENSHELL_REGISTRY:-ghcr.io/ai-openshell/openshell}"
# This revision predates hashed Kubernetes resource names and the 63-character limit.
baseline_tag=c85fb8b98ecb26cabd64a09f32933fffefd056fe
chart="$root/deploy/helm/openshell"
temp_dir="$(mktemp -d)"
forward_pid=
export XDG_CONFIG_HOME="$temp_dir/config"
unset OPENSHELL_GATEWAY OPENSHELL_WORKSPACE

stop_forward() {
  if [[ -n "$forward_pid" ]]; then
    kill "$forward_pid" 2>/dev/null || true
    wait "$forward_pid" 2>/dev/null || true
    forward_pid=
  fi
}

cleanup() {
  stop_forward
  rm -rf -- "$temp_dir"
}
trap cleanup EXIT

kube() { kubectl --context "$context" "$@"; }

start_forward() {
  local release="$1" port="$2"
  kubectl --context "$context" --namespace "$release" port-forward --address 127.0.0.1 "service/$release" "$port:8080" \
    >"$temp_dir/forward.log" 2>&1 &
  forward_pid=$!
  for ((attempt=0; attempt<30; attempt++)); do
    port="$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) -> .*/\1/p' "$temp_dir/forward.log")"
    if [[ -n "$port" ]]; then
      export OPENSHELL_GATEWAY_ENDPOINT="http://127.0.0.1:$port"
      return
    fi
    if ! kill -0 "$forward_pid" 2>/dev/null; then break; fi
    sleep 1
  done
  cat "$temp_dir/forward.log" >&2
  return 1
}

sandbox_identity() {
  kube --namespace "$1" get sandboxes.agents.x-k8s.io \
    --selector "openshell.ai/sandbox-workspace=$2,openshell.ai/sandbox-name=$3" -o json |
    jq -er 'if (.items | length) == 1 then .items[0].metadata | [.name, .uid] | @tsv
      else error("expected exactly one Sandbox resource") end'
}

service_url() {
  "$cli" service list --workspace "$1" "$2" --output json |
    jq -er '.services | if length == 1 then .[0].gateway_url | select(length > 0)
      else error("expected exactly one exposed service") end'
}

expect_marker() {
  local actual
  for ((attempt=0; attempt<36; attempt++)); do
    if actual=$("$cli" sandbox exec --workspace existing legacy -- cat /sandbox/naming-upgrade-marker); then
      [[ "$actual" == before-upgrade ]]
      return
    fi
    sleep 5
  done
  return 1
}

verify_upgrade() {
  local mode="$1" release="naming-upgrade-$1"
  local old_namespace="$release" old_identity old_uid old_url port
  local digits new_workspace new_sandbox new_service new_namespace

  helm --kube-context "$context" install "$release" "$chart" --namespace "$release" --create-namespace \
    --values "$chart/ci/values-skaffold.yaml" --set-string "fullnameOverride=$release" \
    --set-string "global.image.tag=$baseline_tag" --set server.telemetryEnabled=false \
    --set-string "gatewayConfig.openshell\\.drivers\\.kubernetes.workspace_mode=$mode" \
    --set 'gatewayConfig.openshell\.gateway.enable_gateway_service_routing=true' --wait --timeout 5m
  start_forward "$release" ""
  port="${OPENSHELL_GATEWAY_ENDPOINT##*:}"
  "$cli" workspace create --name existing
  "$cli" sandbox create --workspace existing --name legacy --detach -- sleep infinity
  "$cli" sandbox exec --workspace existing legacy -- sh -c 'printf before-upgrade > /sandbox/naming-upgrade-marker && sync'
  "$cli" service expose --workspace existing legacy 8081 web
  old_url="$(service_url existing legacy)"
  [[ "$old_url" == http://existing--legacy--web.* ]]

  if [[ "$mode" == managed ]]; then
    old_namespace="openshell-$release-existing"
  fi
  old_identity="$(sandbox_identity "$old_namespace" existing legacy)"
  old_uid="$(kube get namespace "$old_namespace" -o jsonpath='{.metadata.uid}')"
  if [[ "$mode" == shared ]]; then
    [[ "${old_identity%%$'\t'*}" == existing--legacy ]]
  fi
  stop_forward

  helm --kube-context "$context" upgrade "$release" "$chart" --namespace "$release" --reuse-values \
    --set-string "global.image.registry=${candidate_registry%%/*}" --set-string "global.image.tag=$candidate_tag" \
    --set-string "gateway.image.repository=${candidate_registry#*/}/gateway" \
    --set-string "sandboxRuntime.image.repository=${candidate_registry#*/}/sandbox" \
    --set-string "supervisor.image.repository=${candidate_registry#*/}/supervisor" --wait --timeout 5m
  start_forward "$release" "$port"

  expect_marker
  [[ "$(service_url existing legacy)" == "$old_url" ]]
  "$cli" sandbox stop --workspace existing legacy
  "$cli" sandbox start --workspace existing legacy
  expect_marker
  [[ "$(sandbox_identity "$old_namespace" existing legacy)" == "$old_identity" ]]

  printf -v digits '%062d' 0
  new_workspace="w$digits"
  new_sandbox="s$digits"
  new_service="a$digits"
  "$cli" workspace create --name "$new_workspace"
  "$cli" sandbox create --workspace "$new_workspace" --name "$new_sandbox" --detach -- sleep infinity
  "$cli" sandbox exec --workspace "$new_workspace" "$new_sandbox" -- true
  "$cli" service expose --workspace "$new_workspace" "$new_sandbox" 8081 "$new_service"
  [[ "$(service_url "$new_workspace" "$new_sandbox")" =~ ^http://[a-z2-7]{16}\. ]]

  if [[ "$mode" == managed ]]; then
    new_namespace="$(kube get namespaces \
      --selector "openshell.ai/gateway-id=$release,openshell.ai/sandbox-workspace=$new_workspace" -o json |
      jq -er 'if (.items | length) == 1 then .items[0].metadata.name
        else error("expected exactly one managed namespace") end')"
    [[ "$new_namespace" == os-ws-v1-* ]]
    "$cli" sandbox create --workspace existing --name new-in-existing --detach -- sleep infinity
    sandbox_identity "$old_namespace" existing new-in-existing
    [[ "$(kube get namespace "$old_namespace" -o jsonpath='{.metadata.uid}')" == "$old_uid" ]]
  else
    [[ "$(sandbox_identity "$release" "$new_workspace" "$new_sandbox")" == os-sbx-v1-* ]]
  fi

  echo "PASS: $mode workspace naming after Helm upgrade"
  stop_forward
}

bash "$root/tasks/scripts/install-agent-sandbox.sh" --context "$context"
verify_upgrade shared
verify_upgrade managed
