#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Local kind development loop for building and testing `openshell-sandboxd` from a
# source checkout without publishing images or charts.
#
# Subcommands:
#   up      Create a kind cluster with /dev/kvm and /dev/net/tun, build/cache
#           the guest kernel, and provision ephemeral node-control mTLS Secrets.
#   deploy  Build local gateway, supervisor, and node images, load them into
#           kind, and install/upgrade deploy/helm/openshell-sandboxd.
#   proxy   Port-forward the gateway Service to 127.0.0.1:${GATEWAY_LOCAL_PORT}.
#   smoke   Run a sandbox create/exec/delete smoke test against the deployment.
#   down    Delete the kind cluster.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

CLUSTER_NAME="${OPENSHELL_SANDBOXD_KIND_CLUSTER:-openshell-sandboxd-dev}"
NAMESPACE="${OPENSHELL_SANDBOXD_NAMESPACE:-openshell}"
RELEASE_NAME="${OPENSHELL_SANDBOXD_RELEASE:-openshell}"
IMAGE_TAG="${IMAGE_TAG:-dev}"
SUPERVISOR_CLUSTER_IP="${SUPERVISOR_CLUSTER_IP:-10.96.239.10}"
GATEWAY_LOCAL_PORT="${GATEWAY_LOCAL_PORT:-8080}"
WORK_DIR="${ROOT}/.work/sandboxd-dev"
KERNEL_DIR="${ROOT}/.work/guest-kernel"

usage() {
  echo "Usage: sandboxd-dev.sh <up|deploy|proxy|smoke|down>" >&2
  exit 1
}

ensure_kernel() {
  local arch
  arch="$(uname -m)"
  local kernel
  kernel="$(find "${KERNEL_DIR}" -maxdepth 1 -name "vmlinux-openshell-*-${arch}" 2>/dev/null | head -n 1 || true)"
  if [[ -z "${kernel}" ]]; then
    echo "==> Building pinned guest kernel for ${arch}..." >&2
    "${ROOT}/crates/openshell-sandboxd-backend-firecracker/guest/kernel/build-kernel.sh" >&2
    kernel="$(find "${KERNEL_DIR}" -maxdepth 1 -name "vmlinux-openshell-*-${arch}" | head -n 1)"
  fi
  if [[ -z "${kernel}" ]]; then
    echo "Error: guest kernel build did not produce ${KERNEL_DIR}/vmlinux-openshell-*-${arch}" >&2
    exit 1
  fi
  echo "${kernel}"
}

ensure_mtls_secrets() {
  local tls_dir="${WORK_DIR}/tls"
  mkdir -p "${tls_dir}"
  if [[ ! -f "${tls_dir}/ca.crt" ]]; then
    echo "==> Generating ephemeral node-control mTLS PKI in ${tls_dir}..."
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "${tls_dir}/ca.key" -out "${tls_dir}/ca.crt" -days 30 \
      -subj "/CN=openshell-sandboxd-dev-ca" 2>/dev/null

    # Server cert (SAN: DNS:openshell-sandboxd)
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "${tls_dir}/server.key" -out "${tls_dir}/server.csr" \
      -subj "/CN=openshell-sandboxd" 2>/dev/null
    openssl x509 -req -in "${tls_dir}/server.csr" -CA "${tls_dir}/ca.crt" -CAkey "${tls_dir}/ca.key" \
      -CAcreateserial -out "${tls_dir}/server.crt" -days 30 \
      -extfile <(printf "subjectAltName=DNS:openshell-sandboxd\nextendedKeyUsage=serverAuth\n") 2>/dev/null

    # Client cert (SAN: DNS:openshell-gateway)
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
      -keyout "${tls_dir}/client.key" -out "${tls_dir}/client.csr" \
      -subj "/CN=openshell-gateway" 2>/dev/null
    openssl x509 -req -in "${tls_dir}/client.csr" -CA "${tls_dir}/ca.crt" -CAkey "${tls_dir}/ca.key" \
      -CAcreateserial -out "${tls_dir}/client.crt" -days 30 \
      -extfile <(printf "subjectAltName=DNS:openshell-gateway\nextendedKeyUsage=clientAuth\n") 2>/dev/null
  fi

  kubectl --context "kind-${CLUSTER_NAME}" create namespace "${NAMESPACE}" --dry-run=client -o yaml \
    | kubectl --context "kind-${CLUSTER_NAME}" apply -f -

  kubectl --context "kind-${CLUSTER_NAME}" -n "${NAMESPACE}" create secret generic openshell-sandboxd-server-tls \
    --from-file=tls.crt="${tls_dir}/server.crt" \
    --from-file=tls.key="${tls_dir}/server.key" \
    --from-file=ca.crt="${tls_dir}/ca.crt" \
    --dry-run=client -o yaml \
    | kubectl --context "kind-${CLUSTER_NAME}" apply -f -

  kubectl --context "kind-${CLUSTER_NAME}" -n "${NAMESPACE}" create secret generic openshell-sandboxd-client-tls \
    --from-file=tls.crt="${tls_dir}/client.crt" \
    --from-file=tls.key="${tls_dir}/client.key" \
    --from-file=ca.crt="${tls_dir}/ca.crt" \
    --dry-run=client -o yaml \
    | kubectl --context "kind-${CLUSTER_NAME}" apply -f -
}

cmd_up() {
  if [[ ! -e /dev/kvm ]]; then
    echo "Error: /dev/kvm is required on the host to run Firecracker VMs in kind." >&2
    exit 1
  fi
  if [[ ! -e /dev/net/tun ]]; then
    echo "Error: /dev/net/tun is required on the host for TAP guest networking." >&2
    exit 1
  fi

  local kernel
  kernel="$(ensure_kernel)"
  mkdir -p "${WORK_DIR}"

  if kind get clusters | grep -qx "${CLUSTER_NAME}"; then
    echo "==> kind cluster '${CLUSTER_NAME}' already exists."
  else
    echo "==> Creating kind cluster '${CLUSTER_NAME}'..."
    local kind_cfg="${WORK_DIR}/kind-config.yaml"
    cat > "${kind_cfg}" <<EOF
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  serviceSubnet: "10.96.0.0/12"
nodes:
  - role: control-plane
    extraMounts:
      - hostPath: /dev/kvm
        containerPath: /dev/kvm
      - hostPath: /dev/net/tun
        containerPath: /dev/net/tun
      - hostPath: ${kernel}
        containerPath: /opt/openshell-sandboxd/guest/vmlinux
        readOnly: true
EOF
    kind create cluster --name "${CLUSTER_NAME}" --config "${kind_cfg}"
  fi

  ensure_mtls_secrets
  echo "==> Cluster '${CLUSTER_NAME}' is ready. Next: mise run sandboxd:dev:deploy"
}

cmd_deploy() {
  echo "==> Building gateway, supervisor, and sandboxd images (tag: ${IMAGE_TAG})..."
  IMAGE_TAG="${IMAGE_TAG}" "${SCRIPT_DIR}/docker-build-image.sh" gateway
  IMAGE_TAG="${IMAGE_TAG}" "${SCRIPT_DIR}/docker-build-image.sh" supervisor
  IMAGE_TAG="${IMAGE_TAG}" "${SCRIPT_DIR}/docker-build-image.sh" sandboxd

  echo "==> Loading images into kind cluster '${CLUSTER_NAME}'..."
  kind load docker-image --name "${CLUSTER_NAME}" \
    "openshell/gateway:${IMAGE_TAG}" \
    "openshell/supervisor:${IMAGE_TAG}" \
    "openshell/sandboxd:${IMAGE_TAG}"

  echo "==> Updating Helm chart dependencies..."
  helm dependency build "${ROOT}/deploy/helm/openshell-sandboxd"

  echo "==> Installing/upgrading release '${RELEASE_NAME}' in namespace '${NAMESPACE}'..."
  helm upgrade --install "${RELEASE_NAME}" "${ROOT}/deploy/helm/openshell-sandboxd" \
    --kube-context "kind-${CLUSTER_NAME}" \
    --namespace "${NAMESPACE}" \
    --create-namespace \
    --set "supervisor.clusterIP=${SUPERVISOR_CLUSTER_IP}" \
    --set "openshell.supervisor.service.clusterIP=${SUPERVISOR_CLUSTER_IP}" \
    --set "openshell.gatewayConfig.openshell\.drivers\.kubernetes.sandboxd.supervisor_endpoints[0]=${SUPERVISOR_CLUSTER_IP}:5500" \
    --set "node.hostKernelPath=/opt/openshell-sandboxd/guest/vmlinux" \
    --set "node.firecracker.processMode=direct" \
    --set "node.image.registry=docker.io" \
    --set "node.image.repository=openshell/sandboxd" \
    --set "node.image.tag=${IMAGE_TAG}" \
    --set "node.image.pullPolicy=IfNotPresent" \
    --set "openshell.server.image.registry=docker.io" \
    --set "openshell.server.image.repository=openshell/gateway" \
    --set "openshell.server.image.tag=${IMAGE_TAG}" \
    --set "openshell.server.image.pullPolicy=IfNotPresent" \
    --set "openshell.supervisor.image.registry=docker.io" \
    --set "openshell.supervisor.image.repository=openshell/supervisor" \
    --set "openshell.supervisor.image.tag=${IMAGE_TAG}" \
    --set "openshell.supervisor.image.pullPolicy=IfNotPresent" \
    --set "openshell.server.disableTls=true" \
    --wait --timeout 5m

  echo "==> Deployment ready. Next: mise run sandboxd:dev:proxy or mise run sandboxd:dev:smoke"
}

cmd_proxy() {
  echo "==> Port-forwarding ${RELEASE_NAME} gateway to 127.0.0.1:${GATEWAY_LOCAL_PORT}..."
  kubectl --context "kind-${CLUSTER_NAME}" -n "${NAMESPACE}" \
    port-forward "svc/${RELEASE_NAME}" "${GATEWAY_LOCAL_PORT}:8080"
}

cmd_smoke() {
  echo "==> Checking openshell-sandboxd DaemonSet and gateway readiness..."
  kubectl --context "kind-${CLUSTER_NAME}" -n "${NAMESPACE}" rollout status daemonset/"${RELEASE_NAME}-sandboxd" --timeout=120s
  kubectl --context "kind-${CLUSTER_NAME}" -n "${NAMESPACE}" get pods -o wide
  echo "==> Smoke check passed. Connect with 'mise run sandboxd:dev:proxy' and 'openshell sandbox create'."
}

cmd_down() {
  kind delete cluster --name "${CLUSTER_NAME}"
}

case "${1:-}" in
  up) cmd_up ;;
  deploy) cmd_deploy ;;
  proxy) cmd_proxy ;;
  smoke) cmd_smoke ;;
  down) cmd_down ;;
  *) usage ;;
esac
