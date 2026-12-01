#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Run an e2e command against a gateway that uses the CRI compute driver.
#
# The gateway and driver run as root (through `sudo -n` unless this script
# already runs as root) because the driver needs the CRI socket and sets
# ownership of per-sandbox state directories. The CLI and the command run as
# the invoking user.
#
# Required:
#   OPENSHELL_E2E_CRI_SOCKET=unix:///run/containerd/containerd.sock
#     CRI socket of a containerd or CRI-O whose CNI configuration holds only
#     the isolated network.
#
# Optional:
#   OPENSHELL_E2E_CRI_RUNTIME_HANDLER=runc   CRI RuntimeClass handler
#   OPENSHELL_E2E_CRI_SANDBOX_IMAGE=...      default sandbox image
#   OPENSHELL_SUPERVISOR_IMAGE / SUPERVISOR_IMAGE
#   OPENSHELL_SANDBOX_RUNTIME_IMAGE / SANDBOX_IMAGE
#     Pullable trusted images; repository-only values take IMAGE_TAG.
#   OPENSHELL_GATEWAY_BIN, OPENSHELL_BIN, OPENSHELL_EXTERNAL_DRIVER_BIN
#     Prebuilt binaries instead of building them.

set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "Usage: e2e/with-cri-gateway.sh <command> [args...]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=e2e/support/gateway-common.sh
source "${ROOT}/e2e/support/gateway-common.sh"

CRI_SOCKET="${OPENSHELL_E2E_CRI_SOCKET:-}"
if [ -z "${CRI_SOCKET}" ]; then
  echo "ERROR: set OPENSHELL_E2E_CRI_SOCKET to the CRI runtime socket." >&2
  exit 2
fi

if [ "$(id -u)" -eq 0 ]; then
  SUDO=()
else
  SUDO=(sudo -n)
  if ! sudo -n true 2>/dev/null; then
    echo "ERROR: the CRI gateway runs as root; run as root or allow passwordless sudo." >&2
    exit 2
  fi
fi

export OPENSHELL_E2E_DRIVER="cri"

WORKDIR_PARENT="${TMPDIR:-/tmp}"
WORKDIR_PARENT="${WORKDIR_PARENT%/}"
WORKDIR="$(mktemp -d "${WORKDIR_PARENT}/openshell-e2e-cri.XXXXXX")"
GATEWAY_LOG="${WORKDIR}/gateway.log"
GATEWAY_PID_FILE="${WORKDIR}/gateway.pid"
STATE_DIR="${WORKDIR}/state"
CRI_STATE_DIR="${WORKDIR}/cri-state"
E2E_NAMESPACE=""
mkdir -p "${STATE_DIR}"
export OPENSHELL_E2E_GATEWAY_LOG="${GATEWAY_LOG}"

# Isolate CLI/SDK gateway metadata from the developer's real config.
export XDG_CONFIG_HOME="${WORKDIR}/config"

cri_pods_in_namespace() {
  command -v crictl >/dev/null 2>&1 || return 0
  "${SUDO[@]}" crictl --runtime-endpoint "${CRI_SOCKET}" pods -q \
    --label "openshell.ai/sandbox-namespace=${E2E_NAMESPACE}" 2>/dev/null || true
}

cleanup() {
  local exit_code=$?

  if [ -f "${GATEWAY_PID_FILE}" ]; then
    local gateway_pid
    gateway_pid="$(cat "${GATEWAY_PID_FILE}" 2>/dev/null || true)"
    if [ -n "${gateway_pid}" ] && "${SUDO[@]}" kill -0 "${gateway_pid}" 2>/dev/null; then
      echo "Stopping openshell-gateway (pid ${gateway_pid})..."
      "${SUDO[@]}" kill "${gateway_pid}" 2>/dev/null || true
      local attempts=0
      while "${SUDO[@]}" kill -0 "${gateway_pid}" 2>/dev/null && [ "${attempts}" -lt 120 ]; do
        sleep 0.5
        attempts=$((attempts + 1))
      done
      "${SUDO[@]}" kill -KILL "${gateway_pid}" 2>/dev/null || true
    fi
  fi

  if [ -n "${E2E_NAMESPACE}" ]; then
    local pod
    for pod in $(cri_pods_in_namespace); do
      "${SUDO[@]}" crictl --runtime-endpoint "${CRI_SOCKET}" stopp "${pod}" >/dev/null 2>&1 || true
      "${SUDO[@]}" crictl --runtime-endpoint "${CRI_SOCKET}" rmp "${pod}" >/dev/null 2>&1 || true
    done
  fi

  e2e_print_gateway_log_on_failure "${exit_code}" "${GATEWAY_LOG}"
  "${SUDO[@]}" rm -rf "${WORKDIR}" 2>/dev/null || true
}
trap cleanup EXIT

resolve_image() {
  local explicit=$1
  local repository=$2
  if [ -n "${explicit}" ]; then
    printf '%s\n' "${explicit}"
  elif [ -n "${repository}" ]; then
    e2e_resolve_image_reference "${repository}" "${IMAGE_TAG:-dev}"
  fi
}

# shellcheck disable=SC2034 # set by e2e_build_gateway_binaries
TARGET_DIR=""
GATEWAY_BIN=""
CLI_BIN=""
DRIVER_BIN=""
e2e_build_gateway_binaries "${ROOT}" TARGET_DIR GATEWAY_BIN CLI_BIN
export OPENSHELL_BIN="${CLI_BIN}"
e2e_build_external_driver "${ROOT}" openshell-driver-cri openshell-driver-cri DRIVER_BIN

SUPERVISOR_IMAGE="$(resolve_image "${OPENSHELL_SUPERVISOR_IMAGE:-}" "${SUPERVISOR_IMAGE:-}")"
SANDBOX_RUNTIME_IMAGE="$(resolve_image "${OPENSHELL_SANDBOX_RUNTIME_IMAGE:-}" "${SANDBOX_IMAGE:-}")"
SANDBOX_IMAGE_REQUEST="${OPENSHELL_E2E_CRI_SANDBOX_IMAGE:-nvcr.io/nvidia/base/ubuntu:24.04}"

PKI_DIR="${WORKDIR}/pki"
e2e_generate_pki "${GATEWAY_BIN}" "${PKI_DIR}"
export OPENSHELL_E2E_GATEWAY_CA_CERT="${PKI_DIR}/ca.crt"

HOST_PORT=$(e2e_pick_port)
HEALTH_PORT=$(e2e_pick_port)
E2E_NAMESPACE="e2e-cri-$$-${HOST_PORT}"
export OPENSHELL_E2E_SANDBOX_NAMESPACE="${E2E_NAMESPACE}"
export OPENSHELL_E2E_CRI_STATE_DIR="${CRI_STATE_DIR}"
GATEWAY_NAME="openshell-e2e-cri-${HOST_PORT}"
JWT_DIR="${STATE_DIR}/jwt"
e2e_generate_gateway_jwt "${JWT_DIR}"

GATEWAY_CONFIG="${STATE_DIR}/gateway.toml"
{
  printf '[openshell]\nversion = 2\n\n'
  printf '[openshell.gateway]\n'
  printf 'compute_driver = "cri"\n'
  printf 'driver_dir = %s\n' "$(e2e_toml_string "$(dirname "${DRIVER_BIN}")")"
  printf 'guest_tls_ca = %s\n\n' "$(e2e_toml_string "${PKI_DIR}/ca.crt")"
  printf '[openshell.drivers.cri]\n'
  printf 'socket_path = %s\n' "$(e2e_toml_string "${CRI_SOCKET}")"
  printf 'state_dir = %s\n' "$(e2e_toml_string "${CRI_STATE_DIR}")"
  printf 'sandbox_label = %s\n' "$(e2e_toml_string "${E2E_NAMESPACE}")"
  printf 'default_image = %s\n' "$(e2e_toml_string "${SANDBOX_IMAGE_REQUEST}")"
  printf 'image_pull_policy = "if_not_present"\n'
  if [ -n "${OPENSHELL_E2E_CRI_RUNTIME_HANDLER:-}" ]; then
    printf 'runtime_handler = %s\n' "$(e2e_toml_string "${OPENSHELL_E2E_CRI_RUNTIME_HANDLER}")"
  fi
  if [ -n "${SUPERVISOR_IMAGE}" ]; then
    printf 'supervisor_image = %s\n' "$(e2e_toml_string "${SUPERVISOR_IMAGE}")"
  fi
  if [ -n "${SANDBOX_RUNTIME_IMAGE}" ]; then
    printf 'sandbox_runtime_image = %s\n' "$(e2e_toml_string "${SANDBOX_RUNTIME_IMAGE}")"
  fi
  printf '\n'
  e2e_write_gateway_jwt_config "${JWT_DIR}" "${GATEWAY_NAME}"
  e2e_write_gateway_mtls_auth_config
} >"${GATEWAY_CONFIG}"

GATEWAY_ARGS=(
  --config "${GATEWAY_CONFIG}"
  --bind-address 127.0.0.1
  --port "${HOST_PORT}"
  --health-port "${HEALTH_PORT}"
  --tls-cert "${PKI_DIR}/server/tls.crt"
  --tls-key "${PKI_DIR}/server/tls.key"
  --tls-client-ca "${PKI_DIR}/ca.crt"
  --enable-websocket-tunnel true
  --db-url "sqlite:${STATE_DIR}/gateway.db?mode=rwc"
  --log-level info
)

echo "Starting openshell-gateway with the CRI driver on port ${HOST_PORT} (runtime: ${CRI_SOCKET})..."
# The shell records its own PID, then becomes the gateway.
# shellcheck disable=SC2016 # expanded by the inner shell
"${SUDO[@]}" env -i \
  PATH="${PATH}" \
  HOME="${WORKDIR}" \
  XDG_STATE_HOME="${STATE_DIR}" \
  OPENSHELL_LOCAL_TLS_DIR="${PKI_DIR}" \
  sh -c 'echo $$ >"$1"; shift; exec "$@"' sh "${GATEWAY_PID_FILE}" \
  "${GATEWAY_BIN}" "${GATEWAY_ARGS[@]}" >"${GATEWAY_LOG}" 2>&1 &

e2e_register_mtls_gateway \
  "${XDG_CONFIG_HOME}" \
  "${GATEWAY_NAME}" \
  "https://127.0.0.1:${HOST_PORT}" \
  "${HOST_PORT}" \
  "${PKI_DIR}"
export OPENSHELL_GATEWAY="${GATEWAY_NAME}"
export OPENSHELL_PROVISION_TIMEOUT="${OPENSHELL_PROVISION_TIMEOUT:-300}"

echo "Waiting for gateway to become healthy..."
elapsed=0
timeout=180
while [ "${elapsed}" -lt "${timeout}" ]; do
  if curl --noproxy '*' -sf "http://127.0.0.1:${HEALTH_PORT}/healthz" >/dev/null 2>&1; then
    echo "Gateway healthy after ${elapsed}s."
    break
  fi
  if [ -f "${GATEWAY_PID_FILE}" ] \
     && ! "${SUDO[@]}" kill -0 "$(cat "${GATEWAY_PID_FILE}")" 2>/dev/null; then
    echo "ERROR: openshell-gateway exited before becoming healthy" >&2
    exit 1
  fi
  sleep 2
  elapsed=$((elapsed + 2))
done
if [ "${elapsed}" -ge "${timeout}" ]; then
  echo "ERROR: gateway did not become healthy within ${timeout}s" >&2
  exit 1
fi

e2e_import_example_provider_profiles "${CLI_BIN}" "${ROOT}" || exit 1

echo "Running e2e command against https://127.0.0.1:${HOST_PORT}: $*"
"$@"
