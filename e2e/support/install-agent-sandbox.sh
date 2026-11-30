#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Install the upstream Agent Sandbox CRDs and controller. Pass any kubectl
# context arguments (for example, --context kind-e2e) as script arguments.
#
# The release manifest is verified against the checksum pinned below and kept
# in AGENT_SANDBOX_MANIFEST_DIR. CI restores that directory from a cache saved
# on main (.github/workflows/rust-cache.yml), which runs this script with
# --download-only to fetch every pinned release.
set -euo pipefail

agent_sandbox_version="${AGENT_SANDBOX_VERSION:-v1.0.3}"
manifest_dir="${AGENT_SANDBOX_MANIFEST_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/openshell/agent-sandbox}"

# Releases this repository tests, with the SHA-256 of their core manifest.
# Agent Sandbox renamed that manifest after v0.5.1.
pinned_versions=(v0.4.6 v0.5.0 v1.0.3)
release_manifest() {
  case "$1" in
    v0.4.6) echo "manifest.yaml db8424b2901cef57f71757b5ae5499eda0b6ef0dfd71a50dffeeb44326517967" ;;
    v0.5.0) echo "manifest.yaml ccfe3649de8b33f0ee0ec635e2c7b40e1c468ad9fde6aac7c7379501327d9c4c" ;;
    v1.0.3) echo "sandbox.yaml 725fafdabe6aac202a89dc57f1cfe0e2e92f3164c8c2bd343fffca52f7039d96" ;;
    *)
      echo "Agent Sandbox $1 has no pinned checksum; add it to $0" >&2
      return 1
      ;;
  esac
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Print the path of the verified manifest for a release, downloading it if the
# directory doesn't hold a copy with the pinned checksum.
fetch_manifest() {
  local version="$1" entry name sha256 path tmp
  entry="$(release_manifest "${version}")" || return 1
  read -r name sha256 <<< "${entry}"
  path="${manifest_dir}/${version}/${name}"
  if [ -f "${path}" ] && [ "$(sha256_of "${path}")" = "${sha256}" ]; then
    echo "${path}"
    return 0
  fi

  mkdir -p "${manifest_dir}/${version}" || return 1
  tmp="$(mktemp "${path}.XXXXXX")" || return 1
  echo "Downloading Agent Sandbox ${version} ${name}..." >&2
  if ! curl -fsSL --output "${tmp}" \
    "https://github.com/kubernetes-sigs/agent-sandbox/releases/download/${version}/${name}"; then
    rm -f "${tmp}"
    return 1
  fi
  if [ "$(sha256_of "${tmp}")" != "${sha256}" ]; then
    echo "Agent Sandbox ${version} ${name} does not match its pinned checksum ${sha256}" >&2
    rm -f "${tmp}"
    return 1
  fi
  mv "${tmp}" "${path}" || return 1
  echo "${path}"
}

if [ "${1:-}" = "--download-only" ]; then
  for version in "${pinned_versions[@]}"; do
    fetch_manifest "${version}" >/dev/null || exit 1
  done
  exit 0
fi

wait_for_agent_sandbox_crd() {
  local deadline
  local established

  deadline=$(( $(date +%s) + 120 ))
  while [ "$(date +%s)" -lt "${deadline}" ]; do
    if kubectl "$@" get crd/sandboxes.agents.x-k8s.io >/dev/null 2>&1; then
      established="$(kubectl "$@" get crd/sandboxes.agents.x-k8s.io \
        -o 'jsonpath={.status.conditions[?(@.type=="Established")].status}' \
        2>/dev/null || true)"
      if [ "${established}" = "True" ]; then
        return 0
      fi
    fi
    sleep 2
  done

  echo "Timed out waiting for agent-sandbox Sandbox CRD to become Established" >&2
  kubectl "$@" get crd/sandboxes.agents.x-k8s.io -o yaml >&2 || true
  return 1
}

manifest="$(fetch_manifest "${agent_sandbox_version}")" || exit 1
echo "Installing agent-sandbox CRDs and controller (${agent_sandbox_version})..."
kubectl "$@" apply -f "${manifest}"
wait_for_agent_sandbox_crd "$@"
kubectl "$@" -n agent-sandbox-system rollout status \
  deployment/agent-sandbox-controller --timeout=300s
