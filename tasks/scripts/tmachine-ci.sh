#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

# CI steps shared by the tmachine jobs (.github/workflows/e2e-suites.yml,
# branch-e2e.yml):
#   tmachine-ci.sh enable-kvm
#     Make /dev/kvm usable by the runner user, before installing Nix.
#   tmachine-ci.sh build <environment> [--feature NAME ...]
#     Prepare the selection, retrying with backoff.

case "$1" in
  enable-kvm)
    # Nix detects KVM during installation.
    if [[ ! -c /dev/kvm ]]; then
      echo "::error::The runner did not expose /dev/kvm"
      exit 1
    fi
    sudo chmod 0666 /dev/kvm
    exec 3<>/dev/kvm
    exec 3>&-
    ;;
  build)
    # Registries throttle concurrent pulls. Retry preparation only, never tests.
    for delay in 0 30 60 90; do
      sleep "$delay"
      if nix run .#tmachine -- setup "${@:2}"; then exit 0; fi
    done
    exit 1
    ;;
  *) exit 2 ;;
esac
