#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work_dir="$(mktemp -d)"
trap 'rm -rf "${work_dir}"' EXIT
export CALL_LOG="${work_dir}/calls"

cat > "${work_dir}/kubectl" <<'STUB'
#!/usr/bin/env bash
echo "kubectl $*" >> "${CALL_LOG}"
if [[ " $* " == *" get scaledobjects "* ]]; then
  printf '%s' "${SCALEDOBJECTS}"
  exit "${LIST_STATUS}"
fi
STUB
cat > "${work_dir}/helm" <<'STUB'
#!/usr/bin/env bash
echo "helm $*" >> "${CALL_LOG}"
STUB
chmod +x "${work_dir}/kubectl" "${work_dir}/helm"
export PATH="${work_dir}:${PATH}"

check_delete() {
  local list_status="$1" objects="$2" expected="$3"
  : > "${CALL_LOG}"
  local actual=0
  LIST_STATUS="${list_status}" SCALEDOBJECTS="${objects}" \
    bash "${root}/tasks/scripts/helm-k3s-autoscaling.sh" delete > "${work_dir}/output" 2>&1 || actual=$?
  if [[ "${expected}" == allow ]]; then
    [[ "${actual}" == 0 ]] || { cat "${work_dir}/output"; exit 1; }
    [[ "$(grep -c '^helm uninstall ' "${CALL_LOG}")" == 2 ]]
    grep -q ' delete ' "${CALL_LOG}"
  else
    [[ "${actual}" != 0 ]]
    if grep -Eq '^helm | delete ' "${CALL_LOG}"; then
      echo 'error: add-ons were removed without a successful empty safety list' >&2
      cat "${CALL_LOG}"
      exit 1
    fi
  fi
}

check_delete 1 '' deny
check_delete 1 'scaledobject.keda.sh/partial-result' deny
check_delete 0 'scaledobject.keda.sh/active' deny
check_delete 0 '' allow
echo 'autoscaling add-on removal: failed lists and active scalers preserve the add-ons'
