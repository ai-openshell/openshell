#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Mixed-runtime acceptance run for one gateway serving both a pod runtime and a
# `kubevirt` runtime (see e2e/kubevirt/README.md).
#
# What this lane proves:
#
#   1. one gateway, one deployment, two named runtime profiles: a `pod`
#      default and a `kubevirt` profile,
#   2. `openshell sandbox create --runtime pod` provisions an
#      `agents.x-k8s.io` Sandbox CR and `--runtime vm` a `kubevirt.io/v1`
#      VirtualMachine — each lands on the backend its profile names,
#   3. both carry the `openshell.ai/runtime` stamp naming the profile that
#      created them (the pod path on the Sandbox CR, the kubevirt path on the
#      VirtualMachine), and neither owns an object on the other backend,
#   4. both reach Ready and run a workload through the same API (`sandbox
#      exec`, `sandbox get`, `sandbox list`),
#   5. `sandbox delete` removes each backend's objects with no leftovers.
#
# The gateway must be started with both profiles and `default_runtime = "pod"`:
#
#   OPENSHELL_KUBEVIRT_DEFAULT_RUNTIME=pod e2e/kubevirt/demo.sh &
#   e2e/kubevirt/run-mixed-runtime.sh
#
# Every step fails the run on error. Manual lane: nothing in CI schedules it.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CARGO_TARGET="${CARGO_TARGET_DIR:-${ROOT}/target}"
OPENSHELL_CLI="${CARGO_TARGET}/release/openshell"
SANDBOX_NAMESPACE="${OPENSHELL_KUBEVIRT_NAMESPACE:-kubevirt-sandboxes}"
POD_NAME="${OPENSHELL_KUBEVIRT_MIXED_POD_NAME:-mixed-pod}"
VM_NAME="${OPENSHELL_KUBEVIRT_MIXED_VM_NAME:-mixed-vm}"
# Both sandboxes boot the same workload image reference, so the kubevirt
# profile's shared image cache is exercised by a sandbox that a pod sandbox
# runs the same bytes of.
WORKLOAD_IMAGE="${OPENSHELL_KUBEVIRT_WORKLOAD_IMAGE:-alpine:3.22}"

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

cleanup() {
    local rc=$?
    if [ "${rc}" -ne 0 ]; then
        echo >&2
        echo "mixed-runtime run failed (rc=${rc}); tearing down..." >&2
        "${OPENSHELL_CLI}" sandbox delete "${POD_NAME}" >/dev/null 2>&1 || true
        "${OPENSHELL_CLI}" sandbox delete "${VM_NAME}" >/dev/null 2>&1 || true
    fi
    exit "${rc}"
}
trap cleanup EXIT

sandbox_phase() {
    "${OPENSHELL_CLI}" sandbox get "$1" 2>/dev/null | grep -a "Phase:" | head -1 \
        | sed 's/^ *//' || true
}

wait_for_phase() {
    local name="$1" timeout_secs="${2:-900}" deadline got
    deadline=$(( $(date +%s) + timeout_secs ))
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        got="$(sandbox_phase "${name}")"
        case "${got}" in
            "Phase: Ready") return 0 ;;
            "Phase: Error") fail "${name} reached Error while waiting for Ready" ;;
        esac
        sleep 5
    done
    fail "timed out waiting for ${name} to reach Ready (got '${got:-none}')"
}

cr_jsonpath() {
    local name="$1" path="$2"
    kubectl get sandboxes.agents.x-k8s.io -n "${SANDBOX_NAMESPACE}" \
        -l "openshell.ai/sandbox-name=${name}" -o "jsonpath=${path}" 2>/dev/null || true
}

vm_jsonpath() {
    local name="$1" path="$2"
    kubectl get vm -n "${SANDBOX_NAMESPACE}" \
        -l "openshell.ai/sandbox-name=${name}" -o "jsonpath=${path}" 2>/dev/null || true
}

step "0/5 clear a previous run"
"${OPENSHELL_CLI}" sandbox delete "${POD_NAME}" >/dev/null 2>&1 || true
"${OPENSHELL_CLI}" sandbox delete "${VM_NAME}" >/dev/null 2>&1 || true
for selector in "openshell.ai/sandbox-name=${POD_NAME}" "openshell.ai/sandbox-name=${VM_NAME}"; do
    kubectl delete vm,sandboxes.agents.x-k8s.io,pod,svc,secret,pvc,netpol \
        -n "${SANDBOX_NAMESPACE}" -l "${selector}" --wait=true --ignore-not-found \
        >/dev/null 2>&1 || true
done

step "1/5 create one sandbox per runtime profile"
"${OPENSHELL_CLI}" sandbox create --detach --name "${POD_NAME}" \
    --runtime pod \
    --from "${WORKLOAD_IMAGE}" \
    -- /bin/sleep infinity || fail "pod sandbox create failed"
"${OPENSHELL_CLI}" sandbox create --detach --name "${VM_NAME}" \
    --runtime vm \
    --from "${WORKLOAD_IMAGE}" \
    -- /bin/sleep infinity || fail "kubevirt sandbox create failed"
echo "created ${POD_NAME} (runtime=pod) and ${VM_NAME} (runtime=vm)"

step "2/5 each sandbox landed on the backend its profile names"
POD_CR="$(cr_jsonpath "${POD_NAME}" '{.items[0].metadata.name}')"
[ -n "${POD_CR}" ] || fail "the pod runtime sandbox has no Agent Sandbox CR"
POD_STAMP="$(cr_jsonpath "${POD_NAME}" '{.items[0].metadata.annotations.openshell\.ai/runtime}')"
[ "${POD_STAMP}" = "pod" ] \
    || fail "the Sandbox CR stamp is '${POD_STAMP}', expected 'pod'"
VM_POD_CR="$(cr_jsonpath "${VM_NAME}" '{.items[0].metadata.name}')"
[ -z "${VM_POD_CR}" ] || fail "the kubevirt sandbox also created an Agent Sandbox CR"

VM_CR="$(vm_jsonpath "${VM_NAME}" '{.items[0].metadata.name}')"
[ -n "${VM_CR}" ] || fail "the kubevirt sandbox has no VirtualMachine"
VM_STAMP="$(vm_jsonpath "${VM_NAME}" '{.items[0].metadata.annotations.openshell\.ai/runtime}')"
[ "${VM_STAMP}" = "vm" ] \
    || fail "the VirtualMachine stamp is '${VM_STAMP}', expected 'vm'"
POD_VM="$(vm_jsonpath "${POD_NAME}" '{.items[0].metadata.name}')"
[ -z "${POD_VM}" ] || fail "the pod sandbox also created a VirtualMachine"
echo "pod: Sandbox CR ${POD_CR} (openshell.ai/runtime=${POD_STAMP})"
echo "vm:  VirtualMachine ${VM_CR} (openshell.ai/runtime=${VM_STAMP})"

step "3/5 both sandboxes reach Ready through the same API"
wait_for_phase "${POD_NAME}"
wait_for_phase "${VM_NAME}"
LISTED="$("${OPENSHELL_CLI}" sandbox list 2>/dev/null || true)"
grep -q "${POD_NAME}" <<<"${LISTED}" || fail "sandbox list omits ${POD_NAME}"
grep -q "${VM_NAME}" <<<"${LISTED}" || fail "sandbox list omits ${VM_NAME}"
echo "both sandboxes are Ready and listed by one gateway"

step "4/5 both run a workload"
POD_UNAME="$("${OPENSHELL_CLI}" sandbox exec "${POD_NAME}" -- uname -s 2>/dev/null | tail -1)"
[ "${POD_UNAME}" = "Linux" ] || fail "pod sandbox exec failed (got '${POD_UNAME}')"
VM_UNAME="$("${OPENSHELL_CLI}" sandbox exec "${VM_NAME}" -- uname -s 2>/dev/null | tail -1)"
[ "${VM_UNAME}" = "Linux" ] || fail "vm sandbox exec failed (got '${VM_UNAME}')"
POD_ID="$("${OPENSHELL_CLI}" sandbox exec "${POD_NAME}" -- cat /etc/os-release 2>/dev/null \
    | sed -n 's/^ID=//p' | head -1)"
VM_ID="$("${OPENSHELL_CLI}" sandbox exec "${VM_NAME}" -- cat /etc/os-release 2>/dev/null \
    | sed -n 's/^ID=//p' | head -1)"
[ "${POD_ID}" = "alpine" ] || fail "pod sandbox root is not ${WORKLOAD_IMAGE} (ID=${POD_ID})"
[ "${VM_ID}" = "alpine" ] || fail "vm sandbox root is not ${WORKLOAD_IMAGE} (ID=${VM_ID})"
echo "pod sandbox and vm sandbox both run ${WORKLOAD_IMAGE}"

# Deletion is asynchronous in both backends: the VM keeps a KubeVirt
# finalizer until its VMI (and virt-launcher pod) terminate, so wait for the
# object rather than assuming it is gone when the RPC returns.
wait_for_object_gone() {
    local kind="$1" name="$2" timeout_secs="${3:-180}" deadline
    deadline=$(( $(date +%s) + timeout_secs ))
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        if [ "${kind}" = "cr" ]; then
            [ -z "$(cr_jsonpath "${name}" '{.items[0].metadata.name}')" ] && return 0
        else
            [ -z "$(vm_jsonpath "${name}" '{.items[0].metadata.name}')" ] && return 0
        fi
        sleep 5
    done
    return 1
}

step "5/5 delete removes each backend's objects"
"${OPENSHELL_CLI}" sandbox delete "${POD_NAME}" >/dev/null || fail "pod sandbox delete failed"
"${OPENSHELL_CLI}" sandbox delete "${VM_NAME}" >/dev/null || fail "vm sandbox delete failed"
wait_for_object_gone cr "${POD_NAME}" \
    || fail "the pod sandbox's Agent Sandbox CR survived delete"
wait_for_object_gone vm "${VM_NAME}" \
    || fail "the kubevirt sandbox's VirtualMachine survived delete"
LEFTOVERS="$(kubectl get pod,svc,secret,pvc,netpol -n "${SANDBOX_NAMESPACE}" \
    -l "openshell.ai/sandbox-name=${POD_NAME}" -o name 2>/dev/null || true)"
[ -z "${LEFTOVERS}" ] || fail "pod sandbox leftovers: ${LEFTOVERS}"
LEFTOVERS="$(kubectl get pod,svc,secret,pvc,netpol -n "${SANDBOX_NAMESPACE}" \
    -l "openshell.ai/sandbox-name=${VM_NAME}" -o name 2>/dev/null || true)"
[ -z "${LEFTOVERS}" ] || fail "kubevirt sandbox leftovers: ${LEFTOVERS}"

echo
echo "mixed runtime complete: one gateway, a pod default runtime and a kubevirt"
echo "runtime, one sandbox of each on its own backend with the"
echo "openshell.ai/runtime stamp, both Ready and running a workload, and a"
echo "clean delete on both."
