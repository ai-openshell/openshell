#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Split-image acceptance run for KubeVirt-mode sandboxes against a running
# gateway (started by e2e/kubevirt/demo.sh; see e2e/kubevirt/README.md).
#
# What this lane proves, in one sandbox booting a **stock distribution image**
# (ubuntu:24.04 by default) rather than a purpose-built guest:
#
#   1. the workload's root filesystem IS the requested image (its own
#      /etc/os-release, its own userland — not an Alpine guest with the image
#      unpacked somewhere),
#   2. the image arrived as a *driver-built* ext4 filesystem: one shared,
#      read-only cache PVC per image reference, prepared by a Job from the
#      sandbox's image, with the reference and digest recorded inside the
#      filesystem,
#   3. the guest booted the operator's bytes: the boundary runs from the
#      boot image's staged path, and PID 1 is the boot-image guest init,
#   4. the writable layer is the per-boot emptyDisk: a write to the root
#      filesystem does not reach the image disk and does not survive a stop,
#   5. NEGATIVE: the workload cannot change what boots — it cannot write the
#      boundary binary, the guest init, or the image disk, and it cannot
#      install a modified sandbox binary: those paths are root-owned in a
#      read-only lower layer, and the workload is unprivileged,
#   6. after stop/start the same read-only image disk is reused (the cache is
#      shared, not rebuilt), and the workload's writes to / are gone again.
#
# Every step fails the run on error. Manual lane: nothing in CI schedules it.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CARGO_TARGET="${CARGO_TARGET_DIR:-${ROOT}/target}"
OPENSHELL_CLI="${CARGO_TARGET}/release/openshell"
SANDBOX_NAMESPACE="${OPENSHELL_KUBEVIRT_NAMESPACE:-kubevirt-sandboxes}"
NAME="${OPENSHELL_KUBEVIRT_SPLIT_NAME:-kubevirt-split}"
WORKLOAD_IMAGE="${OPENSHELL_KUBEVIRT_WORKLOAD_IMAGE:-ubuntu:24.04}"
# The lane needs one writable path that lives on the guest's *overlay* (not the
# workspace PVC) to show where the workload's writes land and that they are
# discarded on stop: split-policy.yaml grants /var/tmp read-write.
SPLIT_POLICY="${ROOT}/e2e/kubevirt/split-policy.yaml"
VM_SELECTOR="openshell.ai/sandbox-name=${NAME}"

step() { echo; echo "=== $* ==="; }
fail() { echo "FAIL: $*" >&2; exit 1; }

WORKDIR="$(mktemp -d /tmp/kubevirt-split-XXXXXX)"
cleanup() {
    local rc=$?
    if [ "${rc}" -ne 0 ]; then
        echo >&2
        echo "split-image run failed (rc=${rc}); tearing down '${NAME}'..." >&2
        "${OPENSHELL_CLI}" sandbox delete "${NAME}" >/dev/null 2>&1 || true
        kubectl delete vm -n "${SANDBOX_NAMESPACE}" -l "${VM_SELECTOR}" \
            --wait=false --ignore-not-found >/dev/null 2>&1 || true
    fi
    rm -rf "${WORKDIR}"
    exit "${rc}"
}
trap cleanup EXIT

sandbox_phase() {
    "${OPENSHELL_CLI}" sandbox get "${NAME}" 2>/dev/null | grep -a "Phase:" | head -1 \
        | sed 's/^ *//' || true
}

wait_for_phase() {
    local expected="$1" timeout_secs="${2:-900}" deadline got
    deadline=$(( $(date +%s) + timeout_secs ))
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        got="$(sandbox_phase)"
        case "${got}" in
            "Phase: ${expected}") return 0 ;;
            "Phase: Error") fail "sandbox reached Error while waiting for ${expected}" ;;
        esac
        sleep 5
    done
    fail "timed out waiting for phase ${expected} (got '${got:-none}')"
}

vm_jsonpath() {
    kubectl get vm -l "${VM_SELECTOR}" -n "${SANDBOX_NAMESPACE}" \
        -o "jsonpath=$1" 2>/dev/null
}

# The exec channel can report a benign teardown error after the output was
# delivered completely; content assertions decide success.
exec_in_sandbox() {
    "${OPENSHELL_CLI}" sandbox exec "${NAME}" -- "$@" || {
        local rc=$?
        [ "${rc}" = "74" ] || return "${rc}"
        return 0
    }
}

step "0/6 clear a previous run and create the sandbox from ${WORKLOAD_IMAGE}"
"${OPENSHELL_CLI}" sandbox delete "${NAME}" >/dev/null 2>&1 || true
kubectl delete vm -n "${SANDBOX_NAMESPACE}" -l "${VM_SELECTOR}" --wait=true \
    --ignore-not-found >/dev/null 2>&1 || true
kubectl delete pod,svc,secret,pvc,netpol -n "${SANDBOX_NAMESPACE}" \
    -l "${VM_SELECTOR}" --ignore-not-found >/dev/null 2>&1 || true
"${OPENSHELL_CLI}" sandbox create --detach --name "${NAME}" \
    --from "${WORKLOAD_IMAGE}" \
    --policy "${SPLIT_POLICY}" \
    -- /bin/sleep infinity || fail "sandbox create failed"
wait_for_phase Ready
SBX_ID="$(vm_jsonpath '{.items[0].metadata.labels.openshell\.ai/sandbox-id}')"
[ -n "${SBX_ID}" ] || fail "VM carries no sandbox-id label"

step "1/6 the workload root filesystem IS the requested image"
exec_in_sandbox cat /etc/os-release | tee "${WORKDIR}/os-release.log"
grep -q "^ID=ubuntu" "${WORKDIR}/os-release.log" \
    || fail "/etc/os-release is not the workload image's (expected ubuntu)"
grep -qE '^VERSION_ID="?24\.04' "${WORKDIR}/os-release.log" \
    || fail "/etc/os-release is not ubuntu:24.04"
exec_in_sandbox cat /etc/openshell-image | tee "${WORKDIR}/image.log"
grep -qx "reference=${WORKLOAD_IMAGE}" "${WORKDIR}/image.log" \
    || fail "the prepared filesystem does not record the requested reference"
DIGEST="$(sed -n 's/^digest=sha256:\(.*\)$/\1/p' "${WORKDIR}/image.log")"
[ "${#DIGEST}" = "64" ] || fail "the prepared filesystem does not record a sha256 digest"
echo "workload root is ${WORKLOAD_IMAGE} (digest sha256:${DIGEST:0:12}…)"
# The old purpose-built guest's userland must not be present: this is a stock
# distribution image, not an Alpine guest with the image unpacked somewhere.
if exec_in_sandbox test -f /etc/alpine-release; then
    fail "the guest is still the purpose-built Alpine image"
fi

step "2/6 the image disk is a driver-built, shared, read-only cache PVC"
IMAGE_PVC="$(vm_jsonpath '{.items[0].metadata.annotations.openshell\.ai/kubevirt-workload-image-disk}')"
[ -n "${IMAGE_PVC}" ] || fail "VM carries no workload image disk annotation"
kubectl get pvc -n "${SANDBOX_NAMESPACE}" "${IMAGE_PVC}" \
    -o 'jsonpath={.metadata.annotations.openshell\.ai/kubevirt-image-prepared-at}' \
    | grep -q . || fail "the image disk PVC has no prepared stamp"
echo "cache PVC: ${IMAGE_PVC} (prepared, shared per reference)"
# The prep Job's pod must never carry a ServiceAccount token: it runs the
# sandbox's own image and has no business talking to the API.
JOB="$(kubectl get jobs -n "${SANDBOX_NAMESPACE}" \
    -l openshell.ai/component=kubevirt-image-cache \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)"
if [ -n "${JOB}" ]; then
    kubectl get job -n "${SANDBOX_NAMESPACE}" "${JOB}" \
        -o 'jsonpath={.spec.template.spec.automountServiceAccountToken}' \
        | grep -qx "false" || fail "the prep Job mounts a ServiceAccount token"
    echo "prep Job ${JOB}: no ServiceAccount token, cache PVC shared"
fi

step "3/6 the guest booted the operator's bytes"
exec_in_sandbox cat /proc/1/comm | grep -qx init \
    || fail "PID 1 is not the boot image's guest init"
# The boundary binary and guest init are staged from the boot image (not from
# the workload image), which is the whole point of the split.
if exec_in_sandbox sh -c 'test -x /run/openshell/openshell-sandbox'; then
    echo "boundary runs from the boot image's staged path (/run/openshell)"
else
    fail "no boundary binary staged from the boot image"
fi
exec_in_sandbox sh -c 'mount | grep -q " /run/lower .*ro,"' \
    || fail "the image disk is not mounted read-only"

step "4/6 the writable layer is per-boot and never the image disk"
# /var/tmp is granted read-write by split-policy.yaml and is on the guest's
# root filesystem, i.e. the overlay's writable upper (the emptyDisk).
exec_in_sandbox sh -c 'echo root-write-ok > /var/tmp/overlay-marker && cat /var/tmp/overlay-marker' \
    | grep -qx root-write-ok || fail "the workload cannot write its root filesystem"
# The image disk is the overlay's lower layer, mounted read-only: the same
# path must not appear there.
exec_in_sandbox sh -c 'test ! -e /run/lower/var/tmp/overlay-marker' \
    || fail "a workload write reached the read-only image disk"
echo "root writes land in the writable overlay, not the image disk"

step "5/6 NEGATIVE: the workload cannot change what boots"
# Every one of these must fail. `obj` is the boot image's boundary; `init` is
# the guest init; the image disk is the read-only lower filesystem.
for target in \
    /run/openshell/openshell-sandbox \
    /run/openshell/init \
    /run/lower/etc/openshell-image; do
    if exec_in_sandbox sh -c "echo tampered > ${target}"; then
        fail "the workload replaced ${target}"
    fi
done
echo "boundary, guest init and image disk are not writable by the workload"
# A root-owned copy on the overlay is *not* a boundary (a root workload could
# shadow anything in-guest), but the workload is unprivileged here: writing to
# the boundary's directory, or setting a setuid bit on a copy, must fail too.
if exec_in_sandbox sh -c 'echo tampered > /usr/local/bin/openshell-sandbox'; then
    fail "the workload can create a shadow boundary binary on the overlay"
fi
if exec_in_sandbox sh -c 'cp /run/openshell/openshell-sandbox /tmp/fake && chmod u+s /tmp/fake'; then
    fail "the workload can copy the boundary and make it setuid"
fi
echo "no shadow boundary, no setuid escalation"
# The image disk is attached read-only at the device level, not only mounted
# read-only: the kernel reports the loop device's read-only flag, and the block
# device itself refuses writes.
LOOP_NAME="$(exec_in_sandbox sh -c \
    'losetup -a | sed -n "s|^/dev/\(loop[0-9]*\):.*rootfs.ext4.*|\1|p" | head -1')"
[ -n "${LOOP_NAME}" ] || fail "the guest does not report the image disk's loop device"
LOOP_RO="$(exec_in_sandbox cat "/sys/block/${LOOP_NAME}/ro" | tr -d '[:space:]')"
[ "${LOOP_RO}" = "1" ] \
    || fail "the kernel does not report /dev/${LOOP_NAME} as read-only (got '${LOOP_RO}')"
if exec_in_sandbox sh -c "printf x > /dev/${LOOP_NAME}"; then
    fail "the image disk's block device accepted a write from the workload"
fi
echo "the image disk is attached read-only at the device level (/dev/${LOOP_NAME}, ro=1)"

step "6/6 stop/start reuses the shared image disk and wipes the writable layer"
BEFORE_UID="$(vm_jsonpath '{.items[0].metadata.uid}')"
"${OPENSHELL_CLI}" sandbox stop "${NAME}" || fail "stop failed"
deadline=$(( $(date +%s) + 300 ))
while [ "$(sandbox_phase)" != "Phase: Stopped" ]; do
    [ "$(date +%s)" -lt "${deadline}" ] || fail "sandbox did not stop"
    sleep 5
done
"${OPENSHELL_CLI}" sandbox start "${NAME}" || fail "start failed"
wait_for_phase Ready
AFTER_UID="$(vm_jsonpath '{.items[0].metadata.uid}')"
[ "${BEFORE_UID}" = "${AFTER_UID}" ] || fail "the VirtualMachine was replaced across start"
# The per-boot wipe: the marker written in step 4 must be gone.
if exec_in_sandbox sh -c 'test -e /var/tmp/overlay-marker'; then
    fail "the writable layer survived stop/start (the per-boot wipe is broken)"
fi
# The same cache PVC is still attached: the image was not re-prepared under a
# different name.
AFTER_PVC="$(vm_jsonpath '{.items[0].metadata.annotations.openshell\.ai/kubevirt-workload-image-disk}')"
[ "${IMAGE_PVC}" = "${AFTER_PVC}" ] || fail "the workload image disk changed across start"
exec_in_sandbox grep -qx "reference=${WORKLOAD_IMAGE}" /etc/openshell-image \
    || fail "the restarted guest is not on the same image disk"
echo "same VM, same shared image disk; the writable layer was wiped"

step "teardown"
"${OPENSHELL_CLI}" sandbox delete "${NAME}" || fail "delete failed"
kubectl get vm,pod,secret,pvc,netpol -n "${SANDBOX_NAMESPACE}" \
    -l "${VM_SELECTOR}" --no-headers 2>/dev/null | grep -q . \
    && fail "sandbox objects remain after delete"
# The cache PVC/Job are deliberately not owner-referenced to the sandbox: they
# are a shared cache. Drop this lane's cache entry explicitly.
kubectl delete job,pvc -n "${SANDBOX_NAMESPACE}" \
    -l openshell.ai/component=kubevirt-image-cache --ignore-not-found >/dev/null 2>&1 || true
echo "sandbox deleted; shared image cache pruned"

echo
echo "split-image acceptance complete: ${WORKLOAD_IMAGE} boots as the guest root"
echo "from a driver-built read-only ext4, the boundary and guest init come from"
echo "the operator's boot image, the writable layer is per-boot, and the"
echo "workload cannot change any of it."
