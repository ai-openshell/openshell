#!/bin/sh
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# KubeVirt workload image prep: turn a sandbox's OCI image into the read-only
# ext4 filesystem the guest mounts as its root.
#
# Runs as the `prepare` container of the driver-rendered Job
# (crates/openshell-driver-kubernetes/src/kubevirt_image.rs). Inputs:
#
#   OPENSHELL_IMAGE_REFERENCE       the image the sandbox asked for
#   OPENSHELL_IMAGE_CACHE_DIR       the cache PVC's mount point (/cache)
#   OPENSHELL_IMAGE_DISK_PATH       where to write the ext4 file
#   OPENSHELL_IMAGE_PULL_SECRET_DIR directory of mounted dockerconfigjson
#                                   files (one subdirectory per Secret), or
#                                   unset
#
# The output is a *filesystem this script builds*, never a filesystem the
# image supplied: the layers are unpacked into a scratch directory and
# `mke2fs -d` renders a fresh ext4 from them. That is what keeps a workload
# image from smuggling a prepared disk into a KubeVirt sandbox.
#
# Everything here is optional-but-loud: a failure exits non-zero, which the
# driver reports as a terminal `ImagePrepFailed` condition naming the reason.

set -eu

: "${OPENSHELL_IMAGE_REFERENCE:?the driver must pass the image reference}"
: "${OPENSHELL_IMAGE_CACHE_DIR:?the driver must pass the cache directory}"
: "${OPENSHELL_IMAGE_DISK_PATH:?the driver must pass the output file path}"

log() {
    printf '[image-prep] %s\n' "$*" >&2
}

SCRATCH=/scratch
AUTHFILE="${SCRATCH}/auth.json"
OCI_LAYOUT="${SCRATCH}/oci"
ROOTFS="${SCRATCH}/rootfs"

mkdir -p "${SCRATCH}" "${OPENSHELL_IMAGE_CACHE_DIR}"
rm -rf "${OCI_LAYOUT}" "${ROOTFS}"
mkdir -p "${OCI_LAYOUT}"

# 1. Merge every mounted pull secret into one auth file for skopeo. The
#    driver mounts them read-only, one directory per Secret, each with the
#    `.dockerconfigjson` payload under `dockerconfigjson`. A missing or empty
#    inventory means "anonymous pull", which public images allow.
auth_args=""
if [ -n "${OPENSHELL_IMAGE_PULL_SECRET_DIR:-}" ] && [ -d "${OPENSHELL_IMAGE_PULL_SECRET_DIR}" ]; then
    printf '{"auths":{}}' > "${AUTHFILE}"
    found=0
    for secret_dir in "${OPENSHELL_IMAGE_PULL_SECRET_DIR}"/*; do
        [ -f "${secret_dir}/dockerconfigjson" ] || continue
        found=1
        jq -s '{"auths": (.[0].auths // {} ) * (.[1].auths // {})}' \
            "${AUTHFILE}" "${secret_dir}/dockerconfigjson" > "${AUTHFILE}.next"
        mv "${AUTHFILE}.next" "${AUTHFILE}"
    done
    if [ "${found}" = "1" ]; then
        auth_args="--authfile ${AUTHFILE}"
        log "using $(jq -r '.auths | length' "${AUTHFILE}") pull credential(s) from the operator's secrets"
    else
        log "no usable pull-secret material found; pulling anonymously"
    fi
fi

# 2. Pull the image into an OCI layout. The reference is resolved here and
#    recorded with the disk, so an audit can see which digest a tag meant.
log "pulling ${OPENSHELL_IMAGE_REFERENCE}"
# shellcheck disable=SC2086
skopeo copy --retry-times 3 --quiet ${auth_args} \
    "docker://${OPENSHELL_IMAGE_REFERENCE}" "oci:${OCI_LAYOUT}:openshell"

DIGEST="$(skopeo inspect --raw "oci:${OCI_LAYOUT}:openshell" | sha256sum | cut -d' ' -f1)"
log "resolved digest sha256:${DIGEST}"

# 3. Unpack the layers. `umoci raw unpack` applies whiteouts and preserves
#    ownership, modes, xattrs and device nodes, which is what the guest's root
#    filesystem must contain for the image to behave like itself.
log "unpacking the image filesystem"
umoci raw unpack --image "${OCI_LAYOUT}:openshell" "${ROOTFS}"
[ -d "${ROOTFS}" ] || { log "umoci produced no rootfs"; exit 1; }

# 4. The image's own /sandbox is the workspace seed (the pod path seeds the
#    workspace from the image the same way); nothing else is added.
if [ -d "${ROOTFS}/sandbox" ]; then
    log "image carries /sandbox; the guest seeds the workspace from it"
fi

# 5. Record the provenance inside the filesystem itself, so the guest can
#    report which reference/digest it is running even when the cache PVC is
#    shared by several sandboxes. It lives under /etc because the workload's
#    filesystem policy may deny reads of files at the root of `/` while /etc
#    stays readable (the same place the distribution's own os-release lives).
mkdir -p "${ROOTFS}/etc"
cat > "${ROOTFS}/etc/openshell-image" <<EOF
reference=${OPENSHELL_IMAGE_REFERENCE}
digest=sha256:${DIGEST}
EOF
chmod 0444 "${ROOTFS}/etc/openshell-image"

# 6. Size the ext4 to the content: everything in the tree plus a fifth for the
#    filesystem's own metadata (inode tables, journals, directory blocks),
#    rounded up to MiB, with a floor that keeps small images comfortable. A
#    disk larger than the claim is a clear failure instead of a half-written
#    filesystem.
CONTENT_BYTES="$(du -sb "${ROOTFS}" | cut -f1)"
EXTRA_BYTES=$(( CONTENT_BYTES / 5 ))
[ "${EXTRA_BYTES}" -ge 67108864 ] || EXTRA_BYTES=67108864
DISK_BYTES=$(( CONTENT_BYTES + EXTRA_BYTES + 67108864 ))
DISK_MIB=$(( (DISK_BYTES + 1048575) / 1048576 ))
log "content ${CONTENT_BYTES} bytes; formatting a ${DISK_MIB} MiB ext4"

# 7. Render the filesystem. `-d` copies the tree into a fresh ext4 and
#    restores its ownership (the reason this container needs uid 0; nothing
#    else in the Job is privileged).
mke2fs -q -F -t ext4 -E "root_owner=0:0" -d "${ROOTFS}" \
    "${OPENSHELL_IMAGE_DISK_PATH}" "${DISK_MIB}M" || {
    log "mke2fs failed (does the image fit kubevirt.image_cache_size?)"
    exit 1
}

# 8. Make the result visible to anything that mounts the claim: the guest
#    loop-mounts this file read-only.
sync
chmod 0444 "${OPENSHELL_IMAGE_DISK_PATH}"
log "prepared ${OPENSHELL_IMAGE_DISK_PATH} (${DISK_MIB} MiB) from ${OPENSHELL_IMAGE_REFERENCE}"
