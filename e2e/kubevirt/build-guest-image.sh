#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Build the KubeVirt **boot** containerDisk for the OpenShell kubevirt runtime
# (see e2e/kubevirt/README.md).
#
# Produces a local image `openshell/sandbox-vm:dev` containing only what the
# operator owns:
#
#   /boot/vmlinuz-virt     guest kernel (direct kernel boot)
#   /boot/initramfs-virt   guest initramfs: the boot init (initramfs-init.sh),
#                          the guest init (guest-init.sh), the static
#                          openshell-sandbox boundary, the idmap-mount helper,
#                          busybox, the mount/loop/overlay/virtiofs modules and
#                          mke2fs (to format the per-boot writable disk)
#
# There is no workload userland in this image: the sandbox's root filesystem
# is built from the sandbox's own OCI image by the driver's prep Job
# (deploy/kubevirt/image-prep/) and attached as a read-only disk. Only the
# operator decides what *boots* — kernel, init and the sandbox binary — so a
# workload image can never substitute them.
#
# Usage: e2e/kubevirt/build-guest-image.sh [image-tag]
#        (then: k3d image import <image-tag> -c <cluster>)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE_TAG="${1:-openshell/sandbox-vm:dev}"
WORKDIR="$(mktemp -d /tmp/openshell-guest.XXXXXX)"
CARGO_TARGET="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
# The guest is musl (Alpine userland in the initramfs): the supervisor must be
# the fully static musl build (same requirement as the published supervisor
# image, see .github/workflows/rust-native-build.yml).
SUPERVISOR="${CARGO_TARGET}/x86_64-unknown-linux-musl/release/openshell-sandbox"

KUBEVIRT_VERSION="${KUBEVIRT_VERSION:-v1.9.1}"

command -v qemu-img >/dev/null || { echo "qemu-img is required" >&2; exit 1; }
cleanup() {
    if [ -z "${KEEP_WORKDIR:-}" ] && [ -n "${WORKDIR:-}" ] && [ -d "${WORKDIR}" ]; then
        rm -rf "${WORKDIR}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
# Always invoke cargo build: it is incremental, and a bare [ -x ] check
# silently ships a stale binary whenever a shared CARGO_TARGET_DIR already
# holds one from another checkout (which is exactly how an old-branch
# supervisor once ended up in an image built from current main).
(cd "${REPO_ROOT}" && cargo build --release -p openshell-sandbox --target x86_64-unknown-linux-musl)
echo "==> guest supervisor: $("${SUPERVISOR}" --version)"

echo "==> workdir ${WORKDIR}"

# 1. Fetch the kernel, the stock initramfs and e2fsprogs from the Alpine
#    linux-virt package. The initramfs is our base: it already carries busybox,
#    the module tree for this exact kernel, and musl.
docker rm -f openshell-guest-base >/dev/null 2>&1 || true
docker run --name openshell-guest-base alpine:3.22 sh -c '
    set -eu
    apk add --no-cache linux-virt e2fsprogs >/dev/null
'
docker cp openshell-guest-base:/boot/vmlinuz-virt "${WORKDIR}/vmlinuz-virt"
docker cp openshell-guest-base:/boot/initramfs-virt "${WORKDIR}/initramfs-virt.stock"
docker cp openshell-guest-base:/sbin/mke2fs "${WORKDIR}/mke2fs"
# Alpine's initramfs carries only the modules needed to find a root device.
# The guest also needs `af_packet` (busybox's DHCP client opens an AF_PACKET
# socket, and module autoloading is broken in the guest because the workload
# image has no kmod), so the module is staged and insmod'ed by the boot init.
docker cp openshell-guest-base:/lib/modules \
    "${WORKDIR}/modules" 2>/dev/null || true
AF_PACKET_KO="$(find "${WORKDIR}/modules" -name 'af_packet.ko*' | head -1)"
[ -n "${AF_PACKET_KO}" ] || { echo "af_packet.ko not found in linux-virt" >&2; exit 1; }
cp "${AF_PACKET_KO}" "${WORKDIR}/af_packet.ko"
docker rm openshell-guest-base >/dev/null

# 2. The idmapped-mount helper (static musl): remounts the virtiofs workspace
#    share with an idmap so the workload uid can write through the
#    unprivileged virtiofsd.
cp "${REPO_ROOT}/e2e/kubevirt/idmap-mount.c" "${WORKDIR}/idmap-mount.c"
cp "${REPO_ROOT}/e2e/kubevirt/initramfs-init.sh" "${WORKDIR}/initramfs-init.sh"
cp "${REPO_ROOT}/e2e/kubevirt/guest-init.sh" "${WORKDIR}/guest-init.sh"
cp "${SUPERVISOR}" "${WORKDIR}/openshell-sandbox"

# 3. Assemble the initramfs: the stock one, our boot init, and the operator's
#    binaries under /opt/openshell. All filesystem work happens inside a
#    container so ownership is correct without root on the host.
docker run --rm -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
    -e "STOCK_INITRAMFS=${WORKDIR}/initramfs-virt.stock" \
    -v "${WORKDIR}:/work:Z" alpine:3.22 sh -c '
    set -eu
    # e2fsprogs supplies the mke2fs shared objects: the resolved set is copied
    # out of this container, so the build and the source image must agree on
    # the exact package (both are the same alpine tag above).
    apk add --no-cache gcc musl-dev linux-headers binutils e2fsprogs \
        busybox-static >/dev/null

    mkdir -p /work/initrd
    cd /work/initrd
    zcat /work/initramfs-virt.stock | cpio -idm --quiet

    # The boot init replaces the stock one (which would try to find a root
    # device: there is none, the boot init builds the overlay root itself).
    cp /work/initramfs-init.sh init
    chmod 0755 init

    mkdir -p opt/openshell usr/local/bin
    cp /work/guest-init.sh opt/openshell/init
    cp /work/openshell-sandbox usr/local/bin/openshell-sandbox
    chmod 0755 opt/openshell/init usr/local/bin/openshell-sandbox

    # mke2fs formats the per-boot writable disk in the boot init. It is a
    # musl dynamic binary, so copy its shared objects too; the initramfs
    # libs are already musl, and copying the resolved set is what makes
    # mke2fs runnable before any root filesystem exists.
    cp /work/mke2fs sbin/mke2fs
    chmod 0755 sbin/mke2fs
    # Copy the resolved shared objects of mke2fs. ldd must succeed: a "not found"
    # line means the initramfs would carry an mke2fs that cannot run, which the
    # guest only discovers when it formats the writable disk.
    libs="$(ldd /work/mke2fs)"
    if echo "${libs}" | grep -q "not found"; then
        echo "${libs}" >&2
        echo "mke2fs has unresolved shared objects" >&2
        exit 1
    fi
    for lib in $(echo "${libs}" | grep -o "/[^ ]*\.so[^ ]*"); do
        mkdir -p ".$(dirname "${lib}")"
        cp "${lib}" ".${lib}"
    done

    # The guest init runs with the workload image as root, which is
    # usually glibc: the initramfs busybox is dynamically linked against musl,
    # so it cannot run there. A static busybox is the guest-init toolset.
    cp /bin/busybox.static usr/local/bin/openshell-busybox
    chmod 0755 usr/local/bin/openshell-busybox

    cp /work/af_packet.ko lib/modules/af_packet.ko
    chmod 0644 lib/modules/af_packet.ko

    cc -static -O2 -o usr/local/bin/idmap-mount /work/idmap-mount.c
    chmod 0755 usr/local/bin/idmap-mount

    find . | cpio -o -H newc --quiet | gzip -9 > /work/initramfs-virt

    chown -R "${HOST_UID}:${HOST_GID}" /work
'

# 4. Sanity: the initramfs must carry everything the boot init mounts with.
# The listing is taken once and grepped from a file: grepping the live
# pipeline would exit early and SIGPIPE cpio, which `pipefail` reports as a
# failure of the whole pipeline.
zcat "${WORKDIR}/initramfs-virt" | cpio -t --quiet 2>/dev/null \
    | sed -e 's|^\./||' > "${WORKDIR}/initramfs.list" \
    || { echo "the initramfs cannot be listed" >&2; exit 1; }
for required in opt/openshell/init usr/local/bin/openshell-sandbox \
    usr/local/bin/openshell-busybox usr/local/bin/idmap-mount sbin/mke2fs \
    lib/modules/af_packet.ko bin/busybox init; do
    if ! grep -qx "${required}" "${WORKDIR}/initramfs.list"; then
        echo "initramfs is missing ${required}" >&2
        exit 1
    fi
done
echo "==> initramfs assembled ($(stat -c %s "${WORKDIR}/initramfs-virt") bytes)"

# 5. Assemble the containerDisk image. KubeVirt >= 1.9 runs each containerDisk
#    image as a virt-launcher init container executing
#    /container-disk-binary/usr/bin/container-disk, so the helper binary (taken
#    from the matching virt-launcher image) must ship inside the image itself.
docker pull "quay.io/kubevirt/virt-launcher:${KUBEVIRT_VERSION}" >/dev/null 2>&1 || true
docker rm -f openshell-vl-ref >/dev/null 2>&1 || true
docker create --name openshell-vl-ref "quay.io/kubevirt/virt-launcher:${KUBEVIRT_VERSION}" >/dev/null
docker cp openshell-vl-ref:/usr/bin/container-disk "${WORKDIR}/container-disk"
docker rm openshell-vl-ref >/dev/null

cat > "${WORKDIR}/Dockerfile" <<EOF
# syntax=docker/dockerfile:1.4
FROM scratch
COPY vmlinuz-virt /boot/vmlinuz-virt
COPY initramfs-virt /boot/initramfs-virt
COPY container-disk /container-disk-binary/usr/bin/container-disk
EOF
docker build -t "${IMAGE_TAG}" "${WORKDIR}"

echo "==> built ${IMAGE_TAG} (boot artifacts only: no workload userland)"
docker image inspect "${IMAGE_TAG}" --format 'size: {{.Size}} bytes'
echo "==> import into the cluster with: k3d image import ${IMAGE_TAG} -c openshell-kubevirt"
