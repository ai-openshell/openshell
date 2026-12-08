#!/bin/sh
# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# OpenShell KubeVirt initramfs init (boot stage).
#
# This script is packed into the initramfs (e2e/kubevirt/build-guest-image.sh)
# and runs as PID 1 BEFORE any root filesystem exists. It assembles the
# workload's root filesystem from two disks the driver attached, then execs the
# guest init, which continues as PID 1.
#
# Boot plan:
#
#   /dev/vda  the writable overlay upper. KubeVirt's `emptyDisk`: a fresh,
#             blank, sparse disk per boot, discarded when the VM stops — the
#             per-boot wipe. It is formatted here (mke2fs from the initramfs),
#             so the workload's writes to its root filesystem never reach the
#             image disk and never survive a stop.
#   /dev/vdb  the bootstrap config disk (cloudInitNoCloud ISO rendered from the
#             driver's bootstrap Secret); the guest init mounts it.
#   imagedisk a read-only virtio-fs share of the driver-prepared PVC: the ext4
#             filesystem the prep Job built from the sandbox's own OCI image.
#             It is loop-mounted read-only and used as the overlay's lower
#             layer, so the workload's root userland is exactly its image,
#             while nothing the image contains is used to boot.
#   workspace a virtio-fs share of the per-sandbox PVC, mounted at /sandbox by
#             the guest init.
#
# Everything this script needs comes from the initramfs — busybox, the module
# tree, mke2fs, the guest init and the openshell-sandbox boundary — so the
# guest boots the operator's bytes and the workload's image only ever arrives
# as a data disk.

export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# The stock initramfs exposes only /bin/sh; install every busybox applet
# symlink so insmod/sleep/mount/switch_root resolve as commands.
/bin/busybox --install -s /bin

fatal() {
    echo "[boot-init FATAL] $*" >&2
    echo "[boot-init FATAL] powering off" >&2
    sync
    poweroff -f
    while true; do sleep 3600; done
}

mount -t proc proc /proc 2>/dev/null || true
mount -t sysfs sysfs /sys 2>/dev/null || true
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

# Every module the guest needs must be loaded HERE: after switch_root the
# guest's root is the workload image, which has no module tree for this
# kernel, so nothing can be modprobed later.
# `af_packet` is not incidental: module autoloading is broken in the guest (the
# workload image carries no kmod), and busybox's DHCP client opens an
# AF_PACKET socket, which fails with EAFNOSUPPORT without it. Alpine's
# initramfs omits it, so the builder stages the module and it is insmod'ed
# directly (it has no dependencies, so no depmod is needed).
insmod /lib/modules/af_packet.ko 2>/dev/null || true
for module in virtio_blk virtio_net virtiofs overlay ext4 loop isofs; do
    modprobe "${module}" 2>/dev/null || true
done

[ -b /dev/vda ] || fatal "/dev/vda (writable disk) missing (virtio_blk did not load?)"
[ -b /dev/vdb ] || fatal "/dev/vdb (bootstrap config disk) missing"

# The writable disk: formatted on every boot, so the workload's root is fresh
# from its image each time (no journal: the disk is thrown away with the VM).
mkdir -p /upper
mke2fs -q -F -t ext4 -O ^has_journal -E lazy_itable_init=1 /dev/vda \
    || fatal "formatting the writable disk failed"
mount -t ext4 /dev/vda /upper || fatal "mounting the writable disk failed"
mkdir -p /upper/upper /upper/work

# The workload image disk: a read-only virtio-fs share carrying the ext4 the
# driver's prep Job built. Loop-mounted read-only, it is the overlay's lower
# layer; the guest never sees a raw device the workload could have written.
mkdir -p /image
mount -t virtiofs -o ro imagedisk /image || fatal "mounting the image disk share failed"
[ -f /image/rootfs.ext4 ] || fatal "image disk share has no rootfs.ext4"
LOOP_DEVICE="$(losetup -f 2>/dev/null)" || true
[ -n "${LOOP_DEVICE}" ] || fatal "no free loop device for the image disk"
losetup -r "${LOOP_DEVICE}" /image/rootfs.ext4 || fatal "attaching the image disk failed"
mkdir -p /lower
mount -t ext4 -o ro,noload "${LOOP_DEVICE}" /lower || fatal "mounting the image filesystem failed"

mkdir -p /sysroot
mount -t overlay overlay \
    -o "lowerdir=/lower,upperdir=/upper/upper,workdir=/upper/work" /sysroot \
    || fatal "overlayfs mount failed"

# The operator's binaries and the guest init must not come from the workload
# image: they are staged from the initramfs into a fresh tmpfs inside the new
# root. This is a freshness measure (the workload is unprivileged and cannot
# write these root-owned paths), not a trust boundary.
mkdir -p /sysroot/run
# mode=1777, not 0755: the capability-free boundary runs as the workload's
# unprivileged identity and creates its supervisor CA material under /run
# (`/run/openshell-supervisor-ca`, the sandbox backend's fixed path). This is
# the same mode a plain `mount -t tmpfs` on /run gives, which is how the
# guest init mounted it before the boot init took over. The staged operator
# paths inside stay root-owned, so the workload still cannot replace them.
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /sysroot/run
mkdir -p /sysroot/run/openshell
cp /opt/openshell/init /sysroot/run/openshell/init
cp /usr/local/bin/openshell-sandbox /sysroot/run/openshell/openshell-sandbox
cp /usr/local/bin/idmap-mount /sysroot/run/openshell/idmap-mount
# The guest init runs with the *workload's* image as `/`, so it cannot rely on
# that image having `ip`, `udhcpc`, `mount`, `poweroff`, `base64`, `chown` or
# any other tool it needs: busybox comes from this initramfs, and the guest
# init puts its applet directory first on PATH. A stock distribution image
# (or a scratch image with no shell at all) then boots the same way.
# A *static* busybox, not the initramfs's own: that one is dynamically linked
# against musl, and the guest's root is the workload's image (usually glibc),
# where the musl interpreter does not exist and every applet would fail to
# exec with ENOENT ("not found").
cp /usr/local/bin/openshell-busybox /sysroot/run/openshell/busybox
mkdir -p /sysroot/run/openshell/bin
# One symlink per applet, each pointing at the *staged* busybox. busybox's own
# `--install` links applets to `/bin/busybox`, which after switch_root is the
# workload image's directory — a stock image has no busybox there, so those
# links would dangle exactly where this init needs them.
for applet in $(/sysroot/run/openshell/busybox --list); do
    ln -sf /run/openshell/busybox "/sysroot/run/openshell/bin/${applet}" \
        || fatal "staging the busybox applet ${applet} failed"
done
# The applet links point at /run/openshell/busybox, which does not resolve
# until switch_root, so only the link itself can be checked here.
[ -L /sysroot/run/openshell/bin/ip ] \
    || fatal "the staged busybox has no ip applet"
chmod 0755 /sysroot/run/openshell /sysroot/run/openshell/init \
    /sysroot/run/openshell/openshell-sandbox \
    /sysroot/run/openshell/idmap-mount \
    /sysroot/run/openshell/busybox

# The mounts above hold references the overlay and the guest init need; moving
# them into the new root keeps them alive across switch_root (which otherwise
# frees the initramfs and everything mounted from it).
mkdir -p /sysroot/run/lower /sysroot/run/upper /sysroot/run/image
mount --move /lower /sysroot/run/lower || fatal "moving the image mount failed"
mount --move /upper /sysroot/run/upper || fatal "moving the writable mount failed"
mount --move /image /sysroot/run/image || fatal "moving the image share failed"

echo "[boot-init] switching to the workload image root (lower: loop ${LOOP_DEVICE})"
exec switch_root /sysroot /run/openshell/init
