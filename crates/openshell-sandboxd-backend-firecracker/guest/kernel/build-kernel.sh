#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Build the pinned Firecracker guest kernel used by OpenShell Firecracker VMs.
#
# Usage: guest/kernel/build-kernel.sh [OUTPUT_DIR]
#
# Downloads the pinned kernel.org longterm release, verifies its SHA-256 against
# the pinned value, applies Firecracker's microvm guest configuration for the
# host architecture plus openshell.fragment, verifies every fragment option
# survived `olddefconfig`, and writes the uncompressed image Firecracker boots:
#   aarch64: OUTPUT_DIR/vmlinux-openshell-<version>-aarch64 (arch/arm64/boot/Image)
#   x86_64:  OUTPUT_DIR/vmlinux-openshell-<version>-x86_64  (vmlinux)
# plus the resolved .config next to it. BTF (CONFIG_DEBUG_INFO_BTF) needs
# pahole from dwarves.
set -euo pipefail

KERNEL_VERSION="6.18.62"
# sha256 of linux-${KERNEL_VERSION}.tar.xz from
# https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc
KERNEL_SHA256="${KERNEL_SHA256:-}"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${script_dir}/../../../.." && pwd)"
out_dir="${1:-${repo_root}/.work/guest-kernel}"
work_dir="${KERNEL_WORK_DIR:-${repo_root}/.work/kernel-build}"
jobs="${JOBS:-$(nproc)}"

case "$(uname -m)" in
    aarch64|arm64)
        arch=arm64; fc_arch=aarch64; image_rel=arch/arm64/boot/Image ;;
    x86_64|amd64)
        arch=x86_64; fc_arch=x86_64; image_rel=vmlinux ;;
    *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
base_config="${script_dir}/firecracker-microvm-${fc_arch}-6.18.config"
fragment="${script_dir}/openshell.fragment"

mkdir -p "${work_dir}" "${out_dir}"
tarball="${work_dir}/linux-${KERNEL_VERSION}.tar.xz"
if [ ! -f "${tarball}" ]; then
    curl -sSfL -o "${tarball}.partial" \
        "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${KERNEL_VERSION}.tar.xz"
    mv "${tarball}.partial" "${tarball}"
fi
if [ -z "${KERNEL_SHA256}" ]; then
    KERNEL_SHA256="$(sed -n "s/^\([0-9a-f]\{64\}\)  linux-${KERNEL_VERSION}\.tar\.xz$/\1/p" \
        "${script_dir}/kernel.sha256")"
fi
echo "${KERNEL_SHA256}  ${tarball}" | sha256sum -c -

src="${work_dir}/linux-${KERNEL_VERSION}"
if [ ! -d "${src}" ]; then
    tar -C "${work_dir}" -xJf "${tarball}"
fi

cp "${base_config}" "${src}/.config"
# Fragment entries override the base; olddefconfig resolves dependencies.
"${src}/scripts/kconfig/merge_config.sh" -m -O "${src}" "${src}/.config" "${fragment}" >/dev/null
make -C "${src}" ARCH="${arch}" olddefconfig >/dev/null

missing=0
while IFS= read -r line; do
    case "${line}" in ''|'#'*) continue ;; esac
    key="${line%%=*}"
    value="${line#*=}"
    if [ "${value}" = "n" ]; then
        if grep -q "^${key}=" "${src}/.config"; then
            echo "kernel option ${key} must be disabled" >&2; missing=1
        fi
    elif ! grep -qx "${key}=${value}" "${src}/.config"; then
        echo "kernel option ${line} did not survive olddefconfig" >&2; missing=1
    fi
done < "${fragment}"
[ "${missing}" -eq 0 ]

make -C "${src}" ARCH="${arch}" -j"${jobs}" "$( [ "${arch}" = arm64 ] && echo Image || echo vmlinux )"

name="vmlinux-openshell-${KERNEL_VERSION}-${fc_arch}"
cp "${src}/${image_rel}" "${out_dir}/${name}"
if [ "${arch}" = x86_64 ]; then
    # DWARF exists only to generate BTF; .BTF is an allocated section and
    # stays in the image.
    objcopy --strip-debug "${out_dir}/${name}"
fi
cp "${src}/.config" "${out_dir}/${name}.config"
( cd "${out_dir}" && sha256sum "${name}" > "${name}.sha256" )
echo "built ${out_dir}/${name}"
