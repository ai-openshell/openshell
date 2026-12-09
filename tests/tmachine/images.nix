# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  qemuPkgs ? pkgs,
  firmwarePkgs ? pkgs,
}:

let
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
  architecture = if isAarch64 then "aarch64" else "x86_64";
  ubuntuArchitecture = if isAarch64 then "arm64" else "amd64";
  qemu = qemuPkgs.qemu.override { hostCpuOnly = true; };
  qemuBinary =
    if isAarch64 then "${qemu}/bin/qemu-system-aarch64" else "${qemu}/bin/qemu-system-x86_64";
  machine = if isAarch64 then "virt" else "q35";
  accelerator = if isDarwin then "hvf" else "kvm";
  virtualizationFeature = if isDarwin then "apple-virt" else "kvm";

  # Cloud-init user-data that provisions the `tmachine` user and streams the
  # live root filesystem (with full PAX xattrs including security.selinux and
  # security.capability), kernel, and initrd onto the attached /dev/vdb drive.
  extractUserData = pkgs.writeText "tmachine-extract-user-data" ''
    #cloud-config
    users:
      - name: tmachine
        plain_text_passwd: tmachine
        lock_passwd: false
        shell: /bin/bash
        sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_pwauth: true
    write_files:
      - path: /usr/local/sbin/extract-rootfs.sh
        permissions: '0755'
        content: |
          #!/bin/bash
          set -uxo pipefail

          cleanup() {
            sync || true
            umount /mnt/out 2>/dev/null || true
            poweroff -f || poweroff || true
          }
          trap cleanup EXIT

          mkdir -p /mnt/out
          mount /dev/vdb /mnt/out

          KVER="$(uname -r)"

          if [ -f "/boot/vmlinuz-''${KVER}" ]; then
            cp "/boot/vmlinuz-''${KVER}" /mnt/out/vmlinuz
          elif [ -f /boot/vmlinuz ]; then
            cp -L /boot/vmlinuz /mnt/out/vmlinuz
          else
            VMLINUZ="$(find /boot -maxdepth 2 -name 'vmlinuz*' -type f | head -n1)"
            cp "$VMLINUZ" /mnt/out/vmlinuz
          fi

          if [ -f "/boot/config-''${KVER}" ]; then
            cp "/boot/config-''${KVER}" /mnt/out/kconfig
          fi

          if command -v dracut >/dev/null 2>&1; then
            INITRD_SRC="/boot/initramfs-''${KVER}.img"
            if [ -f "$INITRD_SRC" ] && command -v lsinitrd >/dev/null 2>&1 && lsinitrd "$INITRD_SRC" | grep -q 'ext4\.ko'; then
              cp "$INITRD_SRC" /mnt/out/initrd
            else
              dracut --force --no-hostonly --add-drivers "ext4 virtio_blk virtio_pci virtio_net" --kver "$KVER" /mnt/out/initrd
            fi
          elif [ -f "/boot/initrd.img-''${KVER}" ]; then
            cp "/boot/initrd.img-''${KVER}" /mnt/out/initrd
          elif [ -f /boot/initrd.img ]; then
            cp -L /boot/initrd.img /mnt/out/initrd
          else
            INITRD_SRC="$(find /boot -maxdepth 2 \( -name 'initrd*' -o -name 'initramfs*' \) -type f | head -n1)"
            cp "$INITRD_SRC" /mnt/out/initrd
          fi

          if [ -f /etc/selinux/targeted/contexts/files/file_contexts ]; then
            cp /etc/selinux/targeted/contexts/files/file_contexts /mnt/out/file_contexts
          fi

          for _ in $(seq 1 10); do
            if ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then
              break
            fi
            sleep 1
          done

          # GNU tar exits 1 on harmless "file changed as we read it" / ignored sockets on live /.
          tar_rc=0
          tar --format=pax \
            --xattrs --xattrs-include='*' \
            --numeric-owner \
            --sort=name \
            --warning=no-file-ignored \
            --warning=no-file-changed \
            --exclude='./proc/*' \
            --exclude='./sys/*' \
            --exclude='./dev/*' \
            --exclude='./run/*' \
            --exclude='./tmp/*' \
            --exclude='./var/tmp/*' \
            --exclude='./mnt/out' \
            --exclude='./mnt/out/*' \
            --exclude='./boot/*' \
            --exclude='./lost+found' \
            --exclude='./usr/local/sbin/extract-rootfs.sh' \
            --exclude='./var/cache/apt/archives/*.deb' \
            --exclude='./var/cache/dnf/*' \
            --exclude='./var/cache/libdnf5/*' \
            --exclude='./var/log/journal/*' \
            --exclude='./var/log/*.log' \
            -C / \
            -cf /mnt/out/rootfs.tar . || tar_rc=$?

          if [ "$tar_rc" -gt 1 ]; then
            echo "ERROR: tar failed with exit code ''${tar_rc}"
            exit "$tar_rc"
          fi

          echo "ok" > /mnt/out/DONE
          sync
          umount /mnt/out
    runcmd:
      - [ /usr/local/sbin/extract-rootfs.sh ]
  '';

  extractMetaData = pkgs.writeText "tmachine-extract-meta-data" ''
    instance-id: tmachine-extract
    local-hostname: tmachine
  '';

  qemuArgs = [
    "-machine"
    "${machine},accel=${accelerator}"
    "-cpu"
    "host"
    "-m"
    "2G"
    "-smp"
    "2"
    "-nodefaults"
    "-no-user-config"
    "-no-reboot"
    "-display"
    "none"
    "-serial"
    "stdio"
    "-monitor"
    "none"
  ]
  ++ pkgs.lib.optionals isAarch64 [
    "-drive"
    "if=pflash,format=raw,readonly=on,file=${firmwarePkgs.OVMF.firmware}"
    "-drive"
    "if=pflash,format=raw,file=firmware-vars.fd"
  ]
  ++ [
    "-drive"
    "id=rootfs,file=work.qcow2,format=qcow2,if=none"
    "-device"
    "virtio-blk-pci,drive=rootfs,bootindex=1"
    "-drive"
    "id=outdisk,file=out.ext4,format=raw,if=none"
    "-device"
    "virtio-blk-pci,drive=outdisk"
    "-device"
    "virtio-rng-pci"
    "-blockdev"
    "driver=vvfat,node-name=seed,dir=seed,label=cidata,read-only=on"
    "-device"
    "virtio-blk-pci,drive=seed"
    "-netdev"
    "user,id=net0,restrict=on"
    "-device"
    "virtio-net-pci,netdev=net0"
  ];

  mkExtractedDistro =
    { name, baseImage }:
    pkgs.runCommand name
      {
        nativeBuildInputs = [
          qemu
          pkgs.e2fsprogs
          pkgs.zstd
        ];
        requiredSystemFeatures = [ virtualizationFeature ];
      }
      ''
        mkdir -p seed "$out"
        cp ${extractUserData} seed/user-data
        cp ${extractMetaData} seed/meta-data

        qemu-img create \
          -f qcow2 \
          -F qcow2 \
          -b "${baseImage}" \
          work.qcow2 \
          16G

        mkfs.ext4 -q -F -L EXTRACT_OUT out.ext4 4G

        ${pkgs.lib.optionalString isAarch64 ''
          cp ${firmwarePkgs.OVMF.variables} firmware-vars.fd
          chmod 0600 firmware-vars.fd
        ''}

        ${qemuBinary} ${pkgs.lib.escapeShellArgs qemuArgs}

        debugfs -R "dump /DONE DONE" out.ext4
        if [ ! -f DONE ] || [ "$(cat DONE)" != "ok" ]; then
          echo "ERROR: distro extraction did not produce /DONE marker" >&2
          exit 1
        fi

        debugfs -R "dump /vmlinuz $out/vmlinuz" out.ext4
        debugfs -R "dump /initrd $out/initrd" out.ext4
        for opt in file_contexts kconfig; do
          if debugfs -R "stat /$opt" out.ext4 2>/dev/null | grep -q "Inode:"; then
            debugfs -R "dump /$opt $out/$opt" out.ext4
          fi
        done

        debugfs -R "dump /rootfs.tar rootfs.tar" out.ext4
        zstd -T0 -3 -f rootfs.tar -o "$out/rootfs.tar.zst"
      '';

  ubuntuCloudImage = pkgs.fetchurl {
    name = "ubuntu-24.04-server-cloudimg-${ubuntuArchitecture}.img";
    url = "https://cloud-images.ubuntu.com/releases/noble/release-20260826/ubuntu-24.04-server-cloudimg-${ubuntuArchitecture}.img";
    sha256 =
      if isAarch64 then
        "sha256-r6E5usbyYpweHy+PNCFfOprZd5gBvLlFUhuhpFAWdD8="
      else
        "0c0f7yvcjr9f7y9i31py7i610c3g20n8xqkbz8jk91c0byxq9znh";
  };

  fedoraCloudImage = pkgs.fetchurl {
    name = "Fedora-Cloud-Base-Generic-44-1.7.${architecture}.qcow2";
    url = "https://download.fedoraproject.org/pub/fedora/linux/releases/44/Cloud/${architecture}/images/Fedora-Cloud-Base-Generic-44-1.7.${architecture}.qcow2";
    hash =
      if isAarch64 then
        "sha256-VcYKO4DTYWoIcFr9BFnnX+nwPFSrp6RuQAKkGnL6DVs="
      else
        "sha256-KGgP5bNxpaguv0OjGSbghqFo5ZlJ0DlpxQk+cHH5C38=";
  };

  ubuntu = mkExtractedDistro {
    name = "ubuntu-24.04-${ubuntuArchitecture}-distro-base";
    baseImage = ubuntuCloudImage;
  };

  fedora = mkExtractedDistro {
    name = "fedora-44-${architecture}-distro-base";
    baseImage = fedoraCloudImage;
  };
in
{
  inherit ubuntu fedora;
}
