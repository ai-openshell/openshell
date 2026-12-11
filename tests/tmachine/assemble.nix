# SPDX-License-Identifier: Apache-2.0

# Assemble an ordered stack of .tar / .tar.zst layers into a qcow2 ext4 disk,
# with standard tools, and a check of the result.
{
  pkgs,
  qemu,
}:

let
  lib = pkgs.lib;

  # `layers` is ordered bottom (the distro base) to top; later entries win.
  #  1. bsdtar concatenates the layers into one pax stream.
  #  2. mkfs.ext4 -d - writes it into a sparse ext4 image, applying
  #     security.capability but no other xattrs.
  #  3. collect-xattrs.py reads the same stream (through tee) and writes
  #     debugfs commands for the rest (security.selinux, POSIX ACLs, ...).
  #  4. qemu-img converts the image to a zstd-compressed qcow2, which holds
  #     only the used blocks, compressed (0.4-0.8 GB instead of 1-2 GB). VMs
  #     only read it: their writes go to an overlay.
  # The disk is quick to assemble, so it is built locally and never
  # substituted (and the setup-nix action keeps tmachine-env-* out of Cachix,
  # whose storage the bases, layers and inputs disks need).
  mkDisk =
    {
      name,
      layers,
      size ? "16G",
      extraCommands ? "",
    }:
    pkgs.runCommand name
      {
        preferLocalBuild = true;
        allowSubstitutes = false;
        nativeBuildInputs = [
          qemu
          pkgs.e2fsprogs
          pkgs.libarchive
          pkgs.python3
        ];
        # bsdtar and mkfs.ext4 (both libarchive) convert names through the
        # locale and fail on non-ASCII ones, such as CA certificate links.
        LC_ALL = "C.UTF-8";
      }
      ''
        set -o pipefail
        mkfifo stream
        python3 ${./scripts/collect-xattrs.py} < stream > xattrs.debugfs &
        collector=$!
        # -p: mkfs.ext4 stops reading at the end-of-archive marker; ignore
        # the EPIPE on the padding that follows it.
        bsdtar --format=pax -cf - ${lib.concatMapStringsSep " " (layer: "@${layer}") layers} \
          | tee -p stream \
          | mkfs.ext4 -q -F -I 256 -L tmachine-root -d - rootfs.ext4 ${size}
        wait "$collector"
        debugfs -w -f xattrs.debugfs rootfs.ext4 > /dev/null 2> debugfs.log
        if grep -v '^debugfs [0-9]' debugfs.log; then
          echo "debugfs failed to apply xattrs" >&2
          exit 1
        fi
        mkdir "$out"
        qemu-img convert -O qcow2 -c -o compression_type=zstd rootfs.ext4 "$out/rootfs.qcow2"
        ${extraCommands}
      '';

  # Two small layers covering what assembly must get right: last-wins file
  # contents, numeric owners, security.capability (applied by mkfs.ext4),
  # security.selinux and a binary POSIX ACL (applied by debugfs), directories
  # merging xattrs, and an overwritten file dropping its earlier label.
  testLayers = pkgs.runCommand "tmachine-assemble-test-layers" {
    nativeBuildInputs = [ pkgs.python3 ];
  } "python3 ${./scripts/assemble-test-layers.py} \"$out\"";

  testDisk = mkDisk {
    name = "tmachine-assemble-test-disk";
    layers = [
      "${testLayers}/base.tar"
      "${testLayers}/upper.tar"
    ];
    size = "16M";
  };

  check =
    pkgs.runCommand "tmachine-assemble-check"
      {
        nativeBuildInputs = [
          qemu
          pkgs.e2fsprogs
        ];
      }
      ''
        qemu-img convert -O raw ${testDisk}/rootfs.qcow2 disk.ext4
        run() { debugfs -R "$1" disk.ext4 2>/dev/null; }
        expect() {
          if ! run "$1" | grep -q -- "$2"; then
            echo "debugfs '$1' does not show '$2':" >&2
            run "$1" >&2
            exit 1
          fi
        }
        expect "cat /etc/hosts" "^new$"
        expect "cat /etc/newdir/secret" "^ok$"
        expect "stat /etc/newdir/secret" "User:  1000   Group:  1000"
        expect "ea_get /etc security.selinux" "etc_t"
        expect "ea_get /etc security.selinux" "system_u"
        expect "ea_get /etc user.marker" "upper"
        expect "ea_get /etc/ping security.selinux" "ping_exec_t"
        expect "ea_list /etc/ping" "security.capability"
        expect "ea_get /etc/newdir security.selinux" "container_file_t"
        expect "ea_list /var/acl" "system.posix_acl_access"
        expect 'ea_get "/etc/a\x2db.slice" security.selinux' "systemd_unit_file_t"
        expect 'ea_get "/etc/q""t" security.selinux' "etc_t"
        if run "ea_list /etc/hosts" | grep -q security.selinux; then
          echo "the overwritten /etc/hosts kept the base layer's label" >&2
          exit 1
        fi
        touch "$out"
      '';
in
{
  inherit mkDisk check;
}
