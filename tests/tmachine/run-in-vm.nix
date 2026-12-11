# SPDX-License-Identifier: Apache-2.0

# Run a VM inside a Nix build and collect what it wrote. The build boots a
# qcow2 overlay of `disk` (work.qcow2) with an empty ext4 output disk
# (out.ext4, labelled `outLabel`) attached; the guest writes its results
# there, then `ok` to /DONE, and powers off. `collect` then reads results
# from out.ext4 with debugfs. Base extraction (images.nix) and
# package-manager layers (layers.mkPackageLayer) use it.
{ pkgs }:
{
  name,
  # The QEMU package (for qemu-img), and the command that runs the VM.
  qemu,
  qemuBinary,
  # Must attach work.qcow2 and out.ext4.
  qemuArgs,
  disk,
  outLabel,
  # Shown when the guest didn't write /DONE.
  failure,
  collect,
  setup ? "",
  beforeBoot ? "",
  requiredSystemFeatures,
}:
pkgs.runCommand name
  {
    nativeBuildInputs = [
      qemu
      pkgs.e2fsprogs
      pkgs.zstd
    ];
    inherit requiredSystemFeatures;
  }
  ''
    ${setup}
    qemu-img create \
      -f qcow2 \
      -F qcow2 \
      -b "${disk}" \
      work.qcow2 \
      16G

    mkfs.ext4 -q -F -L ${outLabel} out.ext4 4G

    ${beforeBoot}

    ${qemuBinary} ${pkgs.lib.escapeShellArgs qemuArgs}

    debugfs -R "dump /DONE DONE" out.ext4
    if [ ! -f DONE ] || [ "$(cat DONE)" != "ok" ]; then
      echo "ERROR: ${failure}" >&2
      exit 1
    fi

    ${collect}''
