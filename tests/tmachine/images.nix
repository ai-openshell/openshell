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
  commonQemuArgs = [
    "-machine"
    "${machine},accel=${accelerator}"
    "-cpu"
    "host"
    "-nodefaults"
    "-no-user-config"
    "-display"
    "none"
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
    "-device"
    "virtio-blk-pci,drive=rootfs,bootindex=1"
    "-device"
    "virtio-rng-pci"
    "-device"
    "virtio-net-pci,netdev=net0"
  ];
  prepareFirmware = pkgs.lib.optionalString isAarch64 ''
    cp ${firmwarePkgs.OVMF.variables} firmware-vars.fd
    chmod 0600 firmware-vars.fd
  '';

  provisionArgs = commonQemuArgs ++ [
    "-m"
    "1G"
    "-smp"
    "2"
    "-no-reboot"
    "-serial"
    "stdio"
    "-drive"
    "id=rootfs,file=image.qcow2,format=qcow2,if=none"
    "-blockdev"
    "driver=vvfat,node-name=seed,dir=${./cloud-init},label=cidata,read-only=on"
    "-device"
    "virtio-blk-pci,drive=seed"
    "-netdev"
    "user,id=net0"
  ];

  mkProvisionedImage =
    { name, baseImage }:
    pkgs.runCommand name
      {
        nativeBuildInputs = [ qemu ];
        requiredSystemFeatures = [ virtualizationFeature ];
      }
      ''
        qemu-img create \
          -f qcow2 \
          -F qcow2 \
          -b "${baseImage}" \
          image.qcow2 \
          16G

        ${prepareFirmware}

        ${qemuBinary} ${pkgs.lib.escapeShellArgs provisionArgs}

        mv image.qcow2 "$out"
      '';

  # Boots QEMU for a setup layer, discovers the atomically bound SSH port over
  # QMP, runs the playbooks, and powers off cleanly with a hard timeout.
  runSetupLayer = pkgs.writeText "run-setup-layer.py" ''
    import json
    import os
    import re
    import socket
    import subprocess
    import sys
    import time

    QMP_SOCKET = "qmp.sock"
    QMP_START_TIMEOUT = 60.0
    POWER_OFF_TIMEOUT = 600.0


    def qmp_call(command, arguments=None):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(QMP_SOCKET)
            reader = sock.makefile("rb")
            greeting = json.loads(reader.readline())
            if "QMP" not in greeting:
                raise RuntimeError(f"unexpected QMP greeting: {greeting}")

            def request(execute, args=None):
                payload = {"execute": execute}
                if args is not None:
                    payload["arguments"] = args
                sock.sendall((json.dumps(payload) + "\r\n").encode())
                while True:
                    line = reader.readline()
                    if not line:
                        raise RuntimeError(f"QMP closed before {execute} returned")
                    msg = json.loads(line)
                    if "return" in msg:
                        return msg["return"]
                    if "error" in msg:
                        raise RuntimeError(f"QMP {execute} failed: {msg['error']}")

            request("qmp_capabilities")
            return request(command, arguments)


    def wait_for_ssh_port(proc):
        deadline = time.monotonic() + QMP_START_TIMEOUT
        last_error = None
        while time.monotonic() < deadline:
            rc = proc.poll()
            if rc is not None:
                raise RuntimeError(f"QEMU exited with {rc} before QMP was ready")
            try:
                usernet = qmp_call("human-monitor-command", {"command-line": "info usernet"})
                match = re.search(
                    r"HOST_FORWARD\].*?127\.0\.0\.1\s+(\d+)\s+\S+\s+22\b", usernet
                )
                if not match:
                    raise RuntimeError(f"SSH port forward missing from info usernet:\n{usernet}")
                return int(match.group(1))
            except OSError as err:
                last_error = err
                time.sleep(0.1)
        raise RuntimeError(f"QMP socket {QMP_SOCKET} not ready after {QMP_START_TIMEOUT}s: {last_error}")


    def dump_console():
        if not os.path.exists("console.log"):
            return
        with open("console.log", "rb") as f:
            lines = f.readlines()[-100:]
        sys.stderr.buffer.write(b"".join(lines))
        sys.stderr.buffer.flush()


    def main():
        with open(sys.argv[1], "r", encoding="utf-8") as f:
            spec = json.load(f)

        proc = subprocess.Popen(spec["qemu"])
        try:
            port = wait_for_ssh_port(proc)
            extra_vars = json.dumps({**spec["inputs"], "ansible_port": port})
            for playbook in spec["playbooks"]:
                subprocess.run(
                    ["ansible-playbook", "--extra-vars", extra_vars, playbook],
                    check=True,
                )
            qmp_call("system_powerdown")
            try:
                rc = proc.wait(timeout=POWER_OFF_TIMEOUT)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise RuntimeError(
                    f"QEMU did not exit within {POWER_OFF_TIMEOUT:.0f}s of power-off"
                )
            if rc != 0:
                raise RuntimeError(f"QEMU exited with {rc}")
        except BaseException:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            dump_console()
            raise


    if __name__ == "__main__":
        main()
  '';

  # Build a VM layer as an overlay on `backing` by running `playbooks` from
  # `src` in an offline QEMU VM. When `baseImage` is given (for cached setup
  # layers), the output is rebased directly onto that immutable fetchurl cloud
  # image so concurrent cold builds cannot produce mismatched parent/child
  # layers in Cachix. Local install layers omit `baseImage` and keep `backing`
  # as their qcow2 parent so Nix tracks the dependency in the local store.
  mkLayer =
    {
      name,
      backing,
      baseImage ? null,
      specName ? "tmachine-layer-spec.json",
      src,
      playbooks,
      inputs,
    }:
    let
      layerArgs = commonQemuArgs ++ [
        "-m"
        "4G"
        "-smp"
        "4"
        # Not stdio: QEMU makes it non-blocking, which Ansible rejects.
        "-serial"
        "file:console.log"
        "-qmp"
        "unix:qmp.sock,server=on,wait=off"
        "-drive"
        # Trimmed blocks, such as copied packages, leave the layer.
        "id=rootfs,file=image.qcow2,format=qcow2,if=none,discard=unmap"
        # See src/qemu/vm.rs for the IPv6 prefix. Port 0 lets the kernel pick a
        # free port atomically so parallel layer builds on macOS cannot collide.
        "-netdev"
        "user,id=net0,ipv6-net=fd00:10::/64,restrict=on,hostfwd=tcp:127.0.0.1:0-:22"
      ];
      spec = pkgs.writeText specName (
        builtins.toJSON {
          qemu = [ qemuBinary ] ++ layerArgs;
          playbooks = map (playbook: "${src}/${playbook}") playbooks;
          inherit inputs;
        }
      );
      rebaseCmd = pkgs.lib.optionalString (baseImage != null) ''
        # Rebase onto the immutable cloud image so the cached layer only
        # references a fixed-output store path at runtime.
        qemu-img rebase -b "${baseImage}" -F qcow2 image.qcow2
      '';
    in
    pkgs.runCommand name
      {
        nativeBuildInputs = [
          qemu
          pkgs.ansible
          pkgs.openssh
          pkgs.python3
          pkgs.sshpass
        ];
        requiredSystemFeatures = [ virtualizationFeature ];
      }
      ''
        export HOME="$TMPDIR" TERM=dumb ANSIBLE_NO_TARGET_SYSLOG=True
        export ANSIBLE_CONFIG=${src}/ansible/ansible.cfg

        qemu-img create -f qcow2 -F qcow2 -b ${backing} image.qcow2
        ${prepareFirmware}

        python3 ${runSetupLayer} ${spec}

        ${rebaseCmd}
        mv image.qcow2 "$out"
      '';

  mkSetupLayer =
    {
      name,
      backing,
      baseImage,
      src,
      playbooks,
      inputs,
    }:
    mkLayer {
      inherit
        name
        backing
        baseImage
        src
        playbooks
        inputs
        ;
    };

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

  ubuntu = mkProvisionedImage {
    name = "ubuntu-24.04-${ubuntuArchitecture}-cloud-provisioned.qcow2";
    baseImage = ubuntuCloudImage;
  };

  fedora = mkProvisionedImage {
    name = "fedora-44-${architecture}-cloud-provisioned.qcow2";
    baseImage = fedoraCloudImage;
  };
in
{
  inherit
    ubuntu
    fedora
    mkLayer
    mkSetupLayer
    ;
  cloudImages = {
    ubuntu = ubuntuCloudImage;
    fedora = fedoraCloudImage;
  };
}
