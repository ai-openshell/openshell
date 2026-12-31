# SPDX-License-Identifier: Apache-2.0

# Package-manager layers: pinned packages installed by the distro's own
# package manager (dpkg or rpm), with their maintainer scripts, so the
# package database lists them. One is built in a VM inside the Nix build
# (run-in-vm.nix), against the distro base plus its boot layers
# (`layers.boot.<distro>`), and must sit directly on them: an
# environment has at most one, right after its boot layers, because package
# databases don't stack across layers.
#
# In the VM, a oneshot unit (scripts/package-layer.sh) mounts an overlay whose
# lower directory is the booted root, chroots into it and installs the
# packages offline. Services don't start (policy-rc.d on Ubuntu; rpm
# scriptlets don't start them). The overlay's upper directory, the files the
# install wrote, is the layer. Deletions (overlay whiteouts) fail the build:
# the assembler can't express them.
#
# `requests` lists the packages each layer asks for. `nix run
# .#lock-tmachine-packages` (lock-packages.nix) resolves them against the
# pinned distro images and writes packages-lock.json: the packages plus the
# dependencies the base lacks, each with a permanent URL and its hash.
{
  pkgs,
  pick,
  images,
  layers,
  assemble,
  qemu,
}:

let
  runInVm = import ./run-in-vm.nix { inherit pkgs qemu; };

  mkPackageLayer =
    {
      name,
      distro,
      packages,
    }:
    let
      builder = layers.mkLayer {
        # .github/actions/setup-nix/action.yml excludes tmachine-layer-package-builder- from Cachix.
        name = "package-builder-${name}";
        dirs = [ { path = "var/tmp/tmachine-packages"; } ];
        files = [
          {
            path = "usr/local/libexec/tmachine-package-layer.sh";
            src = "${./scripts/package-layer.sh}";
            mode = "0755";
          }
          {
            path = "usr/local/libexec/tmachine-check-no-deletions.py";
            src = "${./scripts/check-no-deletions.py}";
          }
        ]
        ++ map (p: {
          path = "var/tmp/tmachine-packages/${baseNameOf (toString p)}";
          src = "${p}";
        }) packages;
        symlinks = [
          # The second disk is the output, not an inputs disk.
          {
            path = "etc/systemd/system/tmachine-inputs.service";
            target = "/dev/null";
          }
        ];
        units = [
          (layers.unit {
            name = "tmachine-package-layer.service";
            wantedBy = [ "multi-user.target" ];
            text = ''
              [Unit]
              Description=Install the packages of a tmachine package-manager layer
              After=local-fs.target

              [Service]
              Type=oneshot
              ExecStart=/usr/local/libexec/tmachine-package-layer.sh
              StandardOutput=journal+console
              StandardError=journal+console
            '';
          })
        ];
      };
      disk = assemble.mkBootFiles {
        # .github/actions/setup-nix/action.yml excludes this prefix from Cachix.
        name = "tmachine-package-builder-${name}";
        image = images.${distro};
        layers = [
          layers.boot.${distro}
          builder
        ];
      };
    in
    runInVm {
      name = "tmachine-layer-packages-${name}.tar.zst";
      disk = "${disk}/rootfs.qcow2";
      outLabel = "PACKAGE_LAYER";
      failure = "installing the packages of ${name} failed; see the console output above";
      kernelBoot = disk;
      extraDevices = [
        "-nic"
        "none"
      ];
      timeout = 1200;
      collect = ''
        debugfs -R "dump /layer.tar layer.tar" out.ext4
        zstd -q -T0 -3 layer.tar -o "$out"
      '';
    };

  requests = {
    # Docker Engine from download.docker.com, plus pigz, which docker-ce
    # recommends. Docker's repository has no snapshots, so its packages need
    # exact versions.
    ubuntu-docker = {
      distro = "ubuntu";
      # The Ubuntu archive at this time (snapshot.ubuntu.com). Keep it no
      # older than the cloud image in images.nix.
      snapshot = "20260826T000000Z";
      repositories = [
        {
          url = "https://download.docker.com/linux/ubuntu";
          suite = "noble";
          component = "stable";
          key = {
            url = "https://download.docker.com/linux/ubuntu/gpg";
            sha256 = "1500c1f56fa9e26b9b8f42452a553675796ade0807cdce11975eb98170b3a570";
          };
        }
      ];
      packages = [
        "containerd.io=2.4.2-4~ubuntu.24.04~noble"
        "docker-buildx-plugin=0.39.1-1~ubuntu.24.04~noble"
        "docker-ce=5:29.10.1-1~ubuntu.24.04~noble"
        "docker-ce-cli=5:29.10.1-1~ubuntu.24.04~noble"
        "docker-ce-rootless-extras=5:29.10.1-1~ubuntu.24.04~noble"
        "docker-compose-plugin=5.8.1-1~ubuntu.24.04~noble"
        "pigz"
      ];
    };
    # git-core has the git command the tests run; git adds Perl tools they
    # don't use.
    fedora = {
      distro = "fedora";
      # Resolved from this release's repository, which is frozen.
      release = "44";
      packages = [ "git-core" ];
    };
  };

  # A layer's locked packages. The lock is only valid for the base image and
  # request it was resolved for.
  lock = builtins.fromJSON (builtins.readFile ./packages-lock.json);
  architecture = pick {
    aarch64 = "aarch64";
    x86_64 = "x86_64";
  };
  lockedPackages =
    name:
    let
      request = requests.${name};
      locked = lock.${name} or { };
      pins = locked.${architecture} or { };
    in
    assert pkgs.lib.assertMsg (
      (pins.base or null) == images.cloudImages.${request.distro}.${architecture}.outputHash
      && (locked.request or null) == request
    ) "packages-lock.json is out of date for ${name}; run `nix run .#lock-tmachine-packages` on Linux";
    map (package: pkgs.fetchurl { inherit (package) name url sha256; }) pins.packages;

in
{
  inherit mkPackageLayer requests;
  # Ubuntu with Docker's pinned packages.
  ubuntuDocker = mkPackageLayer {
    name = "ubuntu-docker";
    distro = "ubuntu";
    packages = lockedPackages "ubuntu-docker";
  };
  # Fedora with git (the tests run it).
  fedora = mkPackageLayer {
    name = "fedora";
    distro = "fedora";
    packages = lockedPackages "fedora";
  };
}
