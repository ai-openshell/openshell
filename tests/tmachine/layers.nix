# SPDX-License-Identifier: Apache-2.0

# Declarative Nix-built PAX file layers (.tar.zst) and read-only ext4 inputs
# disks for tmachine environments. File layers build offline on both
# x86_64-linux and aarch64-darwin without booting a VM or requiring root.
# Package-manager layers (mkPackageLayer) install pinned packages with the
# distro's own package manager, in a VM inside the Nix build.
{
  pkgs,
  guestInputs,
  images,
  assemble,
  qemu,
}:

let
  lib = pkgs.lib;

  unit =
    {
      name,
      text ? null,
      source ? "/etc/systemd/system/${name}",
      wantedBy ? [ ],
      requiredBy ? [ ],
    }:
    {
      files = lib.optional (text != null) {
        path = "etc/systemd/system/${name}";
        content = text;
        mode = "0644";
      };
      symlinks =
        map (target: {
          path = "etc/systemd/system/${target}.wants/${name}";
          target = source;
        }) wantedBy
        ++ map (target: {
          path = "etc/systemd/system/${target}.requires/${name}";
          target = source;
        }) requiredBy;
    };

  # Directories an archive creates, one per line (sorted, C collation).
  listDirs =
    name: archive:
    pkgs.runCommand "tmachine-dirs-${name}.txt"
      {
        nativeBuildInputs = [
          pkgs.python3
          pkgs.zstd
        ];
      }
      ''
        zstd -dcf "${archive}" | python3 ${./scripts/list-dirs.py} | LC_ALL=C sort -u > "$out"
      '';

  distroDirs = {
    ubuntu = listDirs "ubuntu" "${images.ubuntu}/rootfs.tar.zst";
    fedora = listDirs "fedora" "${images.fedora}/rootfs.tar.zst";
  };
  # Directories in both bases, and those in only one. A layer shared by both
  # bases relies on the first and must not create any of the second.
  sharedDirs = pkgs.runCommand "tmachine-dirs-shared.txt" { } ''
    LC_ALL=C comm -12 ${distroDirs.ubuntu} ${distroDirs.fedora} > "$out"
  '';
  distroOnlyDirs = pkgs.runCommand "tmachine-dirs-distro-only.txt" { } ''
    LC_ALL=C comm -3 ${distroDirs.ubuntu} ${distroDirs.fedora} | tr -d '\t' > "$out"
  '';

  # Owner-1000 directories from home/tmachine down to `path`, for spec.dirs.
  homeDirs =
    path:
    let
      parts = lib.splitString "/" (lib.removePrefix "home/tmachine/" path);
    in
    lib.genList (i: {
      path = "home/tmachine/" + lib.concatStringsSep "/" (lib.take (i + 1) parts);
      uid = 1000;
      gid = 1000;
    }) (lib.length parts);

  # Build a layer. `distro` names the only base it goes on; leave it null for
  # layers shared by both. Every layer except bootCommon sits on bootCommon.
  mkLayer =
    {
      name,
      spec ? { },
      units ? [ ],
      nativeBuildInputs ? [ ],
      extraBuild ? "",
      distro ? null,
      onBootCommon ? true,
    }:
    let
      mergedSpec = spec // {
        files = (spec.files or [ ]) ++ lib.concatMap (u: u.files or [ ]) units;
        symlinks = (spec.symlinks or [ ]) ++ lib.concatMap (u: u.symlinks or [ ]) units;
      };
      specFile = pkgs.writeText "tmachine-layer-${name}-spec.json" (builtins.toJSON mergedSpec);
      lowerDirs = [
        (if distro == null then sharedDirs else distroDirs.${distro})
      ]
      ++ lib.optional onBootCommon bootCommonDirs;
    in
    pkgs.runCommand "tmachine-layer-${name}.tar.zst"
      {
        # Caller inputs first, so a python3 with extra packages wins.
        nativeBuildInputs = nativeBuildInputs ++ [
          pkgs.python3
          pkgs.zstd
        ];
      }
      ''
        ${extraBuild}
        LC_ALL=C sort -u ${lib.escapeShellArgs (map toString lowerDirs)} > existing-dirs.txt
        python3 ${./scripts/build-layer.py} --name "${name}" --spec "${specFile}" --output "$out" \
          --existing-dirs existing-dirs.txt ${
            lib.optionalString (distro == null) "--distro-only-dirs ${distroOnlyDirs}"
          }
      '';

  mkInputsDisk =
    { name, stageScript }:
    pkgs.runCommand "tmachine-inputs-${name}.ext4"
      {
        nativeBuildInputs = [
          pkgs.e2fsprogs
          pkgs.zstd
        ];
      }
      ''
        mkdir -p staging
        ${stageScript}
        size_mb=$(( $(du -sm staging | cut -f1) + 64 ))
        mkfs.ext4 -q -F -L TMACHINE_IN -d staging "$out" "''${size_mb}M"
      '';

  # A container fixture on a Podman base, as Podman Quadlet units: an `.image`
  # unit loads the image from the inputs disk and a `.container` unit runs it.
  # `ready` is a host command that succeeds once the fixture is usable; it runs
  # as ExecStartPost, so the unit is active only then. tmachine-ready.target
  # waits for the unit (for rootless, through a system unit that starts the
  # user unit, since system units can't depend on user units).
  podmanFixture =
    {
      base,
      name,
      image,
      archive,
      container,
      ready,
    }:
    let
      rootless = base.rootless or false;
      dir = if rootless then "home/tmachine/.config/containers/systemd" else "etc/containers/systemd";
      owner = lib.optionalAttrs rootless {
        uid = 1000;
        gid = 1000;
      };
      # The rootful image unit can wait for the inputs mount directly; the
      # rootless user manager is ordered after it instead (see below).
      inputsDeps = lib.optionalString (!rootless) ''
        Requires=tmachine-inputs.service
        After=tmachine-inputs.service
      '';
    in
    {
      dirs = lib.optionals rootless (homeDirs "home/tmachine/.config/containers/systemd");
      files = [
        (
          {
            path = "${dir}/${name}.image";
            content = ''
              [Unit]
              Description=Load the ${name} fixture image
              ${inputsDeps}
              [Image]
              Image=docker-archive:/mnt/tmachine-inputs/${archive}
              ImageTag=${image}
            '';
          }
          // owner
        )
        (
          {
            path = "${dir}/${name}.container";
            content = ''
              [Unit]
              Description=OpenShell test ${name} fixture

              [Container]
              ContainerName=${name}
              Image=${name}.image
              ${container}
              [Service]
              ExecStartPost=${ready}
              TimeoutStartSec=300

              [Install]
              WantedBy=${if rootless then "default.target" else "multi-user.target"}
            '';
          }
          // owner
        )
      ]
      ++ (
        if rootless then
          [
            {
              path = "etc/systemd/system/user@1000.service.d/tmachine-inputs.conf";
              content = "[Unit]\nWants=tmachine-inputs.service\nAfter=tmachine-inputs.service\n";
            }
          ]
        else
          [
            {
              path = "etc/systemd/system/tmachine-ready.target.d/${name}.conf";
              content = "[Unit]\nRequires=${name}.service\nAfter=${name}.service\n";
            }
          ]
      );
      units = lib.optional rootless (unit {
        name = "tmachine-ready-${name}.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=Wait for the rootless ${name} fixture
          Requires=user@1000.service
          After=user@1000.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=systemctl --user --machine=tmachine@ start ${name}.service
        '';
      });
    };

  gatewayOverrideFile = name: body: {
    path = "etc/openshell-test/gateway-overrides.d/${name}.toml";
    content = "[openshell]\nversion = 2\n\n${body}";
    mode = "0644";
  };

  # The container runtime a base layer provides, as an Ansible local fact
  # (ansible_local.tmachine) for the Layer 2 installers.
  runtimeFact = runtime: {
    path = "etc/ansible/facts.d/tmachine.fact";
    content = builtins.toJSON runtime + "\n";
  };

  # Lets a fixture container use a host path the layer ships. Layer paths
  # with a label keep it; the boot-time relabel skips them.
  containerFile = {
    xattrs."security.selinux" = "system_u:object_r:container_file_t:s0";
  };

  testEnvFile = name: vars: {
    path = "etc/openshell-test/env.d/${name}.env";
    content = lib.concatStrings (lib.mapAttrsToList (k: v: "${k}=${v}\n") vars);
    mode = "0600";
    uid = 1000;
    gid = 1000;
  };

  inputsMountScript = ''
    #!/bin/sh
    set -eu
    mkdir -p /mnt/tmachine-inputs
    if ! mountpoint -q /mnt/tmachine-inputs; then
      if [ -d /sys/fs/selinux ]; then
        mount -t ext4 -o ro,context=system_u:object_r:usr_t:s0 /dev/vdb /mnt/tmachine-inputs
      else
        mount -t ext4 -o ro /dev/vdb /mnt/tmachine-inputs
      fi
    fi
    if [ -d /mnt/tmachine-inputs/k3s-airgap-images ]; then
      mkdir -p /var/lib/rancher/k3s/agent/images
      if ! mountpoint -q /var/lib/rancher/k3s/agent/images; then
        mount --bind /mnt/tmachine-inputs/k3s-airgap-images /var/lib/rancher/k3s/agent/images
      fi
    fi
  '';

  # ---------------------------------------------------------------------------
  # Read-only ext4 inputs disk for K3s (auto-imported from agent/images/)
  # ---------------------------------------------------------------------------
  inputsDisks = {
    k3s = mkInputsDisk {
      name = "k3s";
      stageScript = ''
        mkdir -p staging/k3s-airgap-images
        cp "${guestInputs.k3sAirgapImages}" staging/k3s-airgap-images/k3s-airgap-images.tar.zst
        zstd -T0 -3 -q -c "${guestInputs.agentSandboxImage}" > staging/k3s-airgap-images/agent-sandbox.tar.zst
        zstd -T0 -3 -q -c "${guestInputs.postgresImage}" > staging/k3s-airgap-images/postgres.tar.zst
        zstd -T0 -3 -q -c "${guestInputs.openbaoImage}" > staging/k3s-airgap-images/openbao.tar.zst
        ${lib.concatMapStrings (image: ''
          zstd -T0 -3 -q -c "${image}" > staging/k3s-airgap-images/${image.name}.zst
        '') guestInputs.spireImages}
        chmod 0644 staging/k3s-airgap-images/*.tar.zst
      '';
    };
  };

  # ---------------------------------------------------------------------------
  # Boot & common layers
  # ---------------------------------------------------------------------------
  bootCommonDirs = listDirs "boot-common" bootCommon;

  bootCommon = mkLayer {
    name = "boot-common";
    onBootCommon = false;
    nativeBuildInputs = [
      pkgs.gnutar
      pkgs.gzip
    ];
    extraBuild = ''
      mkdir -p extracted
      tar -xzf "${guestInputs.cargoNextestArchive}" -C extracted cargo-nextest
    '';
    spec = {
      # Empty directories upper layers and installers write into.
      dirs = map (path: { inherit path; }) [
        "etc/openshell-test"
        "etc/openshell-test/env.d"
        "etc/openshell-test/gateway-overrides.d"
        "etc/systemd/system/systemd-sysusers.service.d"
        "etc/systemd/system/tmachine-ready.target.d"
        "etc/systemd/system/tmachine-ready.target.requires"
        "mnt/tmachine-inputs"
        "usr/local/libexec"
        "usr/local/libexec/openshell-test"
      ];
      files = [
        {
          path = "etc/fstab";
          content = "/dev/vda / ext4 defaults,discard 0 1\n";
        }
        {
          path = "etc/cloud/cloud-init.disabled";
          content = "";
        }
        {
          path = "etc/hostname";
          content = "tmachine\n";
        }
        {
          path = "etc/systemd/system/systemd-sysusers.service.d/always.conf";
          content = "[Unit]\nConditionNeedsUpdate=\n";
        }
        {
          path = "usr/local/libexec/openshell-test/mount-inputs.sh";
          content = inputsMountScript;
          mode = "0755";
        }
        {
          path = "usr/local/bin/cargo-nextest";
          src = "extracted/cargo-nextest";
          mode = "0755";
        }
        # Every guest is thrown away after its run, so destructive tests may
        # change its gateway; see testkit::require_disposable_gateway.
        (testEnvFile "disposable" {
          OPENSHELL_TEST_DISPOSABLE_GATEWAY = "1";
        })
      ];
    };
    units = [
      (unit {
        name = "tmachine-inputs.service";
        text = ''
          [Unit]
          Description=Mount OpenShell tmachine read-only inputs disk
          ConditionPathExists=/dev/vdb
          After=local-fs.target
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=/usr/local/libexec/openshell-test/mount-inputs.sh
        '';
      })
      (unit {
        name = "tmachine-ready.target";
        wantedBy = [ "multi-user.target" ];
        text = ''
          [Unit]
          Description=OpenShell tmachine guest readiness target
          After=network-online.target tmachine-inputs.service
          Wants=tmachine-inputs.service
          JobTimeoutSec=300
        '';
      })
    ];
  };

  bootUbuntu = mkLayer {
    name = "boot-ubuntu";
    distro = "ubuntu";
    spec = {
      files = [
        {
          path = "etc/netplan/50-cloud-init.yaml";
          content = ''
            network:
              version: 2
              ethernets:
                all-en:
                  match:
                    name: "en*"
                  dhcp4: true
                  dhcp6: true
          '';
          mode = "0600";
        }
      ];
      symlinks = [
        {
          path = "etc/systemd/system/apt-daily.timer";
          target = "/dev/null";
        }
        {
          path = "etc/systemd/system/apt-daily-upgrade.timer";
          target = "/dev/null";
        }
        {
          path = "etc/systemd/system/unattended-upgrades.service";
          target = "/dev/null";
        }
      ];
    };
  };

  # Fedora must boot with SELinux enforcing and nothing denied: the machine
  # isn't ready otherwise, so a labelling regression fails every Fedora run.
  bootFedora = mkLayer {
    name = "boot-fedora";
    distro = "fedora";
    spec.files = [
      {
        path = "usr/local/libexec/openshell-test/selinux-check.sh";
        mode = "0755";
        content = ''
          #!/bin/sh
          set -u
          mode=$(getenforce)
          if [ "$mode" != Enforcing ]; then
            echo "SELinux is $mode, not Enforcing" >&2
            exit 1
          fi
          # ausearch exits 0 only when it finds a record.
          if ausearch -m AVC,USER_AVC,SELINUX_ERR -ts boot; then
            echo "SELinux denied access since boot (above)" >&2
            exit 1
          fi
          echo "SELinux is Enforcing with no denials since boot"
        '';
      }
    ];
    units = [
      (unit {
        name = "tmachine-selinux-check.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=Check SELinux is Enforcing with no denials since boot
          # Not after multi-user.target, which is ordered after
          # tmachine-ready.target (it wants it). Fixtures may still be
          # starting; the boot testsuite checks for denials again once
          # everything is up.
          After=auditd.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=/usr/local/libexec/openshell-test/selinux-check.sh
        '';
      })
    ];
  };

  # ---------------------------------------------------------------------------
  # Package-manager layers
  # ---------------------------------------------------------------------------
  # A layer of pinned packages installed by the distro's own package manager
  # (dpkg or rpm), with their maintainer scripts, so the package database
  # lists them. It is built in a VM inside the Nix build, against the distro
  # base plus the boot layers (`bootLayers.<distro>`), and must sit directly
  # on them: an environment has at most one, right after its boot layers,
  # because package databases don't stack across layers.
  #
  # In the VM, a oneshot unit mounts an overlay whose lower directory is the
  # booted root, chroots into it and installs the packages offline. Services
  # don't start (policy-rc.d on Ubuntu; rpm scriptlets don't start them). The
  # overlay's upper directory, the files the install wrote, is the layer.
  # Deletions (overlay whiteouts) fail the build: the assembler can't express
  # them.
  bootLayers = {
    ubuntu = [
      bootCommon
      bootUbuntu
    ];
    fedora = [
      bootCommon
      bootFedora
    ];
  };
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  vmConsole = if isAarch64 then "ttyAMA0" else "ttyS0";
  vmQemu = if isAarch64 then "${qemu}/bin/qemu-system-aarch64" else "${qemu}/bin/qemu-system-x86_64";
  vmMachine =
    (if isAarch64 then "virt" else "q35")
    + ",accel="
    + (if pkgs.stdenv.hostPlatform.isDarwin then "hvf" else "kvm");
  vmFeature = if pkgs.stdenv.hostPlatform.isDarwin then "apple-virt" else "kvm";
  installCommands = {
    # policy-rc.d tells the packages' scripts not to start services.
    ubuntu = ''
      printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
      chmod 0755 /usr/sbin/policy-rc.d
      DEBIAN_FRONTEND=noninteractive dpkg -i /var/tmp/tmachine-packages/*.deb
      rm -f /usr/sbin/policy-rc.d
    '';
    fedora = ''
      rpm -Uvh /var/tmp/tmachine-packages/*.rpm
    '';
  };
  packageLayerScript =
    distro:
    pkgs.writeText "tmachine-package-layer.sh" ''
      #!/bin/sh
      set -eux
      out=/mnt/package-layer
      mkdir -p "$out"
      mount /dev/vdb "$out"
      trap 'sync; umount -R -l /run/package-layer/target 2>/dev/null || true; umount "$out" || true; poweroff -f' EXIT
      mkdir -p /run/package-layer/lower /run/package-layer/target "$out/upper" "$out/work"
      mount --bind / /run/package-layer/lower
      mount -o remount,bind,ro /run/package-layer/lower
      mount -t overlay overlay \
        -o "lowerdir=/run/package-layer/lower,upperdir=$out/upper,workdir=$out/work" \
        /run/package-layer/target
      for d in proc sys dev; do
        mount --rbind "/$d" "/run/package-layer/target/$d"
      done
      chroot /run/package-layer/target /bin/sh -eux <<'INSTALL'
      ${installCommands.${distro}}
      INSTALL
      # Lazily: SELinux keeps the chroot's /sys/fs/selinux busy.
      umount -R -l /run/package-layer/target
      # Deletions show up as whiteouts (0:0 character devices) and opaque
      # directories, which the assembler can't express. They only delete
      # something if the path exists below (overlayfs also marks some new
      # directories opaque).
      python3 - "$out/upper" /run/package-layer/lower <<'CHECK'
      import os, stat, sys
      upper, lower = sys.argv[1], sys.argv[2]
      bad = []
      for root, dirs, files in os.walk(upper):
          for name in dirs + files:
              path = os.path.join(root, name)
              below = os.path.join(lower, os.path.relpath(path, upper))
              st = os.lstat(path)
              if stat.S_ISCHR(st.st_mode) and st.st_rdev == 0:
                  if os.path.lexists(below):
                      bad.append("deleted " + below)
              elif stat.S_ISDIR(st.st_mode) and any(
                  a.endswith("overlay.opaque") for a in os.listxattr(path, follow_symlinks=False)
              ):
                  if os.path.isdir(below) and os.listdir(below):
                      bad.append("replaced directory " + below)
      if bad:
          sys.exit("the install deleted files, which layers can't express:\n" + "\n".join(bad))
      CHECK
      # Archive what's in the upper directory, not the directory itself,
      # whose mode and SELinux label are the scratch disk's, not the root's.
      (cd "$out/upper" && find . -mindepth 1 -maxdepth 1 -printf '%P\n' | LC_ALL=C sort) > /run/package-layer/top
      tar --format=pax --xattrs --xattrs-include='*' --xattrs-exclude='trusted.*' \
        --numeric-owner --sort=name \
        --anchored --exclude=tmp --exclude=var/tmp --exclude=var/log --exclude=var/cache --exclude=run \
        -C "$out/upper" -T /run/package-layer/top -cf "$out/layer.tar"
      echo ok > "$out/DONE"
    '';
  mkPackageLayer =
    {
      name,
      distro,
      packages,
    }:
    let
      builder = mkLayer {
        name = "package-builder-${name}";
        inherit distro;
        spec = {
          dirs = [ { path = "var/tmp/tmachine-packages"; } ];
          files = [
            {
              path = "usr/local/libexec/tmachine-package-layer.sh";
              src = "${packageLayerScript distro}";
              mode = "0755";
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
        };
        units = [
          (unit {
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
      disk = assemble.mkDisk {
        name = "tmachine-package-builder-${name}";
        layers = [ "${images.${distro}}/rootfs.tar.zst" ] ++ bootLayers.${distro} ++ [ builder ];
      };
    in
    pkgs.runCommand "tmachine-layer-packages-${name}.tar.zst"
      {
        nativeBuildInputs = [
          qemu
          pkgs.e2fsprogs
          pkgs.zstd
        ];
        requiredSystemFeatures = [ vmFeature ];
      }
      ''
        qemu-img create -f qcow2 -F qcow2 -b ${disk}/rootfs.qcow2 work.qcow2
        mkfs.ext4 -q -F -L PACKAGE_LAYER out.ext4 4G
        timeout 1200 ${vmQemu} \
          -machine ${vmMachine} -cpu host -m 2G -smp 2 \
          -nodefaults -no-user-config -no-reboot -display none -serial stdio -monitor none \
          -kernel ${images.${distro}}/vmlinuz -initrd ${images.${distro}}/initrd \
          -append "root=/dev/vda rw console=${vmConsole}" \
          -drive id=root,file=work.qcow2,format=qcow2,if=none -device virtio-blk-pci,drive=root \
          -drive id=out,file=out.ext4,format=raw,if=none -device virtio-blk-pci,drive=out \
          -nic none
        debugfs -R "dump /DONE DONE" out.ext4 2>/dev/null || true
        if [ "$(cat DONE 2>/dev/null)" != ok ]; then
          echo "installing the packages of ${name} failed; see the console output above" >&2
          exit 1
        fi
        debugfs -R "dump /layer.tar layer.tar" out.ext4
        zstd -q -T0 -3 layer.tar -o "$out"
      '';

  # Ubuntu with Docker's pinned packages.
  packagesUbuntuDocker = mkPackageLayer {
    name = "ubuntu-docker";
    distro = "ubuntu";
    packages = guestInputs.dockerDebs;
  };
  # Fedora with git (the tests run it) and the SPIFFE feature's libraries.
  packagesFedora = mkPackageLayer {
    name = "fedora";
    distro = "fedora";
    packages = guestInputs.fedoraGitRpms ++ guestInputs.fedoraSpiffeRpms;
  };

  # ---------------------------------------------------------------------------
  # Base runtime layers
  # ---------------------------------------------------------------------------
  # Docker's configuration for tests. Its packages come from
  # packagesUbuntuDocker, whose scripts create the docker group and enable
  # containerd, docker.socket and docker.service.
  baseDocker = mkLayer {
    name = "base-docker";
    distro = "ubuntu";
    spec = {
      files = [
        {
          path = "usr/lib/sysusers.d/tmachine-docker.conf";
          content = "m tmachine docker\n";
        }
        {
          # docker.service is Type=notify and Requires=docker.socket, so
          # ordering tmachine-ready.target after it is sufficient.
          path = "etc/systemd/system/tmachine-ready.target.d/docker.conf";
          content = "[Unit]\nRequires=docker.service\nAfter=docker.service\n";
        }
        (runtimeFact {
          name = "docker";
          rootless = false;
          socket = "/var/run/docker.sock";
        })
        (testEnvFile "container-engine" {
          OPENSHELL_TEST_CONTAINER_ENGINE = "docker";
        })
      ];
    };
  };

  baseK3s = mkLayer {
    name = "base-k3s";
    distro = "ubuntu";
    nativeBuildInputs = [
      pkgs.gnutar
      pkgs.gzip
      pkgs.yq-go
    ];
    extraBuild = ''
      mkdir -p extracted
      tar -xzf "${guestInputs.helmArchive}" -C extracted "${guestInputs.helmArchiveMember}"
      # dockerTools.pullImage produces a docker-archive tagged by name:tag without
      # the multi-arch manifest-list index digest; strip the index digest here so
      # kubelet resolves the pre-imported image offline.
      sed -E 's/@sha256:[0-9a-f]+//g' "${../support/kube/fixtures/postgres.yaml}" > postgres.yaml
      # The same for the SPIRE chart's chainguard/bash, which guest-inputs.nix
      # (spireImages) saves as :latest.
      yq '."spire-agent".fsGroupFix.image.tag = "latest" | ."spire-agent".socketAlternate.image.tag = "latest"' \
        "${../../deploy/helm/openshell/ci/values-spire-broker-stack.yaml}" > spire-values.yaml
    '';
    spec = {
      dirs = map (path: { inherit path; }) [
        "etc/rancher/k3s"
        "var/lib/rancher/k3s/agent/images"
      ];
      files = [
        {
          path = "usr/local/bin/k3s";
          src = "${guestInputs.k3sBinary}";
          mode = "0755";
        }
        {
          path = "usr/local/bin/helm";
          src = "extracted/${guestInputs.helmArchiveMember}";
          mode = "0755";
        }
        {
          path = "var/lib/openshell/k3s/agent-sandbox.yaml";
          src = "${guestInputs.agentSandboxManifest}";
        }
        {
          path = "var/lib/openshell/k3s/openbao.tgz";
          src = "${guestInputs.openbaoChart}";
        }
        {
          path = "var/lib/openshell/k3s/openbao-values.yaml";
          src = "${../support/kube/fixtures/openbao-values.yaml}";
        }
        {
          path = "var/lib/openshell/k3s/postgres.yaml";
          src = "postgres.yaml";
        }
        {
          path = "var/lib/openshell/k3s/spire.tgz";
          src = "${guestInputs.spireChart}";
        }
        {
          path = "var/lib/openshell/k3s/spire-crds.tgz";
          src = "${guestInputs.spireCrdsChart}";
        }
        {
          path = "var/lib/openshell/k3s/spire-values.yaml";
          src = "spire-values.yaml";
        }
      ];
      symlinks = [
        {
          path = "usr/local/bin/kubectl";
          target = "k3s";
        }
        {
          path = "usr/local/bin/crictl";
          target = "k3s";
        }
        {
          path = "usr/local/bin/ctr";
          target = "k3s";
        }
      ];
    };
    units = [
      (unit {
        name = "k3s.service";
        wantedBy = [ "multi-user.target" ];
        text = ''
          [Unit]
          Description=Lightweight Kubernetes
          Documentation=https://k3s.io
          Wants=network-online.target tmachine-inputs.service
          After=network-online.target tmachine-inputs.service

          [Service]
          Type=notify
          KillMode=process
          Delegate=yes
          LimitNOFILE=1048576
          LimitNPROC=infinity
          LimitCORE=infinity
          TasksMax=infinity
          TimeoutStartSec=0
          Restart=always
          RestartSec=5s
          ExecStartPre=-/sbin/modprobe br_netfilter
          ExecStartPre=-/sbin/modprobe overlay
          ExecStart=/usr/local/bin/k3s server --disable=servicelb --disable=traefik

          [Install]
          WantedBy=multi-user.target
        '';
      })
      (unit {
        name = "tmachine-ready-k3s.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=Wait for K3s node readiness
          After=k3s.service
          Wants=k3s.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          TimeoutStartSec=180
          ExecStart=/bin/sh -c 'for _ in $(seq 1 60); do /usr/local/bin/k3s kubectl wait --for=condition=Ready node --all --timeout=10s >/dev/null 2>&1 && exit 0; sleep 2; done; exit 1'
        '';
      })
    ];
  };

  basePodmanRootful = mkLayer {
    name = "base-podman-rootful";
    distro = "fedora";
    spec = {
      files = [
        {
          path = "etc/subuid";
          content = "tmachine:524288:65536\ncontainers:1000000:65536\n";
        }
        {
          path = "etc/subgid";
          content = "tmachine:524288:65536\ncontainers:1000000:65536\n";
        }
        {
          # An active podman.socket means /run/podman/podman.sock is bound.
          path = "etc/systemd/system/tmachine-ready.target.d/podman.conf";
          content = "[Unit]\nRequires=podman.socket\nAfter=podman.socket\n";
        }
        (runtimeFact {
          name = "podman";
          rootless = false;
          socket = "/run/podman/podman.sock";
        })
        (testEnvFile "container-engine" {
          OPENSHELL_TEST_CONTAINER_ENGINE = "sudo -n podman";
        })
      ];
    };
    units = [
      (unit {
        name = "podman.socket";
        source = "/usr/lib/systemd/system/podman.socket";
        wantedBy = [ "sockets.target" ];
      })
    ];
  };

  basePodmanRootless = mkLayer {
    name = "base-podman-rootless";
    distro = "fedora";
    spec = {
      dirs = homeDirs "home/tmachine/.config/systemd/user/sockets.target.wants";
      files = [
        {
          path = "var/lib/systemd/linger/tmachine";
          content = "";
        }
        {
          # The user manager reports started only once it reaches
          # default.target, which pulls in sockets.target and podman.socket.
          path = "etc/systemd/system/tmachine-ready.target.d/podman-rootless.conf";
          content = "[Unit]\nRequires=user@1000.service\nAfter=user@1000.service\n";
        }
        (runtimeFact {
          name = "podman";
          rootless = true;
          socket = "/run/user/1000/podman/podman.sock";
        })
        (testEnvFile "container-engine" {
          OPENSHELL_TEST_CONTAINER_ENGINE = "podman";
        })
      ];
      symlinks = [
        {
          path = "home/tmachine/.config/systemd/user/sockets.target.wants/podman.socket";
          target = "/usr/lib/systemd/user/podman.socket";
          uid = 1000;
          gid = 1000;
        }
      ];
    };
  };
in
{
  inherit
    mkLayer
    mkInputsDisk
    homeDirs
    podmanFixture
    containerFile
    gatewayOverrideFile
    testEnvFile
    unit
    inputsDisks
    bootCommon
    bootUbuntu
    bootFedora
    bootLayers
    packagesUbuntuDocker
    packagesFedora
    baseDocker
    baseK3s
    basePodmanRootful
    basePodmanRootless
    ;
}
