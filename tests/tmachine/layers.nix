# SPDX-License-Identifier: Apache-2.0

# Declarative Nix-built OCI-style file layers (.tar.zst) and read-only ext4
# inputs disks for tmachine environments. Every layer builds offline on both
# x86_64-linux and aarch64-darwin without booting a VM or requiring root.
{
  pkgs,
  guestInputs,
}:

let
  pythonYaml = pkgs.python3.withPackages (ps: [ ps.pyyaml ]);

  mkLayer =
    {
      name,
      spec,
      nativeBuildInputs ? [ ],
      extraBuild ? "",
    }:
    let
      specFile = pkgs.writeText "tmachine-layer-${name}-spec.json" (builtins.toJSON spec);
    in
    pkgs.runCommand "tmachine-layer-${name}.tar.zst"
      {
        nativeBuildInputs = [
          pkgs.python3
          pkgs.zstd
        ]
        ++ nativeBuildInputs;
      }
      ''
        ${extraBuild}
        python3 ${./scripts/build-layer.py} --spec "${specFile}" --output "$out"
      '';

  mkInputsDisk =
    { name, stageScript }:
    pkgs.runCommand "tmachine-inputs-${name}.ext4"
      {
        nativeBuildInputs = [
          pkgs.e2fsprogs
          pkgs.gzip
        ];
      }
      ''
        mkdir -p staging
        ${stageScript}
        size_mb=$(( $(du -sm staging | cut -f1) + 64 ))
        mkfs.ext4 -q -F -L TMACHINE_IN -d staging "$out" "''${size_mb}M"
      '';

  gatewayOverrideFile = name: body: {
    path = "etc/openshell-test/gateway-overrides.d/${name}.toml";
    content = "[openshell]\nversion = 2\n\n${body}";
    mode = "0644";
  };

  testEnvFile = name: vars: {
    path = "etc/openshell-test/env.d/${name}.env";
    content = pkgs.lib.concatStrings (pkgs.lib.mapAttrsToList (k: v: "${k}=${v}\n") vars);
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
  # Read-only ext4 inputs disks attached as /dev/vdb
  # ---------------------------------------------------------------------------
  inputsDisks = {
    k3s = mkInputsDisk {
      name = "k3s";
      stageScript = ''
        mkdir -p staging/k3s-airgap-images
        cp "${guestInputs.k3sAirgapImages}" staging/k3s-airgap-images/k3s-airgap-images.tar.zst
        gzip -1 -c "${guestInputs.agentSandboxImage}" > staging/agent-sandbox.tar.gz
        gzip -1 -c "${guestInputs.postgresImage}" > staging/postgres.tar.gz
        gzip -1 -c "${guestInputs.openbaoImage}" > staging/openbao.tar.gz
        chmod 0644 staging/k3s-airgap-images/k3s-airgap-images.tar.zst \
          staging/agent-sandbox.tar.gz \
          staging/postgres.tar.gz \
          staging/openbao.tar.gz
      '';
    };

    keycloak = mkInputsDisk {
      name = "keycloak";
      stageScript = ''
        gzip -1 -c "${guestInputs.keycloakImage}" > staging/keycloak.tar.gz
        chmod 0644 staging/keycloak.tar.gz
      '';
    };

    otlp = mkInputsDisk {
      name = "otlp";
      stageScript = ''
        gzip -1 -c "${guestInputs.otlpImage}" > staging/otlp.tar.gz
        chmod 0644 staging/otlp.tar.gz
      '';
    };
  };

  # ---------------------------------------------------------------------------
  # Boot & common layers
  # ---------------------------------------------------------------------------
  bootCommon =
    pkgs.runCommand "tmachine-layer-boot-common.tar.zst"
      {
        nativeBuildInputs = [
          pkgs.gnutar
          pkgs.gzip
          pkgs.python3
          pkgs.zstd
        ];
      }
      ''
        mkdir -p extracted
        tar -xzf "${guestInputs.cargoNextestArchive}" -C extracted cargo-nextest

        cat > spec.json <<'EOF'
        ${builtins.toJSON {
          dirs = [
            {
              path = "etc/openshell-test";
              mode = "0755";
            }
            {
              path = "etc/openshell-test/env.d";
              mode = "0755";
            }
            {
              path = "etc/openshell-test/gateway-overrides.d";
              mode = "0755";
            }
            {
              path = "etc/systemd/system/systemd-sysusers.service.d";
              mode = "0755";
            }
            {
              path = "etc/systemd/system/multi-user.target.wants";
              mode = "0755";
            }
            {
              path = "etc/systemd/system/tmachine-ready.target.requires";
              mode = "0755";
            }
            {
              path = "mnt/tmachine-inputs";
              mode = "0755";
            }
            {
              path = "usr/local/libexec/openshell-test";
              mode = "0755";
            }
          ];
          files = [
            {
              path = "etc/fstab";
              content = "/dev/vda / ext4 defaults,discard 0 1\n";
              mode = "0644";
            }
            {
              path = "etc/cloud/cloud-init.disabled";
              content = "";
              mode = "0644";
            }
            {
              path = "etc/hostname";
              content = "tmachine\n";
              mode = "0644";
            }
            {
              path = "etc/systemd/system/systemd-sysusers.service.d/always.conf";
              content = "[Unit]\nConditionNeedsUpdate=\n";
              mode = "0644";
            }
            {
              path = "usr/local/libexec/openshell-test/mount-inputs.sh";
              content = inputsMountScript;
              mode = "0755";
            }
            {
              path = "etc/systemd/system/tmachine-inputs.service";
              content = ''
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
              mode = "0644";
            }
            {
              path = "etc/systemd/system/tmachine-ready.target";
              content = ''
                [Unit]
                Description=OpenShell tmachine guest readiness target
                After=network-online.target tmachine-inputs.service
                Wants=tmachine-inputs.service
              '';
              mode = "0644";
            }
            {
              path = "usr/local/bin/cargo-nextest";
              src = "extracted/cargo-nextest";
              mode = "0755";
            }
          ];
          symlinks = [
            {
              path = "etc/systemd/system/multi-user.target.wants/tmachine-ready.target";
              target = "/etc/systemd/system/tmachine-ready.target";
            }
          ];
        }}
        EOF
        python3 ${./scripts/build-layer.py} --spec spec.json --output "$out"
      '';

  bootUbuntu = mkLayer {
    name = "boot-ubuntu";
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

  bootFedora = mkLayer {
    name = "boot-fedora";
    nativeBuildInputs = [
      pkgs.rpm
      pkgs.libarchive
    ];
    spec = {
      rpms = map (p: "${p}") guestInputs.fedoraGitRpms;
      whiteouts = [
        "etc/NetworkManager/system-connections/.wh..wh..opq"
      ];
    };
  };

  # ---------------------------------------------------------------------------
  # Base runtime layers
  # ---------------------------------------------------------------------------
  baseDocker = mkLayer {
    name = "base-docker";
    nativeBuildInputs = [ pkgs.dpkg ];
    spec = {
      debs = map (p: "${p}") guestInputs.dockerDebs;
      dirs = [
        {
          path = "etc/systemd/system/sockets.target.wants";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/multi-user.target.wants";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires";
          mode = "0755";
        }
        {
          path = "usr/lib/sysusers.d";
          mode = "0755";
        }
      ];
      files = [
        {
          path = "usr/lib/sysusers.d/tmachine-docker.conf";
          content = "g docker -\nm tmachine docker\n";
          mode = "0644";
        }
        {
          path = "etc/systemd/system/tmachine-ready-docker.service";
          content = ''
            [Unit]
            Description=Wait for Docker Engine readiness
            After=docker.service docker.socket systemd-sysusers.service
            Wants=docker.service docker.socket
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            ExecStart=/bin/sh -c 'for _ in $(seq 1 150); do [ -S /var/run/docker.sock ] && docker info >/dev/null 2>&1 && exit 0; sleep 0.2; done; exit 1'
          '';
          mode = "0644";
        }
        (testEnvFile "container-engine" {
          OPENSHELL_TEST_CONTAINER_ENGINE = "docker";
        })
      ];
      symlinks = [
        {
          path = "etc/systemd/system/multi-user.target.wants/containerd.service";
          target = "/usr/lib/systemd/system/containerd.service";
        }
        {
          path = "etc/systemd/system/sockets.target.wants/docker.socket";
          target = "/usr/lib/systemd/system/docker.socket";
        }
        {
          path = "etc/systemd/system/multi-user.target.wants/docker.service";
          target = "/usr/lib/systemd/system/docker.service";
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-ready-docker.service";
          target = "/etc/systemd/system/tmachine-ready-docker.service";
        }
      ];
    };
  };

  baseK3s =
    pkgs.runCommand "tmachine-layer-base-k3s.tar.zst"
      {
        nativeBuildInputs = [
          pkgs.gnutar
          pkgs.gzip
          pkgs.python3
          pkgs.zstd
        ];
      }
      ''
        mkdir -p extracted
        tar -xzf "${guestInputs.helmArchive}" -C extracted "${guestInputs.helmArchiveMember}"

        cat > spec.json <<'EOF'
        ${builtins.toJSON {
          dirs = [
            {
              path = "etc/rancher/k3s";
              mode = "0755";
            }
            {
              path = "var/lib/openshell/k3s";
              mode = "0755";
            }
            {
              path = "var/lib/rancher/k3s/agent/images";
              mode = "0755";
            }
            {
              path = "etc/systemd/system/multi-user.target.wants";
              mode = "0755";
            }
            {
              path = "etc/systemd/system/tmachine-ready.target.requires";
              mode = "0755";
            }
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
              mode = "0644";
            }
            {
              path = "var/lib/openshell/k3s/openbao.tgz";
              src = "${guestInputs.openbaoChart}";
              mode = "0644";
            }
            {
              path = "var/lib/openshell/k3s/openbao-values.yaml";
              src = "${../support/kube/fixtures/openbao-values.yaml}";
              mode = "0644";
            }
            {
              path = "var/lib/openshell/k3s/postgres.yaml";
              src = "${../support/kube/fixtures/postgres.yaml}";
              mode = "0644";
            }
            {
              path = "etc/systemd/system/k3s.service";
              content = ''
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
              mode = "0644";
            }
            {
              path = "etc/systemd/system/tmachine-ready-k3s.service";
              content = ''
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
              mode = "0644";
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
            {
              path = "etc/systemd/system/multi-user.target.wants/k3s.service";
              target = "/etc/systemd/system/k3s.service";
            }
            {
              path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-ready-k3s.service";
              target = "/etc/systemd/system/tmachine-ready-k3s.service";
            }
          ];
        }}
        EOF
        python3 ${./scripts/build-layer.py} --spec spec.json --output "$out"
      '';

  basePodmanRootful = mkLayer {
    name = "base-podman-rootful";
    spec = {
      dirs = [
        {
          path = "etc/systemd/system/sockets.target.wants";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires";
          mode = "0755";
        }
      ];
      files = [
        {
          path = "etc/subuid";
          content = "tmachine:524288:65536\ncontainers:1000000:65536\n";
          mode = "0644";
        }
        {
          path = "etc/subgid";
          content = "tmachine:524288:65536\ncontainers:1000000:65536\n";
          mode = "0644";
        }
        {
          path = "etc/systemd/system/tmachine-ready-podman-rootful.service";
          content = ''
            [Unit]
            Description=Wait for rootful Podman socket readiness
            After=podman.socket
            Wants=podman.socket
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            ExecStart=/bin/sh -c 'for _ in $(seq 1 150); do [ -S /run/podman/podman.sock ] && exit 0; sleep 0.1; done; exit 1'
          '';
          mode = "0644";
        }
        (testEnvFile "container-engine" {
          OPENSHELL_TEST_CONTAINER_ENGINE = "sudo -n podman";
        })
      ];
      symlinks = [
        {
          path = "etc/systemd/system/sockets.target.wants/podman.socket";
          target = "/usr/lib/systemd/system/podman.socket";
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-ready-podman-rootful.service";
          target = "/etc/systemd/system/tmachine-ready-podman-rootful.service";
        }
      ];
    };
  };

  basePodmanRootless = mkLayer {
    name = "base-podman-rootless";
    spec = {
      dirs = [
        {
          path = "var/lib/systemd/linger";
          mode = "0755";
        }
        {
          path = "home/tmachine/.config";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "home/tmachine/.config/systemd";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "home/tmachine/.config/systemd/user";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "home/tmachine/.config/systemd/user/sockets.target.wants";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires";
          mode = "0755";
        }
      ];
      files = [
        {
          path = "var/lib/systemd/linger/tmachine";
          content = "";
          mode = "0644";
        }
        {
          path = "etc/systemd/system/tmachine-ready-podman-rootless.service";
          content = ''
            [Unit]
            Description=Wait for rootless Podman socket readiness
            After=systemd-user-sessions.service user@1000.service
            Wants=user@1000.service
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            ExecStart=/bin/sh -c 'for _ in $(seq 1 150); do [ -S /run/user/1000/podman/podman.sock ] && exit 0; sleep 0.2; done; exit 1'
          '';
          mode = "0644";
        }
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
        {
          path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-ready-podman-rootless.service";
          target = "/etc/systemd/system/tmachine-ready-podman-rootless.service";
        }
      ];
    };
  };

  # ---------------------------------------------------------------------------
  # Feature layers
  # ---------------------------------------------------------------------------
  featureAdditionalCa =
    pkgs.runCommand "tmachine-layer-feature-additional-ca.tar.zst"
      {
        nativeBuildInputs = [
          pkgs.openssl
          pkgs.python3
          pkgs.zstd
        ];
      }
      ''
        openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca-key.pem
        openssl req -x509 -new -key ca-key.pem -out ca.pem -days 3650 \
          -subj '/CN=OpenShell test additional CA' \
          -addext 'basicConstraints=critical,CA:TRUE' \
          -addext 'keyUsage=critical,keyCertSign,cRLSign'

        cat > spec.json <<'EOF'
        ${builtins.toJSON {
          dirs = [
            {
              path = "etc/openshell-test/additional-ca";
              mode = "0755";
            }
          ];
          files = [
            {
              path = "etc/openshell-test/additional-ca/ca.pem";
              src = "ca.pem";
              mode = "0644";
            }
            {
              path = "etc/openshell-test/additional-ca/ca-key.pem";
              src = "ca-key.pem";
              mode = "0600";
              uid = 1000;
              gid = 1000;
            }
            (gatewayOverrideFile "additional-ca" ''
              [openshell.supervisor.network]
              additional_ca_bundle = "/etc/openshell-test/additional-ca/ca.pem"
            '')
            (testEnvFile "additional-ca" {
              OPENSHELL_TEST_ADDITIONAL_CA_CERT = "/etc/openshell-test/additional-ca/ca.pem";
              OPENSHELL_TEST_ADDITIONAL_CA_KEY = "/etc/openshell-test/additional-ca/ca-key.pem";
            })
          ];
        }}
        EOF
        python3 ${./scripts/build-layer.py} --spec spec.json --output "$out"
      '';

  featureCdiFor =
    driver:
    pkgs.runCommand "tmachine-layer-feature-cdi-${driver}.tar.zst"
      {
        nativeBuildInputs = [
          pythonYaml
          pkgs.zstd
        ];
      }
      ''
        python3 ${./scripts/build-cdi-spec.py} \
          --scenarios-yaml "${./fixtures/cdi-scenarios.yaml}" \
          --driver "${driver}" \
          --output-spec spec.json
        python3 ${./scripts/build-layer.py} --spec spec.json --output "$out"
      '';

  featureConfigPush = mkLayer {
    name = "feature-config-push";
    spec = {
      files = [
        (gatewayOverrideFile "config-push" ''
          [openshell.gateway]
          config_delivery_mode = "push"
        '')
        (testEnvFile "config-push" {
          OPENSHELL_TEST_CONFIG_DELIVERY_MODE = "push";
        })
      ];
    };
  };

  featureCorporateProxyFor =
    driver:
    pkgs.runCommand "tmachine-layer-feature-corporate-proxy-${driver}.tar.zst"
      {
        nativeBuildInputs = [
          pkgs.openssl
          pkgs.python3
          pkgs.zstd
        ];
      }
      ''
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
          -keyout ca-key.pem -out ca.pem \
          -subj '/CN=OpenShell test corporate proxy CA' \
          -addext 'basicConstraints=critical,CA:TRUE' \
          -addext 'keyUsage=critical,keyCertSign,cRLSign'
        openssl req -newkey rsa:2048 -nodes -subj '/CN=host.openshell.internal' \
          -keyout proxy-key.pem -out proxy.csr
        cat > proxy.ext <<'EXT'
        basicConstraints=critical,CA:FALSE
        subjectAltName=DNS:host.openshell.internal
        extendedKeyUsage=serverAuth
        keyUsage=critical,digitalSignature,keyEncipherment
        subjectKeyIdentifier=hash
        authorityKeyIdentifier=keyid
        EXT
        openssl x509 -req -in proxy.csr -CA ca.pem -CAkey ca-key.pem \
          -CAcreateserial -days 3650 -extfile proxy.ext -out proxy.pem
        cat proxy.pem ca.pem > proxy-chain.pem

        cat > spec.json <<'EOF'
        ${builtins.toJSON {
          dirs = [
            {
              path = "etc/openshell-test/corporate-proxy";
              mode = "0755";
            }
            {
              path = "etc/openshell-test/corporate-proxy/private";
              mode = "0700";
            }
            {
              path = "var/log/openshell-test";
              mode = "0755";
            }
            {
              path = "etc/systemd/system/multi-user.target.wants";
              mode = "0755";
            }
            {
              path = "etc/systemd/system/tmachine-ready.target.requires";
              mode = "0755";
            }
          ];
          files = [
            {
              path = "etc/openshell-test/corporate-proxy/ca.pem";
              src = "ca.pem";
              mode = "0644";
            }
            {
              path = "etc/openshell-test/corporate-proxy/proxy-chain.pem";
              src = "proxy-chain.pem";
              mode = "0644";
            }
            {
              path = "etc/openshell-test/corporate-proxy/private/ca-key.pem";
              src = "ca-key.pem";
              mode = "0600";
            }
            {
              path = "etc/openshell-test/corporate-proxy/private/proxy-key.pem";
              src = "proxy-key.pem";
              mode = "0600";
            }
            {
              path = "etc/openshell-test/corporate-proxy/auth";
              content = "proxyuser:proxypass\n";
              mode = "0644";
            }
            {
              path = "usr/local/libexec/openshell-test/corporate-proxy.py";
              src = "${./fixtures/corporate-proxy.py}";
              mode = "0755";
            }
            {
              path = "var/log/openshell-test/corporate-proxy.jsonl";
              content = "";
              mode = "0644";
            }
            {
              path = "etc/systemd/system/openshell-corporate-proxy.service";
              content = ''
                [Unit]
                Description=OpenShell test corporate proxy
                After=network-online.target
                Wants=network-online.target

                [Service]
                ExecStart=/usr/bin/python3 /usr/local/libexec/openshell-test/corporate-proxy.py --port 3128 --cert /etc/openshell-test/corporate-proxy/proxy-chain.pem --key /etc/openshell-test/corporate-proxy/private/proxy-key.pem --auth-file /etc/openshell-test/corporate-proxy/auth --log /var/log/openshell-test/corporate-proxy.jsonl
                Restart=always

                [Install]
                WantedBy=multi-user.target
              '';
              mode = "0644";
            }
            {
              path = "usr/local/libexec/openshell-test/wait-corporate-proxy.py";
              content = ''
                #!/usr/bin/python3
                import socket, sys, time
                deadline = time.monotonic() + 30
                while True:
                    try:
                        socket.create_connection(("127.0.0.1", 3128), timeout=2).close()
                        sys.exit(0)
                    except OSError:
                        if time.monotonic() > deadline:
                            sys.exit(1)
                        time.sleep(0.2)
              '';
              mode = "0755";
            }
            {
              path = "etc/systemd/system/tmachine-ready-corporate-proxy.service";
              content = ''
                [Unit]
                Description=Wait for OpenShell test corporate proxy
                After=openshell-corporate-proxy.service
                Wants=openshell-corporate-proxy.service
                Before=tmachine-ready.target

                [Service]
                Type=oneshot
                RemainAfterExit=yes
                ExecStart=/usr/local/libexec/openshell-test/wait-corporate-proxy.py
              '';
              mode = "0644";
            }
            (gatewayOverrideFile "corporate-proxy" ''
              [openshell.drivers.${driver}]
              https_proxy = "https://host.openshell.internal:3128"
              proxy_auth_file = "/etc/openshell-test/corporate-proxy/auth"
              proxy_ca_bundle = "/etc/openshell-test/corporate-proxy/ca.pem"
              no_proxy = "host.openshell.internal:39443"
            '')
            (testEnvFile "corporate-proxy" {
              OPENSHELL_TEST_CORPORATE_PROXY_URL = "https://host.openshell.internal:3128";
              OPENSHELL_TEST_CORPORATE_PROXY_CA_CERT = "/etc/openshell-test/corporate-proxy/ca.pem";
              OPENSHELL_TEST_CORPORATE_PROXY_BYPASS_PORT = "39443";
              OPENSHELL_TEST_CORPORATE_PROXY_LOG = "/var/log/openshell-test/corporate-proxy.jsonl";
            })
          ];
          symlinks = [
            {
              path = "etc/systemd/system/multi-user.target.wants/openshell-corporate-proxy.service";
              target = "/etc/systemd/system/openshell-corporate-proxy.service";
            }
            {
              path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-ready-corporate-proxy.service";
              target = "/etc/systemd/system/tmachine-ready-corporate-proxy.service";
            }
          ];
        }}
        EOF
        python3 ${./scripts/build-layer.py} --spec spec.json --output "$out"
      '';

  featureDriverConfigFor =
    driver:
    mkLayer {
      name = "feature-driver-config-${driver}";
      spec = {
        files = [
          (gatewayOverrideFile "driver-config" ''
            [openshell.drivers.${driver}]
            allow_driver_config = true
            enable_bind_mounts = true

            [openshell.drivers.${driver}.resource_admission]
            enabled = false
          '')
        ];
      };
    };

  featureIpv6 = mkLayer {
    name = "feature-ipv6";
    spec = {
      dirs = [
        {
          path = "etc/systemd/system/k3s.service.requires";
          mode = "0755";
        }
      ];
      files = [
        {
          path = "usr/local/libexec/openshell-test/configure-k3s-ipv6.sh";
          content = ''
            #!/bin/sh
            set -eu
            mkdir -p /etc/rancher/k3s
            if [ -f /etc/rancher/k3s/config.yaml ]; then
              exit 0
            fi
            for _ in $(seq 1 60); do
              addr=$(ip -6 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4, a, "/"); print a[1]}')
              if [ -n "$addr" ]; then
                cat > /etc/rancher/k3s/config.yaml <<EOF
            node-ip: $addr
            cluster-cidr: fd00:42::/56
            service-cidr: fd00:43::/112
            flannel-ipv6-masq: true
            EOF
                exit 0
              fi
              sleep 0.5
            done
            echo "timed out waiting for global IPv6 address" >&2
            exit 1
          '';
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-k3s-ipv6-config.service";
          content = ''
            [Unit]
            Description=Configure IPv6-only K3s cluster
            After=network-online.target
            Wants=network-online.target
            Before=k3s.service

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            ExecStart=/usr/local/libexec/openshell-test/configure-k3s-ipv6.sh
          '';
          mode = "0644";
        }
      ];
      symlinks = [
        {
          path = "etc/systemd/system/k3s.service.requires/tmachine-k3s-ipv6-config.service";
          target = "/etc/systemd/system/tmachine-k3s-ipv6-config.service";
        }
      ];
    };
  };

  keycloakStartScript = ''
    #!/bin/sh
    set -eu
    IMAGE="quay.io/keycloak/keycloak:24.0"
    NAME="openshell-keycloak"

    run_rt() {
      if [ "$RT_ROOTLESS" = "1" ]; then
        runuser -u tmachine -- env \
          HOME=/home/tmachine \
          XDG_RUNTIME_DIR=/run/user/1000 \
          DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
          podman "$@"
      else
        "$RT_BIN" "$@"
      fi
    }

    if [ -S /var/run/docker.sock ]; then
      RT_BIN=docker
      RT_ROOTLESS=0
      STATE_DIR=/var/lib/openshell-keycloak
    elif [ -S /run/podman/podman.sock ]; then
      RT_BIN=podman
      RT_ROOTLESS=0
      STATE_DIR=/var/lib/openshell-keycloak
    elif [ -S /run/user/1000/podman/podman.sock ]; then
      RT_BIN=podman
      RT_ROOTLESS=1
      STATE_DIR=/home/tmachine/.local/share/openshell-keycloak
    else
      echo "no container runtime socket found" >&2
      exit 1
    fi

    if [ "$RT_ROOTLESS" = "1" ]; then
      runuser -u tmachine -- mkdir -p "$STATE_DIR"
      runuser -u tmachine -- cp /etc/openshell-test/keycloak/realm.json "$STATE_DIR/realm.json"
    else
      mkdir -p "$STATE_DIR"
      cp /etc/openshell-test/keycloak/realm.json "$STATE_DIR/realm.json"
    fi

    if ! run_rt image inspect "$IMAGE" >/dev/null 2>&1; then
      run_rt load -i /mnt/tmachine-inputs/keycloak.tar.gz
    fi

    if run_rt container inspect "$NAME" >/dev/null 2>&1; then
      run_rt start "$NAME"
    else
      run_rt run \
        --detach \
        --name "$NAME" \
        --publish 127.0.0.1:8180:8080 \
        --env KEYCLOAK_ADMIN=admin \
        --env KEYCLOAK_ADMIN_PASSWORD=admin \
        --volume "$STATE_DIR/realm.json:/opt/keycloak/data/import/realm.json:ro,z" \
        "$IMAGE" \
        start-dev \
        --import-realm
    fi

    for _ in $(seq 1 90); do
      if /usr/bin/python3 -c 'import urllib.request, sys; sys.exit(0 if urllib.request.urlopen("http://127.0.0.1:8180/realms/openshell/.well-known/openid-configuration", timeout=2).status == 200 else 1)' 2>/dev/null; then
        exit 0
      fi
      sleep 1
    done
    run_rt logs --tail 30 "$NAME" || true
    exit 1
  '';

  featureKeycloak = mkLayer {
    name = "feature-keycloak";
    spec = {
      dirs = [
        {
          path = "etc/openshell-test/keycloak";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires";
          mode = "0755";
        }
      ];
      files = [
        {
          path = "etc/openshell-test/keycloak/realm.json";
          src = "${../../scripts/keycloak-realm.json}";
          mode = "0644";
        }
        {
          path = "usr/local/libexec/openshell-test/start-keycloak.sh";
          content = keycloakStartScript;
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-keycloak.service";
          content = ''
            [Unit]
            Description=Start OpenShell test Keycloak fixture
            After=tmachine-inputs.service tmachine-ready-docker.service tmachine-ready-podman-rootful.service tmachine-ready-podman-rootless.service
            Wants=tmachine-inputs.service
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            KillMode=none
            TimeoutStartSec=180
            ExecStart=/usr/local/libexec/openshell-test/start-keycloak.sh
          '';
          mode = "0644";
        }
        (testEnvFile "keycloak" {
          OPENSHELL_TEST_KEYCLOAK_ISSUER = "http://127.0.0.1:8180/realms/openshell";
          OPENSHELL_TEST_KEYCLOAK_CLIENT_ID = "openshell-cli";
          OPENSHELL_TEST_KEYCLOAK_USERNAME = "admin@test";
          OPENSHELL_TEST_KEYCLOAK_PASSWORD = "admin";
        })
      ];
      symlinks = [
        {
          path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-keycloak.service";
          target = "/etc/systemd/system/tmachine-keycloak.service";
        }
      ];
    };
  };

  featureOidc = mkLayer {
    name = "feature-oidc";
    spec = {
      dirs = [
        {
          path = "home/tmachine/.config";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "home/tmachine/.config/systemd";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "home/tmachine/.config/systemd/user";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "home/tmachine/.config/systemd/user/openshell-gateway.service.d";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
      ];
      files = [
        {
          path = "usr/local/libexec/openshell-test/operator-client-cert";
          src = "${./fixtures/operator-client-cert.sh}";
          mode = "0755";
        }
        {
          path = "home/tmachine/.config/systemd/user/openshell-gateway.service.d/oidc-operator.conf";
          content = "[Service]\nExecStartPre=/usr/local/libexec/openshell-test/operator-client-cert\n";
          mode = "0644";
          uid = 1000;
          gid = 1000;
        }
        (gatewayOverrideFile "oidc" ''
          [openshell.gateway.oidc]
          issuer = "http://127.0.0.1:8180/realms/openshell"
          dangerously_allow_insecure_http = true
          audience = "openshell-cli"
          jwks_ttl_secs = 60
          roles_claim = "realm_access.roles"
          admin_role = "openshell-admin"
          user_role = "openshell-user"
          scopes_claim = "scope"

          [openshell.gateway.mtls_auth]
          operator_enabled = true

          [openshell.gateway.tls]
          cert_path = "/home/tmachine/.local/state/openshell/tls/server/tls.crt"
          key_path = "/home/tmachine/.local/state/openshell/tls/server/tls.key"
          client_ca_path = "/home/tmachine/.local/state/openshell/tls/ca.crt"
        '')
        (testEnvFile "oidc" {
          OPENSHELL_TEST_KEYCLOAK_USER_USERNAME = "user@test";
          OPENSHELL_TEST_KEYCLOAK_USER_PASSWORD = "user";
          OPENSHELL_TEST_KEYCLOAK_USER_B_USERNAME = "user-b@test";
          OPENSHELL_TEST_KEYCLOAK_USER_B_PASSWORD = "user-b";
        })
      ];
    };
  };

  otlpStartScript = ''
    #!/bin/sh
    set -eu
    IMAGE="ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector:0.166.0"
    NAME="openshell-otlp-collector"

    run_rt() {
      if [ "$RT_ROOTLESS" = "1" ]; then
        runuser -u tmachine -- env \
          HOME=/home/tmachine \
          XDG_RUNTIME_DIR=/run/user/1000 \
          DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
          podman "$@"
      else
        podman "$@"
      fi
    }

    if [ -S /run/podman/podman.sock ]; then
      RT_ROOTLESS=0
    elif [ -S /run/user/1000/podman/podman.sock ]; then
      RT_ROOTLESS=1
    else
      echo "no Podman socket found" >&2
      exit 1
    fi

    if ! run_rt image inspect "$IMAGE" >/dev/null 2>&1; then
      run_rt load -i /mnt/tmachine-inputs/otlp.tar.gz
    fi

    if run_rt container inspect "$NAME" >/dev/null 2>&1; then
      run_rt start "$NAME"
    else
      run_rt run \
        --detach \
        --name "$NAME" \
        --publish 4317:4317 \
        --volume /var/lib/openshell-test/otlp:/otlp:z \
        "$IMAGE" \
        --config /otlp/config.yaml
    fi

    /usr/bin/python3 -c 'import socket, time, sys; d = time.monotonic() + 60
    while True:
      try:
        socket.create_connection(("127.0.0.1", 4317), timeout=2).close()
        sys.exit(0)
      except OSError:
        if time.monotonic() > d: sys.exit(1)
        time.sleep(0.2)'
  '';

  featureOtlp = mkLayer {
    name = "feature-otlp";
    spec = {
      dirs = [
        {
          path = "var/lib/openshell-test";
          mode = "0755";
        }
        {
          path = "var/lib/openshell-test/otlp";
          mode = "0777";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires";
          mode = "0755";
        }
      ];
      files = [
        {
          path = "var/lib/openshell-test/otlp/config.yaml";
          content = ''
            receivers:
              otlp:
                protocols:
                  grpc:
                    endpoint: 0.0.0.0:4317
            exporters:
              file:
                path: /otlp/traces.jsonl
                append: true
                flush_interval: 10ms
            service:
              pipelines:
                traces:
                  receivers: [otlp]
                  exporters: [file]
          '';
          mode = "0644";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "usr/local/libexec/openshell-test/start-otlp.sh";
          content = otlpStartScript;
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-otlp.service";
          content = ''
            [Unit]
            Description=Start OpenShell test OTLP collector
            After=tmachine-inputs.service tmachine-ready-podman-rootful.service tmachine-ready-podman-rootless.service
            Wants=tmachine-inputs.service
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            KillMode=none
            TimeoutStartSec=120
            ExecStart=/usr/local/libexec/openshell-test/start-otlp.sh
          '';
          mode = "0644";
        }
        (gatewayOverrideFile "otlp" ''
          [openshell.gateway.otlp]
          endpoint = "http://host.containers.internal:4317"

          [openshell.gateway.otlp.agent]
          enabled = true
        '')
        (testEnvFile "otlp" {
          OPENSHELL_TEST_OTLP_LOG = "/var/lib/openshell-test/otlp/traces.jsonl";
          OPENSHELL_TEST_OTLP_ENDPOINT = "http://host.containers.internal:4317";
        })
      ];
      symlinks = [
        {
          path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-otlp.service";
          target = "/etc/systemd/system/tmachine-otlp.service";
        }
      ];
    };
  };

  featureSpiffe = mkLayer {
    name = "feature-spiffe";
    nativeBuildInputs = [
      pkgs.rpm
      pkgs.libarchive
    ];
    spec = {
      rpms = map (p: "${p}") guestInputs.fedoraSpiffeRpms;
      dirs = [
        {
          path = "var/lib/openshell-test";
          mode = "0755";
        }
        {
          path = "var/lib/openshell-test/spiffe";
          mode = "0755";
          uid = 1000;
          gid = 1000;
        }
        {
          path = "etc/systemd/user/openshell-gateway.service.d";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/openshell-gateway.service.d";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/multi-user.target.wants";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires";
          mode = "0755";
        }
      ];
      files = [
        {
          path = "usr/local/libexec/openshell-test/spiffe-workload-api";
          src = "${./fixtures/spiffe-workload-api.py}";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/openshell-test-spiffe.service";
          content = ''
            [Unit]
            Description=SPIFFE Workload APIs for OpenShell tests
            After=network.target

            [Service]
            User=tmachine
            ExecStart=/usr/local/libexec/openshell-test/spiffe-workload-api --key /var/lib/openshell-test/spiffe/key.pem --jwks /var/lib/openshell-test/spiffe/jwks.json --issuer https://spiffe.openshell-e2e.test --trust-domain openshell-e2e.test --gateway-socket /var/lib/openshell-test/spiffe/gateway.sock --gateway-id spiffe://openshell-e2e.test/openshell/gateway --supervisor-address 127.0.0.1:17690 --supervisor-id spiffe://openshell-e2e.test/openshell/sandbox/e2e
            Restart=always

            [Install]
            WantedBy=multi-user.target
          '';
          mode = "0644";
        }
        {
          path = "usr/local/libexec/openshell-test/wait-spiffe.py";
          content = ''
            #!/usr/bin/python3
            import os, socket, sys, time
            deadline = time.monotonic() + 60
            while True:
                if os.path.exists("/var/lib/openshell-test/spiffe/gateway.sock"):
                    try:
                        socket.create_connection(("127.0.0.1", 17690), timeout=2).close()
                        sys.exit(0)
                    except OSError:
                        pass
                if time.monotonic() > deadline:
                    sys.exit(1)
                time.sleep(0.2)
          '';
          mode = "0755";
        }
        {
          path = "etc/systemd/system/tmachine-ready-spiffe.service";
          content = ''
            [Unit]
            Description=Wait for OpenShell test SPIFFE Workload APIs
            After=openshell-test-spiffe.service
            Wants=openshell-test-spiffe.service
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            ExecStart=/usr/local/libexec/openshell-test/wait-spiffe.py
          '';
          mode = "0644";
        }
        {
          path = "etc/systemd/user/openshell-gateway.service.d/spiffe.conf";
          content = "[Service]\nEnvironment=OPENSHELL_GATEWAY_SPIFFE_WORKLOAD_API_SOCKET=/var/lib/openshell-test/spiffe/gateway.sock\n";
          mode = "0644";
        }
        {
          path = "etc/systemd/system/openshell-gateway.service.d/spiffe.conf";
          content = "[Service]\nEnvironment=OPENSHELL_GATEWAY_SPIFFE_WORKLOAD_API_SOCKET=/var/lib/openshell-test/spiffe/gateway.sock\n";
          mode = "0644";
        }
        (gatewayOverrideFile "spiffe" ''
          [openshell.drivers.podman]
          provider_spiffe_workload_api_socket = "tcp:127.0.0.1:17690"
        '')
        (testEnvFile "spiffe" {
          OPENSHELL_TEST_SPIFFE_JWKS = "/var/lib/openshell-test/spiffe/jwks.json";
        })
      ];
      symlinks = [
        {
          path = "etc/systemd/system/multi-user.target.wants/openshell-test-spiffe.service";
          target = "/etc/systemd/system/openshell-test-spiffe.service";
        }
        {
          path = "etc/systemd/system/tmachine-ready.target.requires/tmachine-ready-spiffe.service";
          target = "/etc/systemd/system/tmachine-ready-spiffe.service";
        }
      ];
    };
  };

  podmanUsernsSettings = {
    default = null;
    auto = ''
      [openshell.drivers.podman]
      userns = "auto"
    '';
    keep-id = ''
      [openshell.drivers.podman]
      userns = "keep-id"
    '';
    private = ''
      [openshell.drivers.podman]
      userns = "private"
      uidmap = ["0:0:1", "1:1:65535"]
      gidmap = ["0:0:1", "1:1:65535"]
    '';
  };

  featurePodmanUsernsFor =
    mode:
    let
      settings = podmanUsernsSettings.${mode};
    in
    mkLayer {
      name = "feature-podman-userns-${mode}";
      spec = {
        files = pkgs.lib.optional (settings != null) (gatewayOverrideFile "podman-userns" settings) ++ [
          (testEnvFile "podman-userns" {
            OPENSHELL_TEST_PODMAN_USERNS = mode;
          })
        ];
      };
    };
in
{
  inherit
    inputsDisks
    bootCommon
    bootUbuntu
    bootFedora
    baseDocker
    baseK3s
    basePodmanRootful
    basePodmanRootless
    featureAdditionalCa
    featureCdiFor
    featureConfigPush
    featureCorporateProxyFor
    featureDriverConfigFor
    featureIpv6
    featureKeycloak
    featureOidc
    featureOtlp
    featureSpiffe
    featurePodmanUsernsFor
    ;
}
