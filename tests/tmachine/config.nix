# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  toolchains,
  rustToolchain,
  qemuPkgs ? pkgs,
  firmwarePkgs ? pkgs,
}:

let
  isAarch64 = pkgs.stdenv.hostPlatform.isAarch64;
  gnuTarget = toolchains.${if isAarch64 then "aarch64-gnu" else "x86_64-gnu"}.target;
  muslTarget = toolchains.${if isAarch64 then "aarch64-musl" else "x86_64-musl"}.target;
  images = import ./images.nix {
    inherit pkgs qemuPkgs firmwarePkgs;
  };
  guestInputs = import ./guest-inputs.nix {
    inherit pkgs isAarch64;
  };
  # Headless QEMU (no GUI, audio or USB redirection): about half the
  # download of the default build, and cached by cache.nixos.org.
  qemu = qemuPkgs.qemu_test;
  assemble = import ./assemble.nix { inherit pkgs qemu; };
  layers = import ./layers.nix {
    inherit
      pkgs
      guestInputs
      images
      assemble
      qemu
      ;
  };
  packages = import ./packages.nix {
    inherit pkgs;
    inherit (guestInputs) pick;
    inherit (layers) mkPackageLayer;
  };
  # What feature files (features/*.nix) build with. They get only these, not
  # layers.nix or guest-inputs.nix, so they stay self-contained.
  tmachineLib = {
    inherit (layers)
      mkLayer
      unit
      homeDirs
      testEnvFile
      gatewayOverrideFile
      podmanFixture
      containerFile
      mkInputsDisk
      mkPackageLayer
      ;
    # A pinned container image: { name, tag, digest, hash.{aarch64,x86_64} }.
    inherit (guestInputs) image;
  };
  tmachine = pkgs.callPackage ./. { };
  testRunnerUnwrapped = pkgs.callPackage ../runner { };

  # Every installer loads the sandbox workload image tests run python3 in.
  e2ePythonImage = "../../artifacts/images/openshell-e2e-python-dev.tar";
  k3sInputs = {
    openshell_cli_binary = "../../artifacts/binaries/${muslTarget}/openshell";
    openshell_e2e_python_image = e2ePythonImage;
    openshell_gateway_image = "../../artifacts/images/openshell-gateway-tmachine.tar";
    openshell_helm_chart = "../../artifacts/helm/openshell-0.0.0.tgz";
    openshell_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
    openshell_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
  };
  # An installer that deploys OpenShell on k3s with the Helm chart
  # (ansible/playbooks/openshell-k3s.yaml). Each `fixtures` entry names a
  # playbook, ansible/playbooks/k3s-<fixture>.yaml, that stages something the
  # gateway depends on first. `values` are Helm values files applied in order
  # after the base values, `tls` serves the gateway over mTLS, and `testEnv`
  # is published to tests. Each installer is one disk layer, so installers
  # share playbooks, not work.
  k3sInstaller =
    {
      name,
      fixtures ? [ ],
      values ? [ ],
      tls ? false,
      testEnv ? { },
      inputs ? { },
    }:
    {
      inherit name;
      playbooks = map (fixture: "ansible/playbooks/k3s-${fixture}.yaml") fixtures ++ [
        "ansible/playbooks/openshell-k3s.yaml"
      ];
      inputs =
        k3sInputs
        // inputs
        // pkgs.lib.optionalAttrs tls { openshell_k3s_tls = "true"; }
        // builtins.listToAttrs (
          pkgs.lib.imap0 (index: file: {
            name = "openshell_k3s_values_${pkgs.lib.fixedWidthNumber 2 index}";
            value = file;
          }) values
        )
        // pkgs.lib.mapAttrs' (name: pkgs.lib.nameValuePair "openshell_k3s_test_env_${name}") testEnv;
    };
  chartValues = file: "../../deploy/helm/openshell/ci/${file}";

  # Base environments: a distro machine, its file-level setup layers, and an
  # optional read-only ext4 inputs disk attached as /dev/vdb.
  # Core's own rows (tests/suites/ci-matrix.yaml) use only the k3s
  # environments. The Docker and Podman environments, and the feature and
  # userns environments built on them, are for ai-openshell/desktop, whose
  # driver suites run on them with the binaries installer. Keep them while
  # desktop does.
  bases = {
    # The stock distro and the boot layers only, with no runtime or other
    # packages: for testing that installing OpenShell's packages pulls in
    # their dependencies. The stock Fedora image ships Podman.
    ubuntu = {
      machine = "ubuntu";
      layers = layers.bootLayers.ubuntu;
    };
    fedora = {
      machine = "fedora";
      layers = layers.bootLayers.fedora;
    };
    ubuntu-docker-rootful = {
      machine = "ubuntu";
      driver = "docker";
      rootless = false;
      layers = layers.bootLayers.ubuntu ++ [
        packages.ubuntuDocker
        layers.baseDocker
      ];
    };
    ubuntu-k3s = {
      machine = "ubuntu";
      layers = [
        layers.bootCommon
        layers.bootUbuntu
        layers.baseK3s
      ];
      inputsDisk = layers.inputsDisks.k3s;
    };
    fedora-podman-rootful = {
      machine = "fedora";
      driver = "podman";
      rootless = false;
      layers = layers.bootLayers.fedora ++ [
        packages.fedora
        layers.basePodmanRootful
      ];
    };
    fedora-podman-rootless = {
      machine = "fedora";
      driver = "podman";
      rootless = true;
      layers = layers.bootLayers.fedora ++ [
        packages.fedora
        layers.basePodmanRootless
      ];
    };
  };
  dockerBases = [ "ubuntu-docker-rootful" ];
  podmanBases = [
    "fedora-podman-rootful"
    "fedora-podman-rootless"
  ];

  envOf =
    name: base: extra:
    assert pkgs.lib.assertMsg (
      !(extra ? inputsDisk && base ? inputsDisk)
    ) "environment ${name}: both base and feature specify inputsDisk";
    {
      inherit name;
      disk = environmentDisk {
        inherit name;
        image = images.${base.machine};
        layers = base.layers ++ (if extra ? layers then extra.layers base else [ ]);
        inputsDisk = extra.inputsDisk or base.inputsDisk or null;
      };
    }
    // pkgs.lib.optionalAttrs (extra ? install) {
      inherit (extra) install;
    };

  # An environment's boot files: its setup disk, assembled from the distro
  # base and its layers (assemble.nix), plus links to the kernel, initrd and
  # inputs disk. tmachine builds `tmachine-envs.<name>` when it starts the
  # environment, so a job fetches only this environment's base, layers and
  # inputs disk. The disk doesn't depend on tmachine itself, so tmachine
  # changes don't rebuild disks or invalidate install disks.
  environmentDisk =
    {
      name,
      image,
      layers,
      inputsDisk,
    }:
    assemble.mkDisk {
      name = "tmachine-env-${name}";
      layers = [ "${image}/rootfs.tar.zst" ] ++ layers;
      extraCommands = ''
        ln -s ${image}/vmlinuz "$out/vmlinuz"
        ln -s ${image}/initrd "$out/initrd"
        ${pkgs.lib.optionalString (inputsDisk != null) ''ln -s ${inputsDisk} "$out/inputs.ext4"''}
      '';
    };

  # Feature environments, <base>-<feature>, one per base the feature supports.
  # Each feature is a file, features/<feature>.nix, that returns the bases it
  # supports plus `layers = base: [...]` (and optional `inputsDisk`) or an
  # install-time playbook hook for commit-under-test binaries.
  featureFiles = pkgs.lib.filterAttrs (
    file: type: type == "regular" && pkgs.lib.hasSuffix ".nix" file
  ) (builtins.readDir ./features);
  features = pkgs.lib.mapAttrs' (
    file: _:
    pkgs.lib.nameValuePair (pkgs.lib.removeSuffix ".nix" file) (
      import (./features + "/${file}") {
        inherit
          pkgs
          dockerBases
          podmanBases
          muslTarget
          tmachineLib
          ;
      }
    )
  ) featureFiles;
  featureEnvironments = pkgs.lib.concatMap (
    feature:
    map (
      baseName: envOf "${baseName}-${feature}" bases.${baseName} features.${feature}
    ) features.${feature}.bases
  ) (builtins.attrNames features);

  # <podman base>-userns-{default,auto,keep-id,private} configure the Podman
  # gateway's user-namespace mode, for the Podman driver suite. Every installer
  # applies the mode through /etc/openshell-test/gateway-overrides.d. They
  # also configure an additional destination CA, whose delivery the Podman
  # driver suite in ai-openshell/desktop checks in each mode.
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
  podmanUsernsLayerFor =
    mode:
    let
      settings = podmanUsernsSettings.${mode};
    in
    layers.mkLayer {
      name = "feature-podman-userns-${mode}";
      spec = {
        files =
          pkgs.lib.optional (settings != null) (layers.gatewayOverrideFile "podman-userns" settings)
          ++ [
            (layers.testEnvFile "podman-userns" {
              OPENSHELL_TEST_PODMAN_USERNS = mode;
            })
          ];
      };
    };
  podmanUsernsEnvironments = pkgs.lib.concatMap (
    baseName:
    map (
      userns:
      envOf "${baseName}-userns-${userns}" bases.${baseName} {
        layers = base: [ (podmanUsernsLayerFor userns) ] ++ features.additional-ca.layers base;
      }
    ) (builtins.attrNames podmanUsernsSettings)
  ) podmanBases;

  environments =
    pkgs.lib.mapAttrsToList (name: base: envOf name base { }) bases
    ++ featureEnvironments
    ++ podmanUsernsEnvironments;

  config = (pkgs.formats.yaml { }).generate "tmachine-config.yaml" {
    # Only names and install hooks: each environment's files are built on
    # demand from `tmachine-envs.<name>`, not pulled in by the config.
    environments = map (env: removeAttrs env [ "disk" ]) environments;

    installers = [
      (k3sInstaller { name = "k3s"; })
      (k3sInstaller {
        name = "k3s-ha";
        fixtures = [ "postgres" ];
        values = [ "ansible/playbooks/files/k3s-values-ha.yaml" ];
        tls = true;
      })
      # A six-member shared supervisor pool behind the HA gateway. The shared
      # supervisor requires gateway TLS.
      (k3sInstaller {
        name = "k3s-shared-supervisor-ha";
        fixtures = [ "postgres" ];
        values = [
          "ansible/playbooks/files/k3s-values-ha.yaml"
          (chartValues "values-supervisor-ha.yaml")
          "ansible/playbooks/files/k3s-values-supervisor-spread.yaml"
        ];
        tls = true;
      })
      # A one-member shared supervisor pool that tests scale with Helm.
      (k3sInstaller {
        name = "k3s-shared-supervisor-scaling";
        values = [ (chartValues "values-supervisor-ha-scaling.yaml") ];
        tls = true;
      })
      # One shared supervisor per node. Its tests need two nodes or more.
      (k3sInstaller {
        name = "k3s-shared-supervisor-node";
        values = [ (chartValues "values-supervisor-node.yaml") ];
        tls = true;
      })
      # Warm pools, with dedicated and with shared supervisors.
      (k3sInstaller {
        name = "k3s-warm-pool";
        values = [ (chartValues "values-warm-pool.yaml") ];
        tls = true;
      })
      (k3sInstaller {
        name = "k3s-warm-pool-shared-supervisor";
        values = [
          (chartValues "values-supervisor.yaml")
          (chartValues "values-warm-pool.yaml")
        ];
        tls = true;
      })
      # SPIRE serving the SPIFFE Broker API to a gateway with two shared
      # supervisors, through a Service in front of every agent or, for
      # node-local, through the agent on the gateway's node.
      (k3sInstaller {
        name = "k3s-spire";
        fixtures = [ "spire" ];
        values = [ (chartValues "values-supervisor-spiffe.yaml") ];
        tls = true;
      })
      (k3sInstaller {
        name = "k3s-spire-node-local";
        fixtures = [
          "postgres"
          "spire"
        ];
        values = [
          (chartValues "values-supervisor-spiffe-node-local.yaml")
          "ansible/playbooks/files/k3s-values-spire-node-local.yaml"
        ];
        tls = true;
        inputs.spire_node_local = "true";
      })
      (k3sInstaller {
        name = "k3s-workspace-managed";
        fixtures = [ "regcred" ];
        values = [
          (chartValues "values-workspace-managed.yaml")
          (chartValues "values-credential-driver-kubernetes-secrets.yaml")
        ];
        # The supervisor reads the client certificate only with TLS on.
        tls = true;
        testEnv.OPENSHELL_TEST_KUBE_IMAGE_PULL_SECRET = "e2e-regcred";
      })
      (k3sInstaller {
        name = "k3s-workspace-operator";
        fixtures = [ "workspace-chart" ];
        values = [ (chartValues "values-workspace-operator.yaml") ];
        inputs.openshell_workspace_helm_chart = "../../artifacts/helm/openshell-workspace-0.0.0.tgz";
      })
      (k3sInstaller {
        name = "k3s-credentials-secrets";
        values = [ (chartValues "values-credential-driver-kubernetes-secrets.yaml") ];
        testEnv.OPENSHELL_TEST_CREDENTIAL_DRIVER = "kubernetes-secrets";
      })
      (k3sInstaller {
        name = "k3s-credentials-vault";
        fixtures = [ "openbao" ];
        values = [ (chartValues "values-credential-driver-vault.yaml") ];
        testEnv.OPENSHELL_TEST_CREDENTIAL_DRIVER = "vault";
      })
      {
        name = "none";
        playbooks = [ ];
        inputs = { };
      }
      {
        # Installs the gateway and CLI binaries and runs the gateway on the
        # environment's Docker or Podman engine. ai-openshell/desktop runs its
        # driver suites on this installer: it stages the openshell-driver-docker
        # and openshell-driver-podman binaries it builds at the driver inputs
        # below, and the installer puts the one for the environment's engine
        # where the gateway launches it. It fails if that driver is missing;
        # core builds neither, so core has no rows on this installer.
        name = "binaries";
        playbooks = [
          "ansible/playbooks/openshell.yaml"
          "ansible/playbooks/gateway.yaml"
        ];
        inputs = {
          openshell_cli_binary = "../../artifacts/binaries/${muslTarget}/openshell";
          openshell_gateway_binary = "../../artifacts/binaries/${gnuTarget}/openshell-gateway";
          openshell_driver_docker_binary = "../../artifacts/drivers/${gnuTarget}/openshell-driver-docker";
          openshell_driver_podman_binary = "../../artifacts/drivers/${gnuTarget}/openshell-driver-podman";
          openshell_e2e_python_image = e2ePythonImage;
          openshell_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
          openshell_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
        };
      }
    ];

    testsuites = [
      {
        name = "shell";
        playbooks = [ "ansible/playbooks/shell.yaml" ];
        inputs = { };
        interactive = true;
      }
      {
        # Passes once the machine is up: tmachine has already waited for
        # tmachine-ready.target. CI's boot smoke rows run it.
        name = "boot";
        playbooks = [ "ansible/playbooks/boot.yaml" ];
        inputs = { };
      }
    ];
  };

  # The wrappers resolve an environment name to its boot files: they build
  # `tmachine-envs.<environment>` from the checkout's flake (fetching only
  # that environment's pieces) and pass the directory to tmachine, which makes
  # no git or Nix calls itself.
  environmentDir = ''
    environment_dir() {
      nix build --no-link --print-out-paths "$root#tmachine-envs.$1"
    }
  '';

  # `nix run .#tmachine -- setup <environment>` builds and prints the
  # environment's directory; `install` and `test` boot it.
  runner = pkgs.writeShellApplication {
    name = "tmachine";
    runtimeInputs = [
      qemu
      pkgs.ansible
      pkgs.git
      pkgs.sshpass
    ];
    text = ''
      root=$(git rev-parse --show-toplevel)
      cd "$root/tests/tmachine"
      export ANSIBLE_CONFIG="$PWD/ansible/ansible.cfg"
      ${environmentDir}
      case "''${1:-}" in
      setup)
        environment_dir "''${2:?usage: tmachine setup <environment>}"
        exit
        ;;
      install | test)
        command=$1
        environment=''${2:?usage: tmachine $1 <environment> ...}
        shift 2
        dir=$(environment_dir "$environment")
        exec ${tmachine}/bin/tmachine --config ${config} "$command" --environment-dir "$dir" "$environment" "$@"
        ;;
      esac
      exec ${tmachine}/bin/tmachine --config ${config} "$@"
    '';
  };

  # Runs a test family in a tmachine environment with tests/runner
  # (`nix run .#openshell-test-runner -- run --environment ubuntu-k3s
  # --installer k3s --family conformance`). It cross-builds guest test bundles
  # and drives tmachine sessions, so it needs the toolchains and the VM tools.
  # The `prebuilt` variant leaves the toolchains (about 1 GiB) out, for runs
  # given `--bundle` or `--program`, which build nothing.
  mkTestRunner =
    { withToolchains }:
    pkgs.writeShellApplication {
      name = "openshell-test-runner";
      runtimeInputs = [
        qemu
        pkgs.ansible
        pkgs.cargo-nextest
        pkgs.coreutils
        pkgs.git
        pkgs.sshpass
      ]
      ++ pkgs.lib.optional withToolchains rustToolchain;
      runtimeEnv =
        pkgs.lib.optionalAttrs withToolchains (
          pkgs.lib.foldl' (env: toolchain: env // toolchain.env) { } (builtins.attrValues toolchains)
        )
        // {
          TMACHINE_CONFIG = "${config}";
        };
      text = ''
        root=$(git rev-parse --show-toplevel)
        export ANSIBLE_CONFIG="$root/tests/tmachine/ansible/ansible.cfg"
        ${environmentDir}
        # `run --environment <name>`: add the environment's directory unless
        # the caller gave one.
        if [ "''${1:-}" = run ]; then
          environment=
          has_dir=
          previous=
          for arg in "$@"; do
            case "$previous" in
            --environment) environment=$arg ;;
            esac
            case "$arg" in
            --environment=*) environment=''${arg#--environment=} ;;
            --environment-dir | --environment-dir=*) has_dir=1 ;;
            esac
            previous=$arg
          done
          if [ -z "$has_dir" ] && [ -n "$environment" ]; then
            set -- "$@" --environment-dir "$(environment_dir "$environment")"
          fi
        fi
        exec ${testRunnerUnwrapped}/bin/openshell-test-runner "$@"
      '';
    };
  testRunner = mkTestRunner { withToolchains = true; };
  testRunnerPrebuilt = mkTestRunner { withToolchains = false; };
in
{
  package = runner;
  unwrapped = tmachine;
  inherit
    config
    testRunner
    testRunnerPrebuilt
    testRunnerUnwrapped
    ;
  assembleCheck = assemble.check;
  environments = pkgs.lib.listToAttrs (
    map (env: pkgs.lib.nameValuePair env.name env.disk) environments
  );
}
