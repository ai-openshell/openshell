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
  layers = import ./layers.nix {
    inherit pkgs guestInputs images;
  };
  tmachine = pkgs.callPackage ./. { };
  testRunnerUnwrapped = pkgs.callPackage ../runner { };
  qemu = qemuPkgs.qemu.override { hostCpuOnly = true; };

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
  bases = {
    ubuntu-docker-rootful = {
      machine = "ubuntu";
      driver = "docker";
      rootless = false;
      layers = [
        layers.bootCommon
        layers.bootUbuntu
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
      layers = [
        layers.bootCommon
        layers.bootFedora
        layers.basePodmanRootful
      ];
    };
    fedora-podman-rootless = {
      machine = "fedora";
      driver = "podman";
      rootless = true;
      layers = [
        layers.bootCommon
        layers.bootFedora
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
  # base and its layers, plus the kernel, initrd and inputs disk. tmachine
  # builds `tmachine-envs.<name>` when it starts the environment, so a job
  # fetches only this environment's base, layers and inputs disk. The disk is
  # stored as qcow2, which holds only the used blocks of the sparse ext4 image
  # (Nix reads every byte of an output to hash and scan it). It is quick to
  # assemble, so it is never substituted or pushed (see the setup-nix
  # action's push filter).
  environmentDisk =
    {
      name,
      image,
      layers,
      inputsDisk,
    }:
    pkgs.runCommand "tmachine-env-${name}"
      {
        preferLocalBuild = true;
        allowSubstitutes = false;
        nativeBuildInputs = [
          tmachine
          qemu
          pkgs.e2fsprogs
          pkgs.libarchive
        ];
      }
      ''
        mkdir "$out"
        tmachine assemble --output rootfs.ext4 ${image}/rootfs.tar.zst ${pkgs.lib.escapeShellArgs layers}
        qemu-img convert -O qcow2 rootfs.ext4 "$out/rootfs.qcow2"
        ln -s ${image}/vmlinuz "$out/vmlinuz"
        ln -s ${image}/initrd "$out/initrd"
        ${pkgs.lib.optionalString (inputsDisk != null) ''ln -s ${inputsDisk} "$out/inputs.ext4"''}
      '';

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
          guestInputs
          dockerBases
          podmanBases
          muslTarget
          layers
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
        name = "binaries";
        playbooks = [
          "ansible/playbooks/openshell.yaml"
          "ansible/playbooks/gateway.yaml"
        ];
        inputs = {
          openshell_cli_binary = "../../artifacts/binaries/${muslTarget}/openshell";
          openshell_gateway_binary = "../../artifacts/binaries/${gnuTarget}/openshell-gateway";
          openshell_e2e_python_image = e2ePythonImage;
          openshell_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
          openshell_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
        };
      }
      {
        name = "deb";
        playbooks = [
          "ansible/playbooks/openshell-deb.yaml"
        ];
        inputs = {
          openshell_deb = "../../artifacts/packages/openshell.deb";
          openshell_e2e_python_image = e2ePythonImage;
          openshell_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
          openshell_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
        };
      }
      {
        # The deb installer, with the Docker compute driver run as an external service,
        # built from the same revision as the gateway.
        name = "deb-external-docker-driver";
        playbooks = [
          "ansible/playbooks/openshell-deb.yaml"
        ];
        inputs = {
          openshell_deb = "../../artifacts/packages/openshell.deb";
          openshell_e2e_python_image = e2ePythonImage;
          openshell_external_driver_binary = "../../artifacts/external-drivers/${gnuTarget}/openshell-driver-docker";
          openshell_external_driver_name = "external";
          openshell_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
          openshell_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
        };
      }
      {
        # Installs the latest published release, as the baseline of an upgrade
        # test, and stages the candidate under /var/lib/openshell-qualification
        # for the `upgrade` disruption to install.
        name = "deb-upgrade-source";
        playbooks = [ "ansible/playbooks/openshell-deb-upgrade-source.yaml" ];
        inputs = {
          openshell_deb = "../../artifacts/upgrade/deb/source/openshell.deb";
          openshell_supervisor_image = "../../artifacts/upgrade/source-images/openshell-supervisor-tmachine.tar";
          openshell_sandbox_image = "../../artifacts/upgrade/source-images/openshell-sandbox-tmachine.tar";
          openshell_e2e_python_image = e2ePythonImage;
          openshell_candidate_deb = "../../artifacts/packages/openshell.deb";
          openshell_candidate_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
          openshell_candidate_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
        };
      }
      {
        # The deb-upgrade-source installer for the rpm packages.
        name = "rpm-upgrade-source";
        playbooks = [ "ansible/playbooks/openshell-rpm-upgrade-source.yaml" ];
        inputs = {
          openshell_rpm = "../../artifacts/upgrade/rpm/source/openshell.rpm";
          openshell_gateway_rpm = "../../artifacts/upgrade/rpm/source/openshell-gateway.rpm";
          openshell_supervisor_image = "../../artifacts/upgrade/source-images/openshell-supervisor-tmachine.tar";
          openshell_sandbox_image = "../../artifacts/upgrade/source-images/openshell-sandbox-tmachine.tar";
          openshell_e2e_python_image = e2ePythonImage;
          openshell_candidate_rpm = "../../artifacts/packages/rpm/openshell.rpm";
          openshell_candidate_gateway_rpm = "../../artifacts/packages/rpm/openshell-gateway.rpm";
          openshell_candidate_supervisor_image = "../../artifacts/images/openshell-supervisor-tmachine.tar";
          openshell_candidate_sandbox_image = "../../artifacts/images/openshell-sandbox-tmachine.tar";
        };
      }
      {
        name = "rpm";
        playbooks = [ "ansible/playbooks/openshell-rpm.yaml" ];
        inputs = {
          openshell_rpm = "../../artifacts/packages/rpm/openshell.rpm";
          openshell_gateway_rpm = "../../artifacts/packages/rpm/openshell-gateway.rpm";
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
        name = "e2e-podman";
        playbooks = [ "ansible/playbooks/drivers/podman/e2e.yaml" ];
        inputs = {
          openshell_podman_e2e_test_bundle = "../../artifacts/test-archives/${muslTarget}/openshell-podman-e2e-tests.tar";
          openshell_podman_e2e_workload_image = e2ePythonImage;
        };
      }
    ];
  };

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
      exec ${tmachine}/bin/tmachine --config ${config} "$@"
    '';
  };

  # Runs a test family in a tmachine environment with tests/runner
  # (`nix run .#openshell-test-runner -- run --environment ubuntu-docker-rootful
  # --installer deb --family conformance`). It cross-builds guest test bundles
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
  environments = pkgs.lib.listToAttrs (
    map (env: pkgs.lib.nameValuePair env.name env.disk) environments
  );
}
