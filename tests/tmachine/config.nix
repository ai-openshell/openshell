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
  tmachine = pkgs.callPackage ./. {
    OVMF = firmwarePkgs.OVMF;
  };
  testRunnerUnwrapped = pkgs.callPackage ../runner {
    OVMF = firmwarePkgs.OVMF;
  };
  qemu = qemuPkgs.qemu.override { hostCpuOnly = true; };
  guestInputs = import ./guest-inputs.nix { inherit pkgs isAarch64; };
  setupInputs.cargo_nextest_archive = "${guestInputs.cargoNextestArchive}";
  k3sSetupInputs = {
    k3s_airgap_images = "${guestInputs.k3sAirgapImages}";
    helm_archive = "${guestInputs.helmArchive}";
    helm_archive_member = guestInputs.helmArchiveMember;
    k3s_binary = "${guestInputs.k3sBinary}";
    k3s_installer = "${guestInputs.k3sInstaller}";
  };
  # Pinned guest inputs realised on demand by install playbooks. Dropping
  # their string context keeps container images and RPM sets out of
  # tmachine-config.yaml's closure so jobs only fetch what they use.
  installInputs = {
    agent-sandbox-image = guestInputs.agentSandboxImage;
    agent-sandbox-manifest = guestInputs.agentSandboxManifest;
    fedora-spiffe-rpms = guestInputs.fedoraSpiffeRpms;
    keycloak-image = guestInputs.keycloakImage;
    otlp-image = guestInputs.otlpImage;
    postgres-image = guestInputs.postgresImage;
  };
  nixInput = attr: {
    inherit attr;
    path = builtins.unsafeDiscardStringContext installInputs.${attr}.outPath;
  };
  # A setup layer (see images.nix). Its source holds only its own playbooks,
  # its extra roles, and the shared setup files, so edits to installer roles or
  # other features don't rebuild it.
  mkSetupLayer =
    {
      name,
      backing,
      baseImage,
      playbooks,
      roles ? [ ],
      inputs,
    }:
    let
      src = pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions (
          [
            ./ansible/ansible.cfg
            ./ansible/inventory.ini
            ./ansible/playbooks/local-packages.yaml
            ./ansible/playbooks/test-env.yaml
            ./ansible/playbooks/trim.yaml
          ]
          ++ map (role: ./. + "/ansible/roles/${role}") roles
          ++ map (playbook: ./. + "/${playbook}") playbooks
        );
      };
    in
    images.mkLayer {
      name = "tmachine-setup-${name}.qcow2";
      inherit
        backing
        baseImage
        src
        inputs
        ;
      playbooks = playbooks ++ [ "ansible/playbooks/trim.yaml" ];
    };
  driverInput = base: pkgs.lib.optionalAttrs (base ? driver) { environment_driver = base.driver; };
  # Each base's layer, on its machine's image, rebased onto the immutable cloud image.
  baseLayers = pkgs.lib.mapAttrs (
    name: base:
    mkSetupLayer {
      inherit name;
      inherit (base) playbooks;
      roles = base.roles or [ ];
      backing = images.${base.machine};
      baseImage = images.cloudImages.${base.machine};
      inputs = setupInputs // (base.inputs or { }) // driverInput base;
    }
  ) bases;
  # The layer of an environment built on `backing` for `base`: `backing` with
  # `setup`'s playbooks run on it. With no playbooks it reuses `backing`.
  layerOn =
    base: backing: name: setup:
    if (setup.playbooks or [ ]) == [ ] then
      backing
    else
      mkSetupLayer {
        inherit name backing;
        baseImage = images.cloudImages.${bases.${base}.machine};
        inherit (setup) playbooks;
        roles = setup.roles or [ ];
        inputs = driverInput bases.${base} // (setup.inputs or { });
      };
  # An environment as tmachine reads it. Dropping the string context keeps the
  # setup layers (and their derivation closures) out of tmachine-config.yaml;
  # tmachine realises only the layer it boots.
  environment = name: layer: install: {
    inherit name install;
    layer = builtins.unsafeDiscardStringContext layer.outPath;
  };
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
  k3sNixInputs = {
    agent_sandbox_image = nixInput "agent-sandbox-image";
    agent_sandbox_manifest = nixInput "agent-sandbox-manifest";
  };
  fedoraPodman = podman: {
    machine = "fedora";
    driver = "podman";
    roles = pkgs.lib.optional (podman == "rootless") "tmachine_user_manager";
    inputs.test_tools_packages = "${guestInputs.fedoraGitRpms}";
    playbooks = [
      "ansible/playbooks/nextest.yaml"
      "ansible/playbooks/test-tools.yaml"
      "ansible/playbooks/selinux.yaml"
      "ansible/playbooks/podman-${podman}.yaml"
    ];
  };
  # Base environments, keyed by name: a machine and the playbooks that set up
  # its container engine (or k3s), with the inputs they read.
  bases = {
    ubuntu-docker-rootful = {
      machine = "ubuntu";
      driver = "docker";
      inputs.docker_debs = "${guestInputs.dockerDebs}";
      playbooks = [
        "ansible/playbooks/disable-unattended-upgrades.yaml"
        "ansible/playbooks/nextest.yaml"
        "ansible/playbooks/test-tools.yaml"
        "ansible/playbooks/docker.yaml"
      ];
    };
    ubuntu-k3s = {
      machine = "ubuntu";
      playbooks = [
        "ansible/playbooks/disable-unattended-upgrades.yaml"
        "ansible/playbooks/nextest.yaml"
        "ansible/playbooks/test-tools.yaml"
        "ansible/playbooks/k3s.yaml"
      ];
      inputs = k3sSetupInputs;
    };
    fedora-podman-rootful = fedoraPodman "rootful";
    fedora-podman-rootless = fedoraPodman "rootless";
  };
  dockerBases = [ "ubuntu-docker-rootful" ];
  podmanBases = [
    "fedora-podman-rootful"
    "fedora-podman-rootless"
  ];
  mergeStages = a: b: {
    playbooks = (a.playbooks or [ ]) ++ (b.playbooks or [ ]);
    inputs = (a.inputs or { }) // (b.inputs or { });
    nix_inputs = (a.nix_inputs or { }) // (b.nix_inputs or { });
  };
  withDriver =
    base: stage:
    if (stage.playbooks or [ ]) == [ ] then
      stage
    else
      stage
      // {
        inputs = driverInput bases.${base} // (stage.inputs or { });
      };
  # Feature environments, <base>-<feature>, one per base the feature supports.
  # Each feature is a file, features/<feature>.nix, that returns the bases it
  # supports, an optional parent feature (`after`), and its playbooks under:
  # - `install` (default): reuses the base's cached disk and runs before the
  #   installer in the same VM boot. Use relative repo paths in `inputs` and
  #   `nixInput "<attr>"` in `nix_inputs` (registered in `installInputs` above).
  # - `setup` (opt-in Cachix layer): builds offline as a Nix derivation rebased
  #   onto the cloud image. Declare extra Ansible roles in `setup.roles` and
  #   pass Nix store paths (`guestInputs.*` / `${...}`) in `setup.inputs`.
  featureFiles = pkgs.lib.filterAttrs (
    file: type: type == "regular" && pkgs.lib.hasSuffix ".nix" file
  ) (builtins.readDir ./features);
  features = pkgs.lib.mapAttrs' (
    file: _:
    pkgs.lib.nameValuePair (pkgs.lib.removeSuffix ".nix" file) (
      import (./features + "/${file}") {
        inherit
          dockerBases
          podmanBases
          muslTarget
          guestInputs
          nixInput
          ;
      }
    )
  ) featureFiles;
  featureLayers = builtins.listToAttrs (
    pkgs.lib.concatMap (
      feature:
      let
        def = features.${feature};
        hasSetup = (def.setup.playbooks or [ ]) != [ ];
      in
      map (
        base:
        let
          parentHasInstall = def ? after && (featureInstalls."${base}-${def.after}".playbooks or [ ]) != [ ];
          backing = if def ? after then featureLayers."${base}-${def.after}" else baseLayers.${base};
        in
        assert pkgs.lib.assertMsg (
          !(hasSetup && parentHasInstall)
        ) "feature `${feature}` cannot use `setup` after `${def.after}`, which runs in `install`";
        pkgs.lib.nameValuePair "${base}-${feature}" (
          layerOn base backing "${base}-${feature}" (def.setup or { })
        )
      ) def.bases
    ) (builtins.attrNames features)
  );
  featureInstalls = builtins.listToAttrs (
    pkgs.lib.concatMap (
      feature:
      let
        def = features.${feature};
      in
      map (
        base:
        let
          parent = if def ? after then featureInstalls."${base}-${def.after}" else { };
          own = withDriver base (def.install or { });
        in
        pkgs.lib.nameValuePair "${base}-${feature}" (mergeStages parent own)
      ) def.bases
    ) (builtins.attrNames features)
  );
  featureEnvironments = pkgs.lib.concatMap (
    feature:
    map (base: {
      name = "${base}-${feature}";
      layer = featureLayers."${base}-${feature}";
      install = featureInstalls."${base}-${feature}";
    }) features.${feature}.bases
  ) (builtins.attrNames features);
  # <podman base>-userns-{default,auto,keep-id,private} configure the Podman
  # gateway's user-namespace mode, for the Podman driver suite. Every installer
  # applies the mode through /etc/openshell-test/gateway-overrides.toml. They
  # also configure an additional destination CA, whose delivery the Podman
  # driver suite in ai-openshell/desktop checks in each mode.
  podmanUsernsEnvironments = pkgs.lib.concatMap (
    base:
    map (userns: {
      name = "${base}-userns-${userns}";
      layer = baseLayers.${base};
      install = {
        playbooks = [
          "ansible/playbooks/drivers/podman/userns.yaml"
          "ansible/playbooks/additional-ca.yaml"
        ];
        inputs.podman_userns_mode = userns;
      };
    }) podmanUsernsModes
  ) podmanBases;
  podmanUsernsModes = [
    "default"
    "auto"
    "keep-id"
    "private"
  ];
  environments =
    pkgs.lib.mapAttrsToList (name: _: {
      inherit name;
      layer = baseLayers.${name};
      install = { };
    }) bases
    ++ featureEnvironments
    ++ podmanUsernsEnvironments;
  installers = [
    {
      name = "k3s";
      playbooks = [ "ansible/playbooks/openshell-k3s.yaml" ];
      inputs = k3sInputs;
      nix_inputs = k3sNixInputs;
    }
    {
      name = "k3s-ha";
      playbooks = [ "ansible/playbooks/openshell-k3s-ha.yaml" ];
      inputs = k3sInputs // {
        openshell_postgres_fixture = "../../e2e/kubernetes/postgres-fixture.yaml";
      };
      nix_inputs = k3sNixInputs // {
        postgres_image = nixInput "postgres-image";
      };
    }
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
  config = (pkgs.formats.yaml { }).generate "tmachine-config.yaml" {
    environments = map (env: environment env.name env.layer env.install) environments;
    inherit installers;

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
  testRunner = pkgs.writeShellApplication {
    name = "openshell-test-runner";
    runtimeInputs = [
      qemu
      pkgs.cargo-nextest
      pkgs.coreutils
      pkgs.git
      rustToolchain
    ];
    runtimeEnv =
      pkgs.lib.foldl' (env: toolchain: env // toolchain.env) { } (builtins.attrValues toolchains)
      // {
        TMACHINE_CONFIG = "${config}";
      };
    text = ''
      exec ${testRunnerUnwrapped}/bin/openshell-test-runner "$@"
    '';
  };
  # Pinned guest input attribute names used by an (environment, installer) pair,
  # so CI can realise and push only the reusable inputs that row needs.
  rowInputs =
    envName: installerName:
    let
      env = pkgs.lib.findFirst (e: e.name == envName) null environments;
      inst = pkgs.lib.findFirst (i: i.name == installerName) null installers;
      nixInputs =
        (if env != null then (env.install.nix_inputs or { }) else { })
        // (if inst != null then (inst.nix_inputs or { }) else { });
    in
    pkgs.lib.unique (map (input: input.attr) (builtins.attrValues nixInputs));

  # Build a local install layer (feature + installer playbooks) on top of a
  # setup layer from a JSON spec written by tmachine. Stays in the local Nix
  # store (never pushed to Cachix); Nix tracks the runtime backing-file
  # reference from the install disk to its setup layer automatically.
  mkInstallLayer =
    specFile:
    let
      spec = builtins.fromJSON (builtins.readFile specFile);
      resolveInput =
        entry:
        if entry.kind == "storePath" then
          builtins.storePath entry.value
        else if entry.kind == "localPath" then
          let
            imported = builtins.path {
              path = entry.value;
              name = entry.name;
            };
          in
          if entry ? fileName then
            "${
              pkgs.linkFarm "${entry.name}-dir" [
                {
                  name = entry.fileName;
                  path = imported;
                }
              ]
            }/${entry.fileName}"
          else
            imported
        else
          entry.value;
      ansibleSrc = builtins.path {
        path = spec.ansibleSrc;
        name = "tmachine-install-ansible";
      };
      src = pkgs.runCommand "tmachine-install-src" { } ''
        mkdir "$out"
        ln -s ${ansibleSrc} "$out/ansible"
      '';
    in
    images.mkLayer {
      name = "tmachine-install-${spec.environment}-${spec.installer}.qcow2";
      backing = builtins.storePath spec.backing;
      specName = "tmachine-install-spec.json";
      inherit src;
      playbooks = spec.playbooks ++ [ "ansible/playbooks/trim.yaml" ];
      inputs = builtins.mapAttrs (_: resolveInput) spec.inputs;
    };
in
{
  package = runner;
  unwrapped = tmachine;
  inherit
    config
    testRunner
    installInputs
    rowInputs
    mkInstallLayer
    ;
  # Every environment's setup layer, by environment name, for CI to build
  # and push to the binary cache.
  layers = builtins.listToAttrs (map (env: pkgs.lib.nameValuePair env.name env.layer) environments);
}
