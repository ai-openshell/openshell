# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  layers,
  assemble,
  library,
  bases,
  environments,
  resolve,
  features,
}:
{
  flake-parts,
  system,
  tmachineModule,
  toolchains,
}:
let
  consumerFile = {
    name = "consumer-file";
    files = [
      {
        path = "etc/consumer";
        content = "ok\n";
      }
    ];
  };
in
{
  # Checks of the layer model (flake check tmachine-layers):
  # features run where they say and throw elsewhere, and an environment
  # composed only through the exported library evaluates.
  tmachine-layers =
    let
      lib = pkgs.lib;
      workloads = import ../workload/images.nix { inherit lib; };
      checkWorkload =
        image: file:
        let
          source = builtins.readFile file;
        in
        lib.assertMsg (
          lib.hasInfix ''"${image.override}"'' source
          && lib.hasInfix ''"${image.remotePrefix}-latest"'' source
        ) "${toString file} must use ${image.override} and ${image.remotePrefix}-latest";
      private = layers.mkLayer {
        name = "private";
        dirs = [
          {
            path = "opt/private";
            mode = "0700";
          }
          { path = "opt/override"; }
        ];
      };
      child = layers.mkLayer {
        name = "child";
        dirs = [
          (
            {
              path = "opt/override";
              mode = "0710";
            }
            // layers.containerFile
          )
        ];
        files = [
          {
            path = "opt/private/added";
            content = "ok";
          }
        ];
      };
      targets = {
        docker = {
          runtime = "docker";
          rootless = false;
        };
        podman = {
          runtime = "podman";
          rootless = true;
        };
        k3s = {
          runtime = "k3s";
          rootless = false;
        };
        none = {
          runtime = null;
          rootless = false;
        };
      };
      # Applies a feature (or a list of them) and forces its layers.
      applies =
        feature: target:
        (builtins.tryEval (
          builtins.deepSeq (map (f: map (d: d.drvPath) (layers.applyFeature f target).layers) (
            lib.flatten [ feature ]
          )) true
        )).success;
      expect =
        feature: runtime: supported:
        lib.assertMsg (
          applies feature targets.${runtime} == supported
        ) "tmachine-layers: expected ${runtime} ${if supported then "to run" else "to reject"} the layer";
      # Distinct hooks and images must come from exactly one implementation.
      split = {
        name = "split";
        docker.install.vars.mode = "local";
        k3s.images = [
          {
            path = "cluster";
            src = ./checks.nix;
          }
        ];
      };
      local = layers.applyFeature split targets.docker;
      cluster = layers.applyFeature split targets.k3s;
      featureImages =
        feature: lib.concatMap (f: (layers.applyFeature f targets.k3s).images) (lib.flatten [ feature ]);
      select =
        additions:
        resolve {
          environment = "ubuntu-k3s";
          inherit additions;
        };
      invalid = additions: !(builtins.tryEval (select additions).disk.drvPath).success;
      preset =
        defaults: additions:
        library.mkResolver
          {
            inherit bases features;
            environments.identity = {
              base = "ubuntu-k3s";
              features = defaults;
            };
          }
          {
            environment = "identity";
            inherit additions;
          };
      # Composition only: both deployments consume the same explicit fixture.
      sharedPostgres = preset [ "postgres" ] [ "ha" "session-migration" ];
      deployment = env: env.deployments.openshell-k3s;
      values =
        additions:
        lib.mapAttrsToList (_: path: builtins.baseNameOf path) (
          lib.filterAttrs (key: _: lib.hasPrefix "openshell_k3s_values_" key)
            (deployment (select additions)).inputs
        );
      pushedListener = select [
        "app-listener-tls"
        "app-listener"
        "listener-pool"
        "config-push"
      ];
      hookOnly =
        value:
        preset
          [
            {
              name = "fixture";
              install.vars.fixture = value;
            }
          ]
          [ ];
      # The library alone, as another repository uses it.
      consumer = library.mkEnvironment {
        name = "consumer";
        base = bases.ubuntu-docker-rootful;
        features = [
          features.keycloak
          consumerFile
        ];
      };
      withHooks =
        install: extra:
        library.mkEnvironment {
          name = "hook-test";
          base = bases.ubuntu;
          inherit install;
          features = [
            {
              name = "hook";
              install = extra;
            }
          ];
        };
      hooksAgree =
        field: value:
        (builtins.tryEval (withHooks { ${field}.key = "first"; } { ${field}.key = value; })).success;
      fixture = "${./checks.nix}";
      plain = builtins.unsafeDiscardStringContext fixture;
      sharesFixture =
        first: second:
        let
          shared = withHooks { inputs.file = first; } { inputs.file = second; };
          file = shared.install.inputs.file;
        in
        file == fixture && builtins.getContext file == builtins.getContext fixture;
      words =
        rootless:
        builtins.head
          (layers.applyFeature
            {
              name = "words";
              podman.container = {
                name = "words";
                image.ref = "example";
                args = [
                  "first word"
                  ""
                  "last"
                ];
                ready = "true";
              };
            }
            {
              runtime = "podman";
              inherit rootless;
            }
          ).layers;
      workloadEnv =
        base: args:
        library.mkEnvironment (
          {
            name = "workloads";
            inherit base;
          }
          // args
        );
      mcp = workloadEnv bases.ubuntu-k3s { features = [ features.mcp-conformance ]; };
      fixtureImages = split.k3s.images;
      mixed = workloadEnv bases.ubuntu-k3s {
        images = fixtureImages ++ [ (library.workload "e2e-mcp-conformance") ];
      };
      both = workloadEnv bases.fedora-podman-rootless {
        images = [ (library.workload "e2e-mcp-conformance") ];
        features = [ features.mcp-conformance ];
      };
      k3sConsumer = library.mkEnvironment {
        name = "k3s-consumer";
        base = bases.ubuntu-k3s;
        features = [
          features.otlp
          features.keycloak
          features.oidc
        ];
      };
      k3sConflict = library.mkEnvironment {
        name = "k3s-conflict";
        base = bases.ubuntu-k3s;
        features = [
          features.keycloak
          features.additional-ca
        ];
      };
      duplicateImage =
        path: zstd:
        library.mkEnvironment {
          name = "duplicate-image";
          base = bases.ubuntu // {
            images = [
              {
                path = "fixture";
                src = ./checks.nix;
              }
              {
                inherit path zstd;
                src = ./checks.nix;
              }
            ];
          };
        };
    in
    # Evaluate even the environments outside the CI matrix without building them.
    assert builtins.deepSeq (map (env: env.drvPath) (builtins.attrValues environments)) true;
    assert (builtins.tryEval (duplicateImage "fixture" false).disk.drvPath).success;
    assert !(builtins.tryEval (duplicateImage "fixture" true).disk.drvPath).success;
    assert lib.all (path: !(builtins.tryEval (duplicateImage path false).disk.drvPath).success) [
      "./fixture"
      "/fixture"
      "a/../fixture"
      "a//fixture"
      "fixture/"
    ];
    assert !(builtins.tryEval (withHooks { } { playbook = [ ]; })).success;
    assert sharesFixture ./checks.nix fixture;
    assert sharesFixture plain ./checks.nix;
    assert sharesFixture ./checks.nix plain;
    assert expect (
      consumerFile
      // {
        files = [
          {
            path = "etc/test";
            contents = "oops";
          }
        ];
      }
    ) "none" false;
    assert local.install.vars.mode == "local" && local.images == [ ];
    assert cluster.install == null && cluster.images == split.k3s.images;
    assert checkWorkload workloads.e2e-python ../testkit/testkit/src/image.rs;
    assert checkWorkload workloads.e2e-mcp-conformance
      ../suites/features/mcp-conformance/tests/mcp_conformance.rs;
    assert checkWorkload workloads.e2e-litellm ../suites/features/workloads/tests/litellm.rs;
    assert checkWorkload workloads.e2e-make ../suites/features/workloads/tests/make.rs;
    assert
      consumer.images.inputs.openshell_workload_e2e_python == "images/openshell-e2e-python-dev.tar";
    assert
      consumer.images.vars.openshell_test_env_OPENSHELL_TEST_PYTHON_IMAGE == "openshell/e2e-python:dev";
    assert mcp.images.inputs ? openshell_workload_e2e_python;
    assert mcp.install.inputs ? mcp_conformance_runner;
    assert
      mixed.disk.drvPath == (workloadEnv bases.ubuntu-k3s { images = fixtureImages; }).disk.drvPath;
    assert mixed.images == mcp.images;
    assert
      mcp.images.inputs.openshell_workload_e2e_mcp_conformance
      == "images/openshell-e2e-mcp-conformance-dev.tar";
    assert both.images.inputs ? openshell_workload_e2e_python;
    assert both.images.inputs ? openshell_workload_e2e_mcp_conformance;
    assert
      both.images.vars.openshell_test_env_OPENSHELL_TEST_MCP_CONFORMANCE_IMAGE
      == "openshell/e2e-mcp-conformance:dev";
    assert !((workloadEnv bases.ubuntu { }) ? images);
    assert (workloadEnv bases.ubuntu-k3s { features = [ split ]; }).images == consumer.images;
    assert
      !(builtins.tryEval (workloadEnv bases.ubuntu-k3s { images = [ (library.workload "unknown") ]; }))
      .success;
    assert hooksAgree "inputs" "first";
    assert !(hooksAgree "inputs" "other");
    assert !(hooksAgree "vars" "other");
    assert expect split "none" false;
    assert expect (split // { files = [ ]; }) "docker" false;
    assert expect (split // { podman.fiels = [ ]; }) "docker" false;
    assert expect (consumerFile // { runtimes = [ "docker" ]; }) "docker" false;
    assert expect (consumerFile // { driverSettings = { }; }) "docker" false;
    assert expect {
      name = "wrong-engine";
      k3s.container = { };
    } "k3s" false;
    assert expect features.keycloak "docker" true;
    assert expect features.keycloak "podman" true;
    assert expect features.keycloak "k3s" true;
    assert expect features.otlp "podman" true;
    assert expect features.otlp "docker" false;
    assert expect features.otlp "k3s" true;
    assert expect features.ipv6 "k3s" true;
    assert expect features.ipv6 "podman" false;
    # A universal feature runs on a plain base.
    assert expect consumerFile "none" true;
    assert expect features.additional-ca "none" false;
    assert expect features.additional-ca "k3s" true;
    assert expect features.oidc "docker" true;
    assert expect features.oidc "podman" false;
    assert expect features.oidc "k3s" true;
    assert expect {
      name = "my_driver";
      docker.driverSettings = { };
    } "docker" false;
    assert expect {
      name = "typo";
      contianer = { };
    } "docker" false;
    # k3s implementations: cluster fields are checked, and only k3s takes
    # them; a chart with a setup script evaluates.
    assert expect {
      name = "typo";
      k3s.manfests = [ ];
    } "k3s" false;
    assert expect {
      name = "wrong-runtime";
      docker.manifests = [ ];
    } "docker" false;
    assert expect {
      name = "both";
      k3s = {
        namespace = "x";
        manifests = [ (pkgs.writeText "m.yaml" "") ];
        helmChart.src = pkgs.writeText "c.tgz" "";
      };
    } "k3s" false;
    assert expect {
      name = "no-namespace";
      k3s.ready = [ "deployment/x" ];
    } "k3s" false;
    assert expect {
      name = "chart";
      k3s = {
        namespace = "x";
        helmChart = {
          src = pkgs.writeText "c.tgz" "";
          values.replicas = 1;
        };
        ready = [ "deployment/x" ];
        setup = pkgs.writeText "setup.sh" "";
        helmValues.gatewayConfig."openshell.gateway.otlp".endpoint = "http://x";
      };
    } "k3s" true;
    # k3s imports a k3s implementation's images.
    assert lib.assertMsg (
      map (image: image.path) (layers.applyFeature features.otlp targets.k3s).images == [
        "k3s-airgap-images/${(builtins.head features.otlp.k3s.airgapImages).name}.zst"
      ]
    ) "tmachine-layers: otlp's image isn't staged for k3s";
    assert lib.all
      (
        feature:
        let
          images = featureImages feature;
        in
        lib.assertMsg (
          images != [ ] && lib.intersectLists images bases.ubuntu-k3s.images == [ ]
        ) "tmachine-layers: fixture images must be separate from the k3s base"
      )
      [
        features.postgres
        features.envoy
        features.spire
        features.openbao
        features.autoscaling
      ];
    # Distinct requests can share the same disk and hooks.
    assert
      let
        named = preset [ "spire" ] [ "additional-ca" ];
        explicit = select [
          "spire"
          "additional-ca"
        ];
      in
      named.name == "identity"
      && explicit.name == "ubuntu-k3s"
      && removeAttrs named [ "name" ] == removeAttrs explicit [ "name" ];
    assert
      (preset [ features.spire ] [ "additional-ca" ]).disk.drvPath == (select [
        "spire"
        "additional-ca"
      ]).disk.drvPath;
    assert (preset [ features.envoy ] [ ]).disk.drvPath == (select [ "envoy" ]).disk.drvPath;
    # The caller selects independent fixtures. Each one contributes media.
    assert builtins.all
      (
        pair:
        (select pair).disk.drvPath != (select [ (builtins.head pair) ]).disk.drvPath
        && (select pair).disk.drvPath != (select [ (lib.last pair) ]).disk.drvPath
      )
      [
        [
          "envoy"
          "app-listener-tls"
        ]
        [
          "autoscaling"
          "postgres"
        ]
        [
          "spire-node-local"
          "postgres"
        ]
        [
          "keycloak"
          "oidc"
        ]
      ];
    assert (select [ "spire" ]).disk.drvPath != (select [ "spire-node-local" ]).disk.drvPath;
    assert (hookOnly "a").disk.drvPath == (hookOnly "b").disk.drvPath;
    assert (hookOnly "a").install != (hookOnly "b").install;
    assert invalid [
      "keycloak"
      "keycloak"
    ];
    assert invalid [
      "spire"
      "spire-node-local"
    ];
    assert (select [ "workloads" ]).disk.drvPath == (select [ ]).disk.drvPath;
    assert (select [ "ha" ]).disk.drvPath == (select [ ]).disk.drvPath;
    assert (deployment (select [ "ha" ])).vars.openshell_k3s_tls == "true";
    assert sharedPostgres.disk.drvPath == (select [ "postgres" ]).disk.drvPath;
    assert lib.hasSuffix "k3s-values-ha.yaml"
      (deployment sharedPostgres).inputs.openshell_k3s_values_00;
    assert lib.hasSuffix "k3s-values-session-migration.yaml"
      (deployment sharedPostgres).inputs.openshell_k3s_values_03;
    assert
      (deployment pushedListener).vars.openshell_test_env_OPENSHELL_TEST_APP_LISTENER_TOPOLOGY
      == "shared";
    assert lib.hasSuffix "k3s-values-config-push.yaml"
      (deployment pushedListener).inputs.openshell_k3s_values_02;
    assert values [ "agent-sandbox-v1" ] == [ "k3s-values-sandbox-node-selector.yaml" ];
    assert values [ "middleware-http-hooks" ] == [ ];
    assert
      values [
        "autoscaling"
        "postgres"
        "config-push"
      ] == [
        "values-keda.yaml"
        "values-keda-e2e.yaml"
        "k3s-values-config-push.yaml"
      ];
    assert
      values [
        "envoy"
        "app-listener-tls"
        "config-push"
        "service-router-envoy"
      ] == [
        "k3s-values-app-listener.yaml"
        "k3s-values-config-push.yaml"
        "k3s-values-service-router-envoy.yaml"
      ];
    assert (select [ "workloads" ]).images != (select [ ]).images;
    assert (select [ "workloads" ]).images.inputs ? openshell_workload_e2e_make;
    assert (select [ "mcp-conformance" ]).install.inputs ? mcp_conformance_runner;
    assert expect features.corporate-proxy "docker" true;
    assert expect features.corporate-proxy "podman" true;
    # Two features setting the same chart value fail instead of one silently
    # winning: keycloak and additional-ca each set the gateway's trust.
    assert lib.assertMsg (
      !(builtins.tryEval k3sConflict.disk.drvPath).success
    ) "tmachine-layers: keycloak and additional-ca on k3s should conflict";
    pkgs.runCommand "tmachine-layers-check"
      {
        nativeBuildInputs = [
          pkgs.libarchive
          pkgs.gnutar
          pkgs.python3
        ];
      }
      ''
        echo etc > dirs
        ${assemble.archive "dirs" [
          private
          child
          (words false)
          (words true)
        ]}
        mkdir -m 0711 etc
        tar -xpf layers.tar
        for unit in etc/containers/systemd/words.container home/tmachine/.config/containers/systemd/words.container; do
          grep -Fx 'Exec="first word" ''${TMACHINE_EMPTY_ARG} "last"' "$unit"
          grep -Fx 'Environment=TMACHINE_EMPTY_ARG=' "$unit"
        done
        test "$(stat -c %a etc)" = 711
        test "$(stat -c %a opt)" = 755
        test "$(cat opt/private/added)" = ok
        test "$(stat -c %a opt/private)" = 700
        test "$(stat -c %a opt/override)" = 710
        rules=etc/tmpfiles.d/90-tmachine-layers.conf
        grep -q '^z /opt ' "$rules"
        if grep -q '^z /opt/override ' "$rules"; then exit 1; fi
        echo "consumer environment: ${builtins.unsafeDiscardStringContext consumer.disk.drvPath}" > "$out"
        echo "k3s consumer environment: ${builtins.unsafeDiscardStringContext k3sConsumer.disk.drvPath}" >> "$out"
      '';

  # Evaluates a flake-parts consumer of flakeModules.tmachine: core's
  # base and features by name, its own feature, and the outputs the
  # module sets.
  tmachine-flake-module =
    let
      guest = toolchains."${pkgs.stdenv.hostPlatform.parsed.cpu.name}-musl";
      consumerWith =
        environments:
        flake-parts.lib.mkFlake { inputs.self = { }; } {
          systems = [ system ];
          imports = [ tmachineModule ];
          perSystem.tmachine = {
            inherit environments;
            features.consumer-file = consumerFile;
            installers = [ "binaries" ];
            runner.runtimeEnv = guest.env;
          };
        };
      consumer = consumerWith {
        ubuntu-docker-rootful = {
          base = "ubuntu-docker-rootful";
          features = [ "additional-ca" ];
        };
        docker = {
          base = "ubuntu-docker-rootful";
          features = [
            "additional-ca"
            consumerFile
          ];
        };
        podman = {
          base = "fedora-podman-rootless";
          features = [ "otlp" ];
          images = [ (library.workload "e2e-mcp-conformance") ];
        };
      };
      envs = consumer.legacyPackages.${system}.tmachine-envs;
      withCa = library.mkEnvironment {
        name = "with-ca";
        base = bases.ubuntu-docker-rootful;
        features = [ features.additional-ca ];
      };
      # A feature on a runtime it doesn't run on fails evaluation.
      rejected =
        (builtins.tryEval
          (consumerWith {
            wrong = {
              base = "ubuntu-docker-rootful";
              features = [ "otlp" ];
            };
          }).legacyPackages.${system}.tmachine-envs.wrong.drvPath
        ).success;
    in
    assert pkgs.lib.assertMsg (!rejected) "tmachine-flake-module: otlp on Docker should fail";
    assert envs.ubuntu-docker-rootful.drvPath == withCa.disk.drvPath;
    assert
      (consumer.legacyPackages.${system}.tmachine-select {
        environment = "ubuntu-docker-rootful";
        additions = [ "consumer-file" ];
      }).disk.drvPath == envs.docker.drvPath;
    pkgs.writeText "tmachine-flake-module-check" ''
      docker: ${builtins.unsafeDiscardStringContext envs.docker.drvPath}
      podman: ${builtins.unsafeDiscardStringContext envs.podman.drvPath}
      tmachine: ${builtins.unsafeDiscardStringContext consumer.packages.${system}.tmachine.drvPath}
      runner: ${
        builtins.unsafeDiscardStringContext consumer.packages.${system}.openshell-test-runner.drvPath
      }
      matrix: ${
        builtins.unsafeDiscardStringContext consumer.packages.${system}.openshell-test-matrix.drvPath
      }
    '';
}
