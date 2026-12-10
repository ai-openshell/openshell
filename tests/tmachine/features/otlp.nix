# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# An OTLP collector for the gateway and the agent trace relay, for the
# otlp-relay suite. Its endpoint names Podman's host alias.
{
  guestInputs,
  podmanBases,
  layers,
  ...
}:
let
  inputsDisk = layers.mkInputsDisk {
    name = "otlp";
    stageScript = ''
      cp "${guestInputs.otlpImage}" staging/otlp.tar
      chmod 0644 staging/otlp.tar
    '';
  };

  layerFor =
    base:
    let
      fixture = layers.podmanFixture {
        inherit base;
        name = "openshell-otlp-collector";
        image = "ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector:0.166.0";
        archive = "otlp.tar";
        container = ''
          PublishPort=4317:4317
          PublishPort=127.0.0.1:13133:13133
          Volume=/var/lib/openshell-test/otlp:/otlp
          Exec=--config /otlp/config.yaml
        '';
        # The health_check extension reports ready once the pipelines run.
        ready = "curl -fsS -o /dev/null --retry 60 --retry-delay 1 --retry-all-errors http://127.0.0.1:13133/";
      };
    in
    layers.mkLayer {
      name = "feature-otlp-podman-${if base.rootless then "rootless" else "rootful"}";
      distro = "fedora";
      spec = {
        dirs = fixture.dirs ++ [
          (
            {
              path = "var/lib/openshell-test/otlp";
              mode = "0777";
              uid = 1000;
              gid = 1000;
            }
            // layers.containerFile
          )
        ];
        files = fixture.files ++ [
          (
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
                extensions:
                  health_check:
                    endpoint: 0.0.0.0:13133
                service:
                  extensions: [health_check]
                  pipelines:
                    traces:
                      receivers: [otlp]
                      exporters: [file]
              '';
              uid = 1000;
              gid = 1000;
            }
            // layers.containerFile
          )
          (layers.gatewayOverrideFile "otlp" ''
            [openshell.gateway.otlp]
            endpoint = "http://host.containers.internal:4317"

            [openshell.gateway.otlp.agent]
            enabled = true
          '')
          (layers.testEnvFile "otlp" {
            OPENSHELL_TEST_OTLP_LOG = "/var/lib/openshell-test/otlp/traces.jsonl";
            OPENSHELL_TEST_OTLP_ENDPOINT = "http://host.containers.internal:4317";
          })
        ];
      };
      inherit (fixture) units;
    };
in
{
  bases = podmanBases;
  layers = base: [ (layerFor base) ];
  inherit inputsDisk;
}
