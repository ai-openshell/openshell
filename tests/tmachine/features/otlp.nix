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
      isRootless = base.rootless or false;
      variant = if isRootless then "podman-rootless" else "podman-rootful";
      afterUnit = if isRootless then "tmachine-ready-podman-rootless.service" else "podman.socket";
      runRtDef =
        if isRootless then
          ''
            run_rt() {
              runuser -u tmachine -- env \
                HOME=/home/tmachine \
                XDG_RUNTIME_DIR=/run/user/1000 \
                DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus \
                podman "$@"
            }
          ''
        else
          ''
            run_rt() {
              podman "$@"
            }
          '';
    in
    layers.mkLayer {
      name = "feature-otlp-${variant}";
      spec = {
        dirs = [
          {
            path = "var/lib/openshell-test/otlp";
            mode = "0777";
            uid = 1000;
            gid = 1000;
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
            uid = 1000;
            gid = 1000;
          }
          {
            path = "usr/local/libexec/openshell-test/start-otlp.sh";
            content = ''
              #!/bin/sh
              set -eu
              IMAGE="ghcr.io/open-telemetry/opentelemetry-collector-releases/opentelemetry-collector:0.166.0"
              NAME="openshell-otlp-collector"

              ${runRtDef}

              if ! run_rt image inspect "$IMAGE" >/dev/null 2>&1; then
                run_rt load -i /mnt/tmachine-inputs/otlp.tar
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

              exec /usr/local/libexec/openshell-test/wait-for tcp 127.0.0.1:4317 --timeout 60
            '';
            mode = "0755";
          }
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
      units = [
        (layers.unit {
          name = "tmachine-otlp.service";
          requiredBy = [ "tmachine-ready.target" ];
          text = ''
            [Unit]
            Description=Start OpenShell test OTLP collector
            After=tmachine-inputs.service ${afterUnit}
            Wants=tmachine-inputs.service ${afterUnit}
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            KillMode=none
            TimeoutStartSec=120
            ExecStart=/usr/local/libexec/openshell-test/start-otlp.sh
          '';
        })
      ];
    };
in
{
  bases = podmanBases;
  layers = base: [ (layerFor base) ];
  inherit inputsDisk;
}
