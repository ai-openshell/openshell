# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak, for the keycloak-provider-refresh suite.
{
  guestInputs,
  dockerBases,
  podmanBases,
  layers,
  ...
}:
let
  inputsDisk = layers.mkInputsDisk {
    name = "keycloak";
    stageScript = ''
      cp "${guestInputs.keycloakImage}" staging/keycloak.tar
      chmod 0644 staging/keycloak.tar
    '';
  };

  layerFor =
    base:
    let
      isDocker = base.driver == "docker";
      isRootless = base.rootless or false;
      variant =
        if isDocker then
          "docker"
        else if isRootless then
          "podman-rootless"
        else
          "podman-rootful";
      afterUnit =
        if isDocker then
          "docker.service"
        else if isRootless then
          "tmachine-ready-podman-rootless.service"
        else
          "podman.socket";
      stateDir =
        if isRootless then
          "/home/tmachine/.local/share/openshell-keycloak"
        else
          "/var/lib/openshell-keycloak";
      mountOpts = if isDocker then "ro" else "ro,z";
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
              ${base.driver} "$@"
            }
          '';
      stageRealm =
        if isRootless then
          ''
            runuser -u tmachine -- mkdir -p "${stateDir}"
            runuser -u tmachine -- cp /etc/openshell-test/keycloak/realm.json "${stateDir}/realm.json"
          ''
        else
          ''
            mkdir -p "${stateDir}"
            cp /etc/openshell-test/keycloak/realm.json "${stateDir}/realm.json"
          '';
    in
    layers.mkLayer {
      name = "feature-keycloak-${variant}";
      spec = {
        files = [
          {
            path = "etc/openshell-test/keycloak/realm.json";
            src = "${../../../scripts/keycloak-realm.json}";
          }
          {
            path = "usr/local/libexec/openshell-test/start-keycloak.sh";
            content = ''
              #!/bin/sh
              set -eu
              IMAGE="quay.io/keycloak/keycloak:24.0"
              NAME="openshell-keycloak"

              ${runRtDef}
              ${stageRealm}

              if ! run_rt image inspect "$IMAGE" >/dev/null 2>&1; then
                run_rt load -i /mnt/tmachine-inputs/keycloak.tar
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
                  --volume "${stateDir}/realm.json:/opt/keycloak/data/import/realm.json:${mountOpts}" \
                  "$IMAGE" \
                  start-dev \
                  --import-realm
              fi

              if ! /usr/local/libexec/openshell-test/wait-for http \
                http://127.0.0.1:8180/realms/openshell/.well-known/openid-configuration \
                --timeout 90 --interval 1; then
                run_rt logs --tail 30 "$NAME" || true
                exit 1
              fi
            '';
            mode = "0755";
          }
          (layers.testEnvFile "keycloak" {
            OPENSHELL_TEST_KEYCLOAK_ISSUER = "http://127.0.0.1:8180/realms/openshell";
            OPENSHELL_TEST_KEYCLOAK_CLIENT_ID = "openshell-cli";
            OPENSHELL_TEST_KEYCLOAK_USERNAME = "admin@test";
            OPENSHELL_TEST_KEYCLOAK_PASSWORD = "admin";
          })
        ];
      };
      units = [
        (layers.unit {
          name = "tmachine-keycloak.service";
          requiredBy = [ "tmachine-ready.target" ];
          text = ''
            [Unit]
            Description=Start OpenShell test Keycloak fixture
            After=tmachine-inputs.service ${afterUnit}
            Wants=tmachine-inputs.service ${afterUnit}
            Before=tmachine-ready.target

            [Service]
            Type=oneshot
            RemainAfterExit=yes
            KillMode=none
            TimeoutStartSec=180
            ExecStart=/usr/local/libexec/openshell-test/start-keycloak.sh
          '';
        })
      ];
    };
in
{
  bases = dockerBases ++ podmanBases;
  layers = base: [ (layerFor base) ];
  inherit inputsDisk;
}
