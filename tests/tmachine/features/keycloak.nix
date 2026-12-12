# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak, for the keycloak-provider-refresh suite.
{
  dockerBases,
  podmanBases,
  tmachineLib,
  ...
}:
let
  keycloakImage = tmachineLib.image {
    name = "quay.io/keycloak/keycloak";
    tag = "24.0";
    digest = "sha256:f8ade94c1d0ad2f2fa7734a455fee5392764f402c43ca35e9af6bf63a2541dc9";
    hash = {
      aarch64 = "sha256-Fmkj/HYrubOTvavja3zoUWx1qkNO/XPJhK6Rcy74b5Q=";
      x86_64 = "sha256-dUWtdXUREfz3Jf88TplNH8hvoxJ4eJbxjhcJ9yJhg/A=";
    };
  };
  inputsDisk = tmachineLib.mkInputsDisk {
    name = "keycloak";
    stageScript = ''
      cp "${keycloakImage}" staging/keycloak.tar
      chmod 0644 staging/keycloak.tar
    '';
  };

  image = "quay.io/keycloak/keycloak:24.0";
  realm = "/etc/openshell-test/keycloak/realm.json";
  # Succeeds once Keycloak has imported the realm.
  ready = "curl -fsS -o /dev/null --retry 120 --retry-delay 1 --retry-all-errors http://127.0.0.1:8180/realms/openshell/.well-known/openid-configuration";

  realmFile = {
    path = "etc/openshell-test/keycloak/realm.json";
    src = "${../../../scripts/keycloak-realm.json}";
  }
  // tmachineLib.containerFile;
  testEnv = tmachineLib.testEnvFile "keycloak" {
    OPENSHELL_TEST_KEYCLOAK_ISSUER = "http://127.0.0.1:8180/realms/openshell";
    OPENSHELL_TEST_KEYCLOAK_CLIENT_ID = "openshell-cli";
    OPENSHELL_TEST_KEYCLOAK_USERNAME = "admin@test";
    OPENSHELL_TEST_KEYCLOAK_PASSWORD = "admin";
  };

  podmanLayer =
    base:
    let
      fixture = tmachineLib.podmanFixture {
        inherit base image ready;
        name = "openshell-keycloak";
        archive = "keycloak.tar";
        container = ''
          PublishPort=127.0.0.1:8180:8080
          Environment=KEYCLOAK_ADMIN=admin KEYCLOAK_ADMIN_PASSWORD=admin
          Volume=${realm}:/opt/keycloak/data/import/realm.json:ro
          Exec=start-dev --import-realm
        '';
      };
    in
    tmachineLib.mkLayer {
      name = "feature-keycloak-podman-${if base.rootless then "rootless" else "rootful"}";
      distro = "fedora";
      spec = {
        inherit (fixture) dirs;
        files = fixture.files ++ [
          realmFile
          testEnv
        ];
      };
      inherit (fixture) units;
    };

  # Docker has no Quadlet: load the image and start the container once.
  dockerLayer = tmachineLib.mkLayer {
    name = "feature-keycloak-docker";
    spec.files = [
      realmFile
      testEnv
    ];
    units = [
      (tmachineLib.unit {
        name = "tmachine-keycloak.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=OpenShell test Keycloak fixture
          Requires=tmachine-inputs.service docker.service
          After=tmachine-inputs.service docker.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          TimeoutStartSec=300
          ExecStart=docker load -i /mnt/tmachine-inputs/keycloak.tar
          # The container persists from an earlier boot (the install step
          # boots once before the test session).
          ExecStart=-docker rm --force --volumes openshell-keycloak
          ExecStart=docker run --detach --name openshell-keycloak \
            --publish 127.0.0.1:8180:8080 \
            --env KEYCLOAK_ADMIN=admin --env KEYCLOAK_ADMIN_PASSWORD=admin \
            --volume ${realm}:/opt/keycloak/data/import/realm.json:ro \
            ${image} start-dev --import-realm
          ExecStart=${ready}
        '';
      })
    ];
  };
in
{
  bases = dockerBases ++ podmanBases;
  layers = base: [ (if base.driver == "docker" then dockerLayer else podmanLayer base) ];
  inherit inputsDisk;
}
