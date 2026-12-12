# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak plus a gateway that signs users in with it, for the oidc-auth
# suite. The gateway's systemd user unit runs mTLS, which no installer in core
# runs, so no core row uses this environment.
args@{
  dockerBases,
  tmachineLib,
  ...
}:
let
  keycloak = import ./keycloak.nix args;
  oidcLayer = tmachineLib.mkLayer {
    name = "feature-oidc";
    spec = {
      dirs = tmachineLib.homeDirs "home/tmachine/.config/systemd/user/openshell-gateway.service.d";
      files = [
        {
          path = "usr/local/libexec/openshell-test/operator-client-cert";
          src = "${../fixtures/operator-client-cert.sh}";
          mode = "0755";
        }
        {
          path = "home/tmachine/.config/systemd/user/openshell-gateway.service.d/oidc-operator.conf";
          content = "[Service]\nExecStartPre=/usr/local/libexec/openshell-test/operator-client-cert\n";
          uid = 1000;
          gid = 1000;
        }
        (tmachineLib.gatewayOverrideFile "oidc" ''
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
        (tmachineLib.testEnvFile "oidc" {
          OPENSHELL_TEST_KEYCLOAK_USER_USERNAME = "user@test";
          OPENSHELL_TEST_KEYCLOAK_USER_PASSWORD = "user";
          OPENSHELL_TEST_KEYCLOAK_USER_B_USERNAME = "user-b@test";
          OPENSHELL_TEST_KEYCLOAK_USER_B_PASSWORD = "user-b";
        })
      ];
    };
  };
in
{
  bases = dockerBases;
  layers = base: keycloak.layers base ++ [ oidcLayer ];
  inputsDisk = keycloak.inputsDisk;
}
