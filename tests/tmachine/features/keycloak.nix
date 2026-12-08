# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak, for the keycloak-provider-refresh suite.
{
  dockerBases,
  podmanBases,
  guestInputs,
  ...
}:
{
  bases = dockerBases ++ podmanBases;
  setup = {
    playbooks = [ "ansible/playbooks/keycloak.yaml" ];
    roles = [ "keycloak" ];
    inputs = {
      keycloak_realm_file = "${../../../scripts/keycloak-realm.json}";
      keycloak_image_archive = "${guestInputs.keycloakImage}";
    };
  };
}
