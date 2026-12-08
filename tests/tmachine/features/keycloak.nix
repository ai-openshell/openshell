# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak, for the keycloak-provider-refresh suite.
{
  dockerBases,
  podmanBases,
  nixInput,
  ...
}:
{
  bases = dockerBases ++ podmanBases;
  install = {
    playbooks = [ "ansible/playbooks/keycloak.yaml" ];
    inputs.keycloak_realm_file = "../../scripts/keycloak-realm.json";
    nix_inputs.keycloak_image_archive = nixInput "keycloak-image";
  };
}
