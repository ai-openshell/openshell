# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak plus a gateway that signs users in with it, for the oidc-auth
# suite. Needs the deb or rpm installer, whose gateway runs mTLS.
{
  dockerBases,
  layers,
  ...
}:
{
  bases = dockerBases;
  layers = [
    layers.featureKeycloak
    layers.featureOidc
  ];
  inputsDisk = layers.inputsDisks.keycloak;
}
