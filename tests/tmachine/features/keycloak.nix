# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Keycloak, for the keycloak-provider-refresh suite.
{
  dockerBases,
  podmanBases,
  layers,
  ...
}:
{
  bases = dockerBases ++ podmanBases;
  layers = [ layers.featureKeycloak ];
  inputsDisk = layers.inputsDisks.keycloak;
}
