# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Hardware-free CDI fixtures, for the cdi suite.
{
  dockerBases,
  podmanBases,
  layers,
  ...
}:
{
  bases = dockerBases ++ podmanBases;
  layersFor = base: [ (layers.featureCdiFor base.driver) ];
}
