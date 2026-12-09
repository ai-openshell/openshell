# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# A TLS-intercepting corporate proxy with Basic auth that the gateway's
# driver sends sandbox egress through, for the corporate-proxy suite.
{
  dockerBases,
  podmanBases,
  layers,
  ...
}:
{
  bases = dockerBases ++ podmanBases;
  layersFor = base: [ (layers.featureCorporateProxyFor base.driver) ];
}
