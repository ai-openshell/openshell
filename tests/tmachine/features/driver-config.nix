# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Caller driver config with volume and bind mounts, for the driver-config
# suite.
{
  dockerBases,
  podmanBases,
  layers,
  ...
}:
let
  layerFor =
    driver:
    layers.mkLayer {
      name = "feature-driver-config-${driver}";
      spec = {
        files = [
          (layers.gatewayOverrideFile "driver-config" ''
            [openshell.drivers.${driver}]
            allow_driver_config = true
            enable_bind_mounts = true

            [openshell.drivers.${driver}.resource_admission]
            enabled = false
          '')
        ];
      };
    };
in
{
  bases = dockerBases ++ podmanBases;
  layers = base: [ (layerFor base.driver) ];
}
