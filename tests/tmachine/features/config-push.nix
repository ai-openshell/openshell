# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# A gateway that pushes configuration to supervisors
# (`config_delivery_mode = "push"`), for the conformance family.
{
  dockerBases,
  layers,
  ...
}:
let
  layer = layers.mkLayer {
    name = "feature-config-push";
    spec = {
      files = [
        (layers.gatewayOverrideFile "config-push" ''
          [openshell.gateway]
          config_delivery_mode = "push"
        '')
        (layers.testEnvFile "config-push" {
          OPENSHELL_TEST_CONFIG_DELIVERY_MODE = "push";
        })
      ];
    };
  };
in
{
  bases = dockerBases;
  layers = _: [ layer ];
}
