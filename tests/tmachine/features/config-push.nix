# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# A gateway that pushes configuration to supervisors
# (`config_delivery_mode = "push"`), for the conformance family.
{
  dockerBases,
  layers,
  ...
}:
{
  bases = dockerBases;
  layers = [ layers.featureConfigPush ];
}
