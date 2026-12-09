# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Hardware-free CDI fixtures, for the cdi suite.
{
  pkgs,
  layers,
  dockerBases,
  podmanBases,
  ...
}:
let
  pythonYaml = pkgs.python3.withPackages (ps: [ ps.pyyaml ]);
  layerFor =
    driver:
    layers.mkLayer {
      name = "feature-cdi-${driver}";
      nativeBuildInputs = [ pythonYaml ];
      extraBuild = ''
        python3 ${../scripts/build-cdi-spec.py} \
          --scenarios-yaml "${../fixtures/cdi-scenarios.yaml}" \
          --driver "${driver}" \
          --output-spec spec.json
      '';
      specPath = "spec.json";
    };
in
{
  bases = dockerBases ++ podmanBases;
  layers = base: [ (layerFor base.driver) ];
}
