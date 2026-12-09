# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Hardware-free CDI fixtures, for the cdi suite.
{
  pkgs,
  dockerBases,
  podmanBases,
  ...
}:
let
  pythonYaml = pkgs.python3.withPackages (ps: [ ps.pyyaml ]);
  layerFor =
    driver:
    pkgs.runCommand "tmachine-layer-feature-cdi-${driver}.tar.zst"
      {
        nativeBuildInputs = [
          pythonYaml
          pkgs.zstd
        ];
      }
      ''
        python3 ${../scripts/build-cdi-spec.py} \
          --scenarios-yaml "${../fixtures/cdi-scenarios.yaml}" \
          --driver "${driver}" \
          --output-spec spec.json
        python3 ${../scripts/build-layer.py} \
          --name "feature-cdi-${driver}" \
          --spec spec.json \
          --output "$out"
      '';
in
{
  bases = dockerBases ++ podmanBases;
  layers = base: [ (layerFor base.driver) ];
}
