# SPDX-License-Identifier: Apache-2.0

# A gateway trusting an additional destination CA whose key the tests read,
# for the additional-ca suite and the Docker driver suite in ai-openshell/desktop.
{
  dockerBases,
  podmanBases,
  layers,
  ...
}:
{
  bases = dockerBases ++ podmanBases;
  layers = [ layers.featureAdditionalCa ];
}
