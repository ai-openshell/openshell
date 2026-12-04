# SPDX-License-Identifier: Apache-2.0

# A CA that sandboxes trust for egress, whose key tests use to sign their
# TLS servers' certificates.
{ dockerBases, podmanBases, ... }:
{
  bases = dockerBases ++ podmanBases;
  setup.playbooks = [ "ansible/playbooks/additional-ca.yaml" ];
}
