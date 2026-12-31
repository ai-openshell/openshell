# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }:
{
  name = "vault";
  k3s.deployment = {
    values = [ (tmachineLib.chartValues "credential-driver-vault") ];
    testEnv.OPENSHELL_TEST_CREDENTIAL_DRIVER = "vault";
  };
}
