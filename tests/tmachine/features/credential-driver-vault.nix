# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "credential-driver-vault";
  k3s.deployment = {
    values = [ (tmachineLib.chartValues "credential-driver-vault") ];
    testEnv.OPENSHELL_TEST_CREDENTIAL_DRIVER = "vault";
  };
}
