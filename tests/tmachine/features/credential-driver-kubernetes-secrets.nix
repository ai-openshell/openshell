# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "credential-driver-kubernetes-secrets";
  k3s.deployment = {
    values = [ (tmachineLib.chartValues "credential-driver-kubernetes-secrets") ];
    testEnv.OPENSHELL_TEST_CREDENTIAL_DRIVER = "kubernetes-secrets";
  };
}
