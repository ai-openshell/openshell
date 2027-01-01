# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }:
{
  name = "managed-workspace";
  k3s.deployment = {
    values = [
      (tmachineLib.chartValues "workspace-managed")
      (tmachineLib.chartValues "credential-driver-kubernetes-secrets")
    ];
    tls = true;
    testEnv.OPENSHELL_TEST_KUBE_IMAGE_PULL_SECRET = "e2e-regcred";
  };
}
