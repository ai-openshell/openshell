# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }:
{
  name = "session-migration";
  k3s.deployment = {
    values = [
      (tmachineLib.chartValues "gateway-session-migration")
      (tmachineLib.fixtureValues "session-migration")
    ];
    tls = true;
    testEnv.OPENSHELL_TEST_BASE_IMAGE = "openshell/e2e-python:dev";
  };
}
