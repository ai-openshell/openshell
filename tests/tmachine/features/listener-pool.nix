# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "listener-pool";
  k3s.deployment = {
    values = [ (tmachineLib.fixtureValues "app-listener-shared") ];
    tls = true;
    testEnv.OPENSHELL_TEST_APP_LISTENER_TOPOLOGY = "shared";
  };
}
