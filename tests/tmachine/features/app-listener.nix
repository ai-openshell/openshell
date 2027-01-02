# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }:
{
  name = "app-listener";
  k3s.deployment = {
    values = [ (tmachineLib.fixtureValues "app-listener") ];
    testEnv = {
      OPENSHELL_TEST_APP_LISTENER_DOMAIN = "services.example.com";
      OPENSHELL_TEST_APP_LISTENER_PORT = "9443";
      OPENSHELL_TEST_APP_LISTENER_TOPOLOGY = "dedicated";
    };
  };
}
