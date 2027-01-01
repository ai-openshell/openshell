# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "listener-disabled";
  k3s.deployment = {
    values = [ (tmachineLib.fixtureValues "app-listener-disabled") ];
  };
}
