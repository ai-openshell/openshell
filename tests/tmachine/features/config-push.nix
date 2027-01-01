# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "config-push";
  k3s.deployment = {
    values = [ (tmachineLib.fixtureValues "config-push") ];
  };
}
