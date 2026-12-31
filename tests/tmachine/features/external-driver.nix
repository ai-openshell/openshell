# SPDX-License-Identifier: Apache-2.0

{ gnuTarget, tmachineLib, ... }: {
  name = "external-driver";
  k3s.deployment = {
    values = [ (tmachineLib.fixtureValues "external-driver") ];
    fixtures = [ "external-driver" ];
    inputs.openshell_k3s_external_driver_binary = "binaries/${gnuTarget}/openshell-driver-kubernetes";
  };
}
