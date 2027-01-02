# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "authenticated";
  k3s.deployment = {
    tls = true;
    values = [ (tmachineLib.fixtureValues "authenticated") ];
  };
}
