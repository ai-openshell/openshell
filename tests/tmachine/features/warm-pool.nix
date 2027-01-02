# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "warm-pool";
  k3s.deployment = {
    tls = true;
    values = [ (tmachineLib.chartValues "warm-pool") ];
  };
}
