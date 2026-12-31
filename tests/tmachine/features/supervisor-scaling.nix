# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "supervisor-scaling";
  k3s.deployment = {
    tls = true;
    values = [ (tmachineLib.chartValues "supervisor-ha-scaling") ];
  };
}
