# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "supervisor-per-node";
  k3s.deployment = {
    tls = true;
    values = [ (tmachineLib.chartValues "supervisor-node") ];
  };
}
