# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "shared-supervisor";
  k3s.deployment = {
    tls = true;
    values = [ (tmachineLib.chartValues "supervisor") ];
  };
}
