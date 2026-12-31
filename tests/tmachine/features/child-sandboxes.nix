# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }:
{
  name = "child-sandboxes";
  k3s.deployment = {
    values = [ (tmachineLib.chartValues "child-sandboxes") ];
  };
}
