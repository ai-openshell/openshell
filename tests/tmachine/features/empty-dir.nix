# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "empty-dir";
  k3s.deployment = {
    values = [ (tmachineLib.chartValues "workspace-empty-dir") ];
  };
}
