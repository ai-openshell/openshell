# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  tmachineLib,
  managed ? false,
  ...
}:
{
  name = "naming-upgrade";
  k3s.deployment = {
    values = [
      (tmachineLib.fixtureValues "naming-upgrade")
    ]
    ++ pkgs.lib.optional managed (tmachineLib.chartValues "workspace-managed");
    testEnv.OPENSHELL_TEST_KUBE_NAMING_UPGRADE_MODE = if managed then "managed" else "shared";
  };
}
