# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "workspace-operator";
  k3s.deployment = {
    values = [ (tmachineLib.chartValues "workspace-operator") ];
    fixtures = [ "workspace-chart" ];
    inputs.openshell_workspace_helm_chart = "helm/openshell-workspace-0.0.0.tgz";
  };
}
