# SPDX-License-Identifier: Apache-2.0

{ tmachineLib, ... }: {
  name = "service-router-envoy";
  k3s.deployment = {
    fixtures = [ "service-router-pki" ];
    inputs.openshell_service_router_envoy_image = "images/openshell-service-router-envoy-tmachine.tar";
    values = [ (tmachineLib.fixtureValues "service-router-envoy") ];
  };
}
