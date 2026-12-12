# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# SPIFFE Workload APIs for the gateway and supervisors, for the
# provider-token-exchange suite. Supervisors reach theirs over loopback,
# which needs Podman's host-network supervisors.
{
  podmanBases,
  tmachineLib,
  ...
}:
let
  layer = tmachineLib.mkLayer {
    name = "feature-spiffe";
    distro = "fedora";
    # The Workload API's Python libraries are installed by the Fedora
    # package-manager layer (packages.nix).
    spec = {
      dirs = [
        {
          path = "var/lib/openshell-test/spiffe";
          uid = 1000;
          gid = 1000;
        }
      ];
      files = [
        {
          path = "usr/local/libexec/openshell-test/spiffe-workload-api";
          src = "${../fixtures/spiffe-workload-api.py}";
          mode = "0755";
        }
        {
          path = "etc/systemd/system/openshell-gateway.service.d/spiffe.conf";
          content = "[Service]\nEnvironment=OPENSHELL_GATEWAY_SPIFFE_WORKLOAD_API_SOCKET=/var/lib/openshell-test/spiffe/gateway.sock\n";
        }
        (tmachineLib.gatewayOverrideFile "spiffe" ''
          [openshell.drivers.podman]
          provider_spiffe_workload_api_socket = "tcp:127.0.0.1:17690"
        '')
        (tmachineLib.testEnvFile "spiffe" {
          OPENSHELL_TEST_SPIFFE_JWKS = "/var/lib/openshell-test/spiffe/jwks.json";
        })
      ];
    };
    units = [
      (tmachineLib.unit {
        name = "openshell-test-spiffe.service";
        wantedBy = [ "multi-user.target" ];
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=SPIFFE Workload APIs for OpenShell tests
          After=network.target

          [Service]
          # Ready once both endpoints listen; see notify_ready().
          Type=notify
          User=tmachine
          ExecStart=/usr/local/libexec/openshell-test/spiffe-workload-api --key /var/lib/openshell-test/spiffe/key.pem --jwks /var/lib/openshell-test/spiffe/jwks.json --issuer https://spiffe.openshell-e2e.test --trust-domain openshell-e2e.test --gateway-socket /var/lib/openshell-test/spiffe/gateway.sock --gateway-id spiffe://openshell-e2e.test/openshell/gateway --supervisor-address 127.0.0.1:17690 --supervisor-id spiffe://openshell-e2e.test/openshell/sandbox/e2e
          Restart=always

          [Install]
          WantedBy=multi-user.target
        '';
      })
    ];
  };
in
{
  bases = podmanBases;
  layers = _: [ layer ];
}
