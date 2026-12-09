# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# SPIFFE Workload APIs for the gateway and supervisors, for the
# provider-token-exchange suite. Supervisors reach theirs over loopback,
# which needs Podman's host-network supervisors.
{
  pkgs,
  guestInputs,
  podmanBases,
  layers,
  ...
}:
let
  layer = layers.mkLayer {
    name = "feature-spiffe";
    distro = "fedora";
    nativeBuildInputs = [ pkgs.libarchive ];
    spec = {
      rpms = map (p: "${p}") guestInputs.fedoraSpiffeRpms;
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
          path = "etc/systemd/user/openshell-gateway.service.d/spiffe.conf";
          content = "[Service]\nEnvironment=OPENSHELL_GATEWAY_SPIFFE_WORKLOAD_API_SOCKET=/var/lib/openshell-test/spiffe/gateway.sock\n";
        }
        {
          path = "etc/systemd/system/openshell-gateway.service.d/spiffe.conf";
          content = "[Service]\nEnvironment=OPENSHELL_GATEWAY_SPIFFE_WORKLOAD_API_SOCKET=/var/lib/openshell-test/spiffe/gateway.sock\n";
        }
        (layers.gatewayOverrideFile "spiffe" ''
          [openshell.drivers.podman]
          provider_spiffe_workload_api_socket = "tcp:127.0.0.1:17690"
        '')
        (layers.testEnvFile "spiffe" {
          OPENSHELL_TEST_SPIFFE_JWKS = "/var/lib/openshell-test/spiffe/jwks.json";
        })
      ];
    };
    units = [
      (layers.unit {
        name = "openshell-test-spiffe.service";
        wantedBy = [ "multi-user.target" ];
        text = ''
          [Unit]
          Description=SPIFFE Workload APIs for OpenShell tests
          After=network.target

          [Service]
          User=tmachine
          ExecStart=/usr/local/libexec/openshell-test/spiffe-workload-api --key /var/lib/openshell-test/spiffe/key.pem --jwks /var/lib/openshell-test/spiffe/jwks.json --issuer https://spiffe.openshell-e2e.test --trust-domain openshell-e2e.test --gateway-socket /var/lib/openshell-test/spiffe/gateway.sock --gateway-id spiffe://openshell-e2e.test/openshell/gateway --supervisor-address 127.0.0.1:17690 --supervisor-id spiffe://openshell-e2e.test/openshell/sandbox/e2e
          Restart=always

          [Install]
          WantedBy=multi-user.target
        '';
      })
      (layers.unit {
        name = "tmachine-ready-spiffe.service";
        requiredBy = [ "tmachine-ready.target" ];
        text = ''
          [Unit]
          Description=Wait for OpenShell test SPIFFE Workload APIs
          After=openshell-test-spiffe.service
          Wants=openshell-test-spiffe.service
          Before=tmachine-ready.target

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=/usr/local/libexec/openshell-test/wait-for socket /var/lib/openshell-test/spiffe/gateway.sock --timeout 60
          ExecStart=/usr/local/libexec/openshell-test/wait-for tcp 127.0.0.1:17690 --timeout 60
        '';
      })
    ];
  };
in
{
  bases = podmanBases;
  layers = _: [ layer ];
}
