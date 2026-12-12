# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# An IPv6-only k3s cluster, for the conformance and policy-dns-ipv6 suites.
{ tmachineLib, ... }:
let
  layer = tmachineLib.mkLayer {
    name = "feature-ipv6";
    spec = {
      files = [
        {
          path = "usr/local/libexec/openshell-test/configure-k3s-ipv6.sh";
          content = ''
            #!/bin/sh
            set -eu
            mkdir -p /etc/rancher/k3s
            if [ -f /etc/rancher/k3s/config.yaml ]; then
              exit 0
            fi
            for _ in $(seq 1 60); do
              addr=$(ip -6 -o addr show scope global 2>/dev/null | awk 'NR==1 {split($4, a, "/"); print a[1]}')
              if [ -n "$addr" ]; then
                cat > /etc/rancher/k3s/config.yaml <<EOF
            node-ip: $addr
            cluster-cidr: fd00:42::/56
            service-cidr: fd00:43::/112
            flannel-ipv6-masq: true
            EOF
                exit 0
              fi
              sleep 0.5
            done
            echo "timed out waiting for global IPv6 address" >&2
            exit 1
          '';
          mode = "0755";
        }
      ];
    };
    units = [
      (tmachineLib.unit {
        name = "tmachine-k3s-ipv6-config.service";
        requiredBy = [ "k3s.service" ];
        text = ''
          [Unit]
          Description=Configure IPv6-only K3s cluster
          After=network-online.target
          Wants=network-online.target
          Before=k3s.service

          [Service]
          Type=oneshot
          RemainAfterExit=yes
          ExecStart=/usr/local/libexec/openshell-test/configure-k3s-ipv6.sh
        '';
      })
    ];
  };
in
{
  bases = [ "ubuntu-k3s" ];
  layers = _: [ layer ];
}
