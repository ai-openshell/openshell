# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# A TLS-intercepting corporate proxy with Basic auth that the gateway's
# driver sends sandbox egress through, for the corporate-proxy suite.
{
  pkgs,
  dockerBases,
  podmanBases,
  tmachineLib,
  ...
}:
let
  layerFor =
    driver:
    tmachineLib.mkLayer {
      name = "feature-corporate-proxy-${driver}";
      nativeBuildInputs = [ pkgs.openssl ];
      extraBuild = ''
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 \
          -keyout ca-key.pem -out ca.pem \
          -subj '/CN=OpenShell test corporate proxy CA' \
          -addext 'basicConstraints=critical,CA:TRUE' \
          -addext 'keyUsage=critical,keyCertSign,cRLSign'
        openssl req -newkey rsa:2048 -nodes -subj '/CN=host.openshell.internal' \
          -keyout proxy-key.pem -out proxy.csr
        cat > proxy.ext <<'EXT'
        basicConstraints=critical,CA:FALSE
        subjectAltName=DNS:host.openshell.internal
        extendedKeyUsage=serverAuth
        keyUsage=critical,digitalSignature,keyEncipherment
        subjectKeyIdentifier=hash
        authorityKeyIdentifier=keyid
        EXT
        openssl x509 -req -in proxy.csr -CA ca.pem -CAkey ca-key.pem \
          -CAcreateserial -days 3650 -extfile proxy.ext -out proxy.pem
        cat proxy.pem ca.pem > proxy-chain.pem
      '';
      spec = {
        dirs = [
          {
            path = "etc/openshell-test/corporate-proxy/private";
            mode = "0700";
          }
        ];
        files = [
          {
            path = "etc/openshell-test/corporate-proxy/ca.pem";
            src = "ca.pem";
          }
          {
            path = "etc/openshell-test/corporate-proxy/proxy-chain.pem";
            src = "proxy-chain.pem";
          }
          {
            path = "etc/openshell-test/corporate-proxy/private/ca-key.pem";
            src = "ca-key.pem";
            mode = "0600";
          }
          {
            path = "etc/openshell-test/corporate-proxy/private/proxy-key.pem";
            src = "proxy-key.pem";
            mode = "0600";
          }
          {
            path = "etc/openshell-test/corporate-proxy/auth";
            content = "proxyuser:proxypass\n";
          }
          {
            path = "usr/local/libexec/openshell-test/corporate-proxy.py";
            src = "${../fixtures/corporate-proxy.py}";
            mode = "0755";
          }
          {
            path = "var/log/openshell-test/corporate-proxy.jsonl";
            content = "";
          }
          (tmachineLib.gatewayOverrideFile "corporate-proxy" ''
            [openshell.drivers.${driver}]
            https_proxy = "https://host.openshell.internal:3128"
            proxy_auth_file = "/etc/openshell-test/corporate-proxy/auth"
            proxy_ca_bundle = "/etc/openshell-test/corporate-proxy/ca.pem"
            no_proxy = "host.openshell.internal:39443"
          '')
          (tmachineLib.testEnvFile "corporate-proxy" {
            OPENSHELL_TEST_CORPORATE_PROXY_URL = "https://host.openshell.internal:3128";
            OPENSHELL_TEST_CORPORATE_PROXY_CA_CERT = "/etc/openshell-test/corporate-proxy/ca.pem";
            OPENSHELL_TEST_CORPORATE_PROXY_BYPASS_PORT = "39443";
            OPENSHELL_TEST_CORPORATE_PROXY_LOG = "/var/log/openshell-test/corporate-proxy.jsonl";
          })
        ];
      };
      units = [
        (tmachineLib.unit {
          name = "openshell-corporate-proxy.service";
          wantedBy = [ "multi-user.target" ];
          requiredBy = [ "tmachine-ready.target" ];
          text = ''
            [Unit]
            Description=OpenShell test corporate proxy
            After=network-online.target
            Wants=network-online.target

            [Service]
            # Ready once it listens; see notify_ready().
            Type=notify
            ExecStart=/usr/bin/python3 /usr/local/libexec/openshell-test/corporate-proxy.py --port 3128 --cert /etc/openshell-test/corporate-proxy/proxy-chain.pem --key /etc/openshell-test/corporate-proxy/private/proxy-key.pem --auth-file /etc/openshell-test/corporate-proxy/auth --log /var/log/openshell-test/corporate-proxy.jsonl
            Restart=always

            [Install]
            WantedBy=multi-user.target
          '';
        })
      ];
    };
in
{
  bases = dockerBases ++ podmanBases;
  layers = base: [ (layerFor base.driver) ];
}
