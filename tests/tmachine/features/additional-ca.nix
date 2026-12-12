# SPDX-License-Identifier: Apache-2.0

# A gateway trusting an additional destination CA whose key the tests read,
# for the additional-ca suite and the Docker driver suite in ai-openshell/desktop.
{
  pkgs,
  dockerBases,
  podmanBases,
  tmachineLib,
  ...
}:
let
  layer = tmachineLib.mkLayer {
    name = "feature-additional-ca";
    nativeBuildInputs = [ pkgs.openssl ];
    extraBuild = ''
      openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca-key.pem
      openssl req -x509 -new -key ca-key.pem -out ca.pem -days 3650 \
        -subj '/CN=OpenShell test additional CA' \
        -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign'
    '';
    spec = {
      files = [
        {
          path = "etc/openshell-test/additional-ca/ca.pem";
          src = "ca.pem";
        }
        {
          path = "etc/openshell-test/additional-ca/ca-key.pem";
          src = "ca-key.pem";
          mode = "0600";
          uid = 1000;
          gid = 1000;
        }
        (tmachineLib.gatewayOverrideFile "additional-ca" ''
          [openshell.supervisor.network]
          additional_ca_bundle = "/etc/openshell-test/additional-ca/ca.pem"
        '')
        (tmachineLib.testEnvFile "additional-ca" {
          OPENSHELL_TEST_ADDITIONAL_CA_CERT = "/etc/openshell-test/additional-ca/ca.pem";
          OPENSHELL_TEST_ADDITIONAL_CA_KEY = "/etc/openshell-test/additional-ca/ca-key.pem";
        })
      ];
    };
  };
in
{
  bases = dockerBases ++ podmanBases;
  layers = _: [ layer ];
}
