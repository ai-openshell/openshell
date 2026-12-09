# SPDX-License-Identifier: Apache-2.0

# The example content-guard middleware, registered with the gateway, for the
# middleware-http-hooks suite. The binary is built from the commit under
# test, so it goes in the install layer, not a cached setup layer.
{ dockerBases, muslTarget, ... }:
{
  bases = dockerBases;
  install = {
    playbooks = [ "ansible/playbooks/content-guard.yaml" ];
    inputs.content_guard_binary = "../../artifacts/test-fixtures/${muslTarget}/supervisor-middleware-content-guard";
  };
}
