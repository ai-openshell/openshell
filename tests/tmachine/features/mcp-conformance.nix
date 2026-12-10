# SPDX-License-Identifier: Apache-2.0

# The MCP conformance image, loaded into Docker, for the mcp-conformance suite.
{ dockerBases, ... }:
{
  bases = dockerBases;
  setup = {
    playbooks = [ "ansible/playbooks/mcp-conformance.yaml" ];
    inputs.mcp_conformance_image = "../../artifacts/images/openshell-e2e-mcp-conformance-dev.tar";
  };
}
