# SPDX-License-Identifier: Apache-2.0

{ ... }: {
  name = "agent-sandbox-v1alpha1";
  k3s.deployment = {
    agentSandbox = "v1alpha1";
  };
}
