# SPDX-License-Identifier: Apache-2.0

{
  tmachineLib,
  shared ? false,
  ...
}:
{
  name = "ha";
  k3s.deployment = {
    tls = true;
    values = [
      (tmachineLib.fixtureValues "ha")
    ]
    ++ (
      if shared then
        [
          (tmachineLib.chartValues "supervisor-ha")
          (tmachineLib.fixtureValues "supervisor-spread")
        ]
      else
        [ (tmachineLib.fixtureValues "sandbox-node-selector") ]
    );
  };
}
