# SPDX-License-Identifier: Apache-2.0

{
  pkgs,
  guestInputs,
  ansible,
  gnuTarget,
  muslTarget,
}:
let
  k3sInputs = {
    openshell_cli_binary = "binaries/${muslTarget}/openshell";
    openshell_gateway_image = "images/openshell-gateway-tmachine.tar";
    openshell_helm_chart = "helm/openshell-0.0.0.tgz";
    openshell_sandbox_image = "images/openshell-sandbox-tmachine.tar";
    openshell_supervisor_image = "images/openshell-supervisor-tmachine.tar";
  };
  # An installer that deploys OpenShell on k3s with the Helm chart
  # (playbooks/openshell-k3s.yaml). Each `fixtures` entry names a
  # playbook, playbooks/k3s-<fixture>.yaml, that stages something the
  # gateway depends on first. `values` are Helm values files applied in order
  # after the base values and the environment's features' values
  # (helm-values.d), `tls` serves the gateway over mTLS, and `testEnv`
  # is published to tests. `agentSandbox` names a staged Agent Sandbox
  # release other than the baseline (`v1alpha1` or `v1`, after
  # guest-inputs.nix's agentSandboxReleases). `inputs` adds files for
  # build-dependent or install-ordered steps.
  renderK3s =
    {
      name,
      fixtures ? [ ],
      values ? [ ],
      tls ? false,
      agentSandbox ? null,
      testEnv ? { },
      inputs ? { },
    }:
    assert agentSandbox == null || guestInputs.agentSandboxReleases ? ${agentSandbox};
    {
      inherit name;
      playbooks = map (fixture: "${ansible}/playbooks/k3s-${fixture}.yaml") fixtures ++ [
        "${ansible}/playbooks/openshell-k3s.yaml"
        "${ansible}/playbooks/installer-env.yaml"
      ];
      inputs =
        k3sInputs
        // inputs
        // builtins.listToAttrs (
          pkgs.lib.imap0 (index: file: {
            name = "openshell_k3s_values_${pkgs.lib.fixedWidthNumber 2 index}";
            value = file;
          }) values
        );
      vars =
        pkgs.lib.optionalAttrs tls { openshell_k3s_tls = "true"; }
        // pkgs.lib.optionalAttrs (agentSandbox != null) {
          openshell_k3s_agent_sandbox = agentSandbox;
        }
        // pkgs.lib.mapAttrs' (name: pkgs.lib.nameValuePair "openshell_test_env_${name}") testEnv;
    };
  sandboxNodeSelectorValues = "${ansible}/playbooks/files/k3s-values-sandbox-node-selector.yaml";

  # Preserve selection order, including deliberate overrides. An explicit
  # empty values list suppresses the default selector (middleware tests).
  k3sInstaller =
    parts:
    let
      inherit (pkgs) lib;
      settings = lib.mergeAttrsList parts;
    in
    renderK3s {
      name = "k3s";
      fixtures = lib.concatMap (p: p.fixtures or [ ]) parts;
      values =
        if settings ? values then
          lib.concatMap (p: p.values or [ ]) parts
        else
          [ sandboxNodeSelectorValues ];
      tls = settings.tls or false;
      agentSandbox = settings.agentSandbox or null;
      inputs = lib.mergeAttrsList (map (p: p.inputs or { }) parts);
      testEnv = lib.mergeAttrsList (map (p: p.testEnv or { }) parts);
    };

  # `binaries`: installs the CLI, gateway and sandbox binaries and runs the
  # gateway on the environment's Docker or Podman engine. The gateway must
  # have the engine's compute driver built in, as ai-openshell/desktop's
  # openshelld does (desktop stages it as the gateway binary); core builds no
  # such gateway, so core has no rows on this installer.
  binariesInstaller = {
    name = "binaries";
    playbooks = [
      "${ansible}/playbooks/openshell.yaml"
      "${ansible}/playbooks/gateway.yaml"
      "${ansible}/playbooks/installer-env.yaml"
    ];
    inputs = {
      openshell_cli_binary = "binaries/${muslTarget}/openshell";
      openshell_sandbox_binary = "binaries/${muslTarget}/openshell-sandbox";
      openshell_gateway_binary = "binaries/${gnuTarget}/openshell-gateway";
      openshell_supervisor_image = "images/openshell-supervisor-tmachine.tar";
      openshell_sandbox_image = "images/openshell-sandbox-tmachine.tar";
    };
  };

in
{
  inherit k3sInstaller;
  installers = [
    (k3sInstaller [ ])
    {
      name = "none";
      playbooks = [ ];
      inputs = { };
    }
    binariesInstaller
  ];
}
