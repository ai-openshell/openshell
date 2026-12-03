# SPDX-License-Identifier: Apache-2.0

# The workload images, for the workloads suite. Each Dockerfile is an input, so
# changing one rebuilds the environment's setup.
{ dockerBases, ... }:
{
  bases = dockerBases;
  setup = {
    playbooks = [ "ansible/playbooks/workloads.yaml" ];
    inputs.workload_make_dockerfile = "../../tests/suites/workloads/make/Dockerfile";
  };
}
