# SPDX-License-Identifier: Apache-2.0

# A gateway with child sandboxes on that writes its OCSF events as JSONL, for
# the child-sandboxes suite. Only the gateway's user can read that log, so the
# suite needs a base whose gateway runs as the test user. Child sandboxes have
# only been exercised on Docker so far.
{ dockerBases, ... }:
{
  bases = dockerBases;
  setup.playbooks = [ "ansible/playbooks/child-sandboxes.yaml" ];
}
