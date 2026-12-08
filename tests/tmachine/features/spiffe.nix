# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# SPIFFE Workload APIs for the gateway and supervisors, for the
# provider-token-exchange suite. Supervisors reach theirs over loopback,
# which needs Podman's host-network supervisors.
{ podmanBases, guestInputs, ... }:
{
  bases = podmanBases;
  setup = {
    playbooks = [ "ansible/playbooks/spiffe.yaml" ];
    inputs = {
      spiffe_rpms = "${guestInputs.fedoraSpiffeRpms}";
      spiffe_workload_api = "${../ansible/playbooks/files/spiffe-workload-api.py}";
    };
  };
}
