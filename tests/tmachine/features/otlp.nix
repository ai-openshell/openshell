# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# An OTLP collector for the gateway and the agent trace relay, for the
# otlp-relay suite. Its endpoint names Podman's host alias.
{ podmanBases, guestInputs, ... }:
{
  bases = podmanBases;
  setup = {
    playbooks = [ "ansible/playbooks/otlp.yaml" ];
    inputs.otlp_image_archive = "${guestInputs.otlpImage}";
  };
}
