# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Persistent Docker workspaces, which let a stopped sandbox's image be
# replaced, for the image-update suite.
{ dockerBases, ... }:
{
  bases = dockerBases;
  setup.playbooks = [ "ansible/playbooks/image-update.yaml" ];
}
