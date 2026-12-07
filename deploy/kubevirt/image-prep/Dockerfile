# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# The KubeVirt workload-image prep image: the container the driver's prep Job
# runs (kubevirt.image_prep_image) to turn a sandbox's OCI image into the
# read-only ext4 filesystem the guest boots on.
#
# It carries exactly the tools the prep script needs:
#   skopeo     pull the image, with the operator's pull secrets
#   umoci      unpack the layers with ownership, xattrs and whiteouts intact
#   e2fsprogs  render a fresh filesystem over the unpacked tree (mke2fs -d)
#   jq         merge the mounted dockerconfigjson secrets into one auth file
#
# Build (from the repository root):
#   docker build -f deploy/kubevirt/image-prep/Dockerfile \
#       -t openshell/kubevirt-image-prep:dev deploy/kubevirt/image-prep
#
# The Job runs it as uid 0 with a read-only root filesystem: uid 0 is what
# mke2fs needs to restore the image's file ownership and what writing the
# cache file needs, and the pod has no ServiceAccount token, no host mount and
# no privileged capability.

FROM alpine:3.22

RUN apk add --no-cache skopeo umoci e2fsprogs jq \
    && mkdir -p /usr/local/bin /scratch

COPY kubevirt-image-prep.sh /usr/local/bin/openshell-kubevirt-image-prep
RUN chmod 0755 /usr/local/bin/openshell-kubevirt-image-prep

WORKDIR /scratch
ENTRYPOINT ["/usr/local/bin/openshell-kubevirt-image-prep"]
