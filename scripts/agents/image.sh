#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Image transport for the host launcher. The caller supplies fail/log/require_cmd
# and selects the gateway; no locality inference is made from its endpoint.
prepare_agent_image_transport() {
    local gateway_info
    gateway_info="$("$OPENSHELL_BIN" --gateway "$GATEWAY" gateway info --output json)" || fail "failed to inspect gateway '$GATEWAY'"
    GATEWAY_DRIVER="$(printf '%s' "$gateway_info" | ruby -rjson -e '
      drivers = JSON.parse(STDIN.read).fetch("compute_drivers", []).map { |d| d.fetch("name").downcase }
      abort "gateway must report exactly one compute driver" unless drivers.length == 1
      puts drivers.first
    ')" || fail "gateway '$GATEWAY' did not report exactly one compute driver"
    case "$GATEWAY_DRIVER" in
        docker|podman|kubernetes|vm) ;;
        *) fail "unsupported agent compute driver: $GATEWAY_DRIVER" ;;
    esac

    if [[ -n "$AGENT_IMAGE" ]]; then
        [[ "$AGENT_IMAGE" =~ ^[a-zA-Z0-9][a-zA-Z0-9._:/-]*@sha256:[a-f0-9]{64}$ ]] || fail "--image requires a digest-pinned image reference"
        [[ -z "$K3D_CLUSTER$PUBLISH_IMAGE" ]] || fail "--image cannot be combined with --k3d-cluster or --publish-image"
        IMAGE_MODE=prebuilt
        return
    fi

    if [[ -n "$K3D_CLUSTER" ]]; then
        [[ -z "$PUBLISH_IMAGE" ]] || fail "--k3d-cluster and --publish-image are mutually exclusive"
        [[ "$GATEWAY_DRIVER" == kubernetes ]] || fail "--k3d-cluster requires a Kubernetes gateway"
        [[ "$K3D_CLUSTER" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]] || fail "invalid k3d cluster name"
        require_cmd k3d
        require_cmd kubectl
        local context
        context="$(kubectl config current-context)" || fail "cannot determine Kubernetes context"
        [[ "$context" == "k3d-$K3D_CLUSTER" ]] || fail "selected kube context '$context' does not match k3d cluster '$K3D_CLUSTER'"
        k3d cluster list -o json | ruby -rjson -e '
          cluster = JSON.parse(STDIN.read).find { |c| c.fetch("name") == ARGV.fetch(0) }
          abort "selected local k3d cluster is not running" unless cluster && cluster.fetch("serversRunning", 0) > 0
        ' "$K3D_CLUSTER" || fail "cannot use local k3d cluster '$K3D_CLUSTER'"
        IMAGE_MODE=k3d
        set_agent_build_engine docker
    elif [[ -n "$PUBLISH_IMAGE" ]]; then
        # Require an explicit registry and tag. No implicit Docker Hub uploads.
        [[ "$PUBLISH_IMAGE" =~ ^[a-z0-9][a-z0-9.:-]*/[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]] || fail "--publish-image requires REGISTRY/REPOSITORY:TAG"
        local registry="${PUBLISH_IMAGE%%/*}"
        [[ "$registry" == localhost || "$registry" == *.* || "$registry" == *:* ]] || fail "--publish-image requires an explicit registry hostname (use docker.io for Docker Hub)"
        IMAGE_MODE=registry
        if [[ "$GATEWAY_DRIVER" == kubernetes || "$GATEWAY_DRIVER" == vm ]]; then
            # Registry builds may use either local engine, independently of the
            # engine hosting the cluster or the engine the VM driver reads.
            source "$ROOT_DIR/tasks/scripts/container-engine.sh"
        else
            set_agent_build_engine "$GATEWAY_DRIVER"
        fi
    elif [[ "$GATEWAY_DRIVER" == kubernetes ]]; then
        fail "Kubernetes needs --image REGISTRY/REPOSITORY@sha256:DIGEST, --k3d-cluster NAME, or --publish-image REGISTRY/REPOSITORY:TAG"
    elif [[ "$GATEWAY_DRIVER" == vm ]]; then
        IMAGE_MODE=engine
        # The VM driver reads a local image from one engine: Docker when it
        # responds, otherwise Podman. Build there or the driver misses the tag.
        local vm_engine
        vm_engine="$(vm_image_engine)" || fail "a VM gateway needs a running Docker or Podman engine to build locally; use --image REGISTRY/REPOSITORY@sha256:DIGEST or --publish-image REGISTRY/REPOSITORY:TAG instead"
        if [[ -n "${CONTAINER_ENGINE:-}" && "$(printf '%s' "$CONTAINER_ENGINE" | tr '[:upper:]' '[:lower:]')" != "$vm_engine" ]]; then
            fail "CONTAINER_ENGINE=$CONTAINER_ENGINE would build into a store the VM driver does not read (it reads $vm_engine); unset CONTAINER_ENGINE, or use --image or --publish-image"
        fi
        require_vm_engine_endpoint_shared "$vm_engine"
        set_agent_build_engine "$vm_engine"
    else
        IMAGE_MODE=engine
        set_agent_build_engine "$GATEWAY_DRIVER"
    fi
}

# Print the engine whose image store the VM driver searches for local images,
# in the driver's order: Docker if it responds, then Podman.
vm_image_engine() {
    local engine
    for engine in docker podman; do
        if command -v "$engine" >/dev/null 2>&1 && "$engine" info >/dev/null 2>&1; then
            printf '%s' "$engine"
            return 0
        fi
    done
    return 1
}

# The launcher cannot ask the gateway which engine endpoint it reads, so it only
# builds locally when its own endpoint is the one the VM driver resolves with no
# overrides. Anything redirected (DOCKER_HOST, CONTAINER_HOST, a named Podman
# connection, a non-default Docker context) could build into a store the gateway
# never reads, and the sandbox would fail after provider setup. Refuse early and
# point at registry delivery instead. The driver's defaults are fixed here, not
# read from the environment, so a launcher-side override cannot satisfy the check.
require_vm_engine_endpoint_shared() {
    local engine="$1" endpoint="" socket launcher_socket driver_socket remote
    local registry_hint="use --image REGISTRY/REPOSITORY@sha256:DIGEST or --publish-image REGISTRY/REPOSITORY:TAG"
    if [[ "$engine" == docker ]]; then
        [[ -z "${DOCKER_HOST:-}" ]] || fail "DOCKER_HOST redirects the launcher's Docker endpoint, so the image may land in a store the VM gateway does not read; unset it, or $registry_hint"
        endpoint="$(docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)" || endpoint=""
        socket="${endpoint#unix://}"
        # Both paths must resolve: two failed lookups must not compare equal.
        launcher_socket="$(realpath "$socket" 2>/dev/null)" || launcher_socket=""
        driver_socket="$(realpath /var/run/docker.sock 2>/dev/null)" || driver_socket=""
        [[ "$endpoint" == unix://* && -n "$launcher_socket" && -n "$driver_socket" && "$launcher_socket" == "$driver_socket" ]] \
            || fail "the launcher's Docker endpoint '${endpoint:-unknown}' does not resolve to the VM driver's default socket, so the image may land in a store the VM gateway does not read; $registry_hint"
    else
        [[ -z "${CONTAINER_HOST:-}" ]] || fail "CONTAINER_HOST redirects the launcher's Podman endpoint, so the image may land in a store the VM gateway does not read; unset it, or $registry_hint"
        [[ -z "${CONTAINER_CONNECTION:-}" ]] || fail "CONTAINER_CONNECTION selects a named Podman connection, so the image may land in a store the VM gateway does not read; unset it, or $registry_hint"
        remote="$(podman info --format '{{.Host.ServiceIsRemote}}' 2>/dev/null)" || remote=""
        case "$remote" in
            false) ;;
            true)
                # The driver follows only the default Podman machine connection.
                # Any other saved default can point at a different store.
                podman system connection list --format json 2>/dev/null | ruby -rjson -e \
                    'exit(JSON.parse(STDIN.read).any? { |c| c["Default"] && c["IsMachine"] } ? 0 : 1)' 2>/dev/null \
                    || fail "the launcher's default Podman connection is not a Podman machine, so the image may land in a store the VM gateway does not read; $registry_hint"
                ;;
            *) fail "cannot determine the launcher's Podman endpoint, so the image may land in a store the VM gateway does not read; $registry_hint" ;;
        esac
    fi
}

set_agent_build_engine() {
    local engine="$1"
    if [[ -n "${CONTAINER_ENGINE:-}" && "$(printf '%s' "$CONTAINER_ENGINE" | tr '[:upper:]' '[:lower:]')" != "$engine" ]]; then
        fail "CONTAINER_ENGINE=$CONTAINER_ENGINE conflicts with required image build engine '$engine'"
    fi
    CONTAINER_ENGINE="$engine"
    export CONTAINER_ENGINE
    source "$ROOT_DIR/tasks/scripts/container-engine.sh"
}

deliver_agent_image() {
    local image_tag="$1"
    case "$IMAGE_MODE" in
        k3d)
            log "Importing '$image_tag' into k3d cluster '$K3D_CLUSTER'."
            k3d image import --cluster "$K3D_CLUSTER" "$image_tag" || fail "k3d image import failed"
            SANDBOX_FROM="$image_tag"
            ;;
        registry)
            log "Publishing '$image_tag'."
            local repository="${image_tag%:*}"
            if [[ "$CONTAINER_ENGINE" == podman ]]; then
                # Podman may convert the manifest on push. RepoDigests describes
                # the local image, not necessarily the manifest in the registry.
                local digest_dir digest
                digest_dir="$(mktemp -d)" || fail "cannot create push digest directory"
                if ! ce push --digestfile "$digest_dir/digest" "$image_tag"; then
                    rm -rf "$digest_dir"
                    fail "image push failed"
                fi
                digest="$(cat "$digest_dir/digest" 2>/dev/null)" || digest=""
                rm -rf "$digest_dir"
                [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || fail "cannot resolve published image digest; refusing mutable-tag launch"
                SANDBOX_FROM="$repository@$digest"
                return
            fi
            ce push "$image_tag" || fail "image push failed"
            SANDBOX_FROM="$(ce image inspect "$image_tag" --format '{{json .RepoDigests}}' | ruby -rjson -e '
              digests = JSON.parse(STDIN.read) || []
              normalize = lambda do |repository|
                # Docker omits its default registry in RepoDigests.
                repository = repository.sub(/\A(?:docker\.io|index\.docker\.io)\//, "")
                repository.include?("/") ? repository : "library/#{repository}"
              end
              digest = digests.find { |d| normalize.call(d.split("@", 2).first) == normalize.call(ARGV.fetch(0)) && d.match?(/@sha256:[a-f0-9]{64}\z/) }
              abort "push did not produce a matching repository digest" unless digest
              puts "#{ARGV.fetch(0)}@#{digest.split("@", 2).last}"
            ' "$repository")" || fail "cannot resolve published image digest; refusing mutable-tag launch"
            ;;
        engine) SANDBOX_FROM="$image_tag" ;;
        *) fail "invalid image delivery mode: $IMAGE_MODE" ;;
    esac
}
