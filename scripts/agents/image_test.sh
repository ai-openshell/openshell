#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
tmp="$(mktemp -d)"
touch "$tmp/docker.sock" "$tmp/other.sock"
export TEST_DRIVER_SOCKET="$tmp/docker.sock"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
export CALLS="$tmp/calls"
export TEST_DIGEST="$(printf 'a%.0s' {1..64})"

cat > "$tmp/bin/openshell" <<'SH'
#!/usr/bin/env bash
printf '{"compute_drivers":[{"name":"%s"}]}\n' "${TEST_DRIVER:-kubernetes}"
SH
cat > "$tmp/bin/kubectl" <<'SH'
#!/usr/bin/env bash
echo "${TEST_CONTEXT:-k3d-local}"
SH
cat > "$tmp/bin/k3d" <<'SH'
#!/usr/bin/env bash
echo "k3d $*" >> "$CALLS"
if [[ "$1" == cluster ]]; then
    echo '[{"name":"local","serversRunning":1}]'
else
    exit "${TEST_IMPORT_STATUS:-0}"
fi
SH
cat > "$tmp/bin/docker" <<'SH'
#!/usr/bin/env bash
set -eu
echo "docker $*" >> "$CALLS"
case "$1" in
    --version) echo 'Docker test stub' ;;
    info)
        if [[ "$(basename "$0")" == docker ]]; then exit "${TEST_DOCKER_INFO:-0}"; fi
        if [[ "${2:-}" == --format ]]; then printf '%s\n' "${TEST_PODMAN_REMOTE:-false}"; fi
        exit "${TEST_PODMAN_INFO:-0}"
        ;;
    system) printf '%s\n' "${TEST_PODMAN_CONNECTIONS:-[]}" ;;
    context) printf '%s\n' "${TEST_DOCKER_CONTEXT_HOST:-unix://$TEST_DRIVER_SOCKET}" ;;
    push)
        if [[ "${2:-}" == --digestfile && "${TEST_SKIP_DIGEST:-0}" != 1 ]]; then
            printf '%s\n' "${TEST_PUSH_DIGEST:-sha256:$TEST_DIGEST}" > "$3"
        fi
        exit "${TEST_PUSH_STATUS:-0}"
        ;;
    image) printf '["%s@sha256:%s"]\n' "${TEST_INSPECT_REPOSITORY:-registry.test/team/gator}" "$TEST_DIGEST" ;;
esac
SH
# The VM driver's Docker default is /var/run/docker.sock; stand in for it.
cat > "$tmp/bin/realpath" <<'SH'
#!/usr/bin/env bash
PATH="${PATH#"$(dirname "$0"):"}"
if [[ "${1:-}" == /var/run/docker.sock ]]; then
    [[ -z "${TEST_DRIVER_SOCKET_MISSING:-}" ]] || exit 1
    exec realpath "$TEST_DRIVER_SOCKET"
fi
exec realpath "$@"
SH
chmod +x "$tmp/bin/"*
ln -s docker "$tmp/bin/podman"
export PATH="$tmp/bin:$PATH"

fail() { echo "error: $*" >&2; exit 1; }
log() { echo "$*" >&2; }
require_cmd() { command -v "$1" >/dev/null || fail "missing $1"; }
source "$SCRIPT_DIR/image.sh"

run_transport() (
    OPENSHELL_BIN=openshell
    GATEWAY=test
    AGENT_IMAGE="${TEST_IMAGE:-}"
    K3D_CLUSTER="${TEST_CLUSTER:-}"
    PUBLISH_IMAGE="${TEST_PUBLISH:-}"
    CONTAINER_ENGINE="${TEST_ENGINE:-docker}"
    unset _CONTAINER_ENGINE_LOADED CONTAINER_ENGINE_TARGET
    prepare_agent_image_transport
    if [[ "$IMAGE_MODE" == prebuilt ]]; then
        echo "$AGENT_IMAGE"
    else
        deliver_agent_image "${PUBLISH_IMAGE:-openshell/agent-gator:test}"
        echo "$SANDBOX_FROM"
    fi
)

expect_failure() {
    if "$@" > "$tmp/out" 2> "$tmp/error"; then
        fail 'expected failure'
    fi
}

TEST_CLUSTER=local run_transport > "$tmp/out"
grep -Fq 'k3d image import --cluster local openshell/agent-gator:test' "$CALLS"
grep -Fxq 'openshell/agent-gator:test' "$tmp/out"
echo 'ok - Kubernetes local import targets the explicit k3d cluster'

TEST_PUBLISH=registry.test/team/gator:tooling run_transport > "$tmp/out"
grep -Fq 'docker push registry.test/team/gator:tooling' "$CALLS"
grep -Fxq "registry.test/team/gator@sha256:$TEST_DIGEST" "$tmp/out"
echo 'ok - registry delivery resolves a pinned digest'
TEST_PUBLISH=docker.io/team/gator:tooling TEST_INSPECT_REPOSITORY=team/gator \
    run_transport > "$tmp/out"
grep -Fxq "docker.io/team/gator@sha256:$TEST_DIGEST" "$tmp/out"
echo 'ok - Docker Hub digest normalization preserves the explicit registry'

: > "$CALLS"
pushed_digest="sha256:$(printf 'b%.0s' {1..64})"
TEST_ENGINE=podman TEST_PUBLISH=registry.test/team/gator:tooling \
    TEST_PUSH_DIGEST="$pushed_digest" run_transport > "$tmp/out"
grep -Fxq "registry.test/team/gator@$pushed_digest" "$tmp/out"
grep -Fq 'push --digestfile ' "$CALLS"
if grep -Fq 'image inspect' "$CALLS"; then
    fail 'Podman registry delivery used the local image digest'
fi
TEST_ENGINE=podman TEST_PUBLISH=registry.test/team/gator:tooling \
    TEST_PUSH_DIGEST=malformed expect_failure run_transport
TEST_ENGINE=podman TEST_PUBLISH=registry.test/team/gator:tooling \
    TEST_SKIP_DIGEST=1 expect_failure run_transport
TEST_ENGINE=podman TEST_PUBLISH=registry.test/team/gator:tooling \
    TEST_PUSH_STATUS=1 expect_failure run_transport
echo 'ok - Podman uses the pushed manifest digest and rejects missing or invalid digests'

: > "$CALLS"
TEST_IMAGE="registry.test/team/gator@sha256:$TEST_DIGEST" run_transport > "$tmp/out"
[[ ! -s "$CALLS" ]] || fail 'prebuilt path contacted local image/cluster tools'
echo 'ok - prebuilt path needs no local image engine or kube context'

expect_failure run_transport
grep -Fq 'Kubernetes needs' "$tmp/error"
TEST_CLUSTER=local TEST_CONTEXT=remote expect_failure run_transport
TEST_CLUSTER=missing expect_failure run_transport
TEST_CLUSTER=local TEST_IMPORT_STATUS=1 expect_failure run_transport
TEST_CLUSTER=local TEST_ENGINE=podman expect_failure run_transport
TEST_CLUSTER=local TEST_PUBLISH=registry.test/team/gator:tag expect_failure run_transport
TEST_CLUSTER=local TEST_IMAGE="registry.test/team/gator@sha256:$TEST_DIGEST" expect_failure run_transport
TEST_IMAGE=registry.test/team/gator:latest expect_failure run_transport
TEST_PUBLISH=registry.test/team/gator:tag TEST_PUSH_STATUS=1 expect_failure run_transport
TEST_PUBLISH=registry.test/team/gator:tag TEST_INSPECT_REPOSITORY=other.test/gator expect_failure run_transport
TEST_PUBLISH='implicit-tag' expect_failure run_transport
TEST_PUBLISH=implicit/repository:tag expect_failure run_transport
TEST_DRIVER=windows expect_failure run_transport
echo 'ok - ambiguous targets, conflicting options, and failed delivery fail closed'

TEST_DRIVER=docker run_transport > "$tmp/out"
grep -Fxq 'openshell/agent-gator:test' "$tmp/out"
echo 'ok - Docker delivery retains the local-engine path'
TEST_DRIVER=podman TEST_ENGINE=podman run_transport > "$tmp/out"
grep -Fxq 'openshell/agent-gator:test' "$tmp/out"
echo 'ok - Podman delivery retains the local-engine path'
TEST_DRIVER=vm run_transport > "$tmp/out"
grep -Fxq 'openshell/agent-gator:test' "$tmp/out"
TEST_DRIVER=vm TEST_ENGINE=podman TEST_DOCKER_INFO=1 run_transport > "$tmp/out"
grep -Fxq 'openshell/agent-gator:test' "$tmp/out"
echo 'ok - VM delivery builds into the engine the driver reads'
TEST_DRIVER=vm TEST_ENGINE=podman expect_failure run_transport
grep -Fq 'does not read' "$tmp/error"
TEST_DRIVER=vm TEST_ENGINE=docker TEST_DOCKER_INFO=1 expect_failure run_transport
TEST_DRIVER=vm TEST_DOCKER_INFO=1 TEST_PODMAN_INFO=1 expect_failure run_transport
grep -Fq 'running Docker or Podman' "$tmp/error"
echo 'ok - VM delivery refuses an engine whose store the driver does not read'
TEST_DRIVER=vm TEST_DOCKER_CONTEXT_HOST=unix://$tmp/other.sock expect_failure run_transport
grep -Fq "does not resolve to the VM driver's default socket" "$tmp/error"
TEST_DRIVER=vm TEST_DOCKER_CONTEXT_HOST=tcp://10.0.0.5:2375 expect_failure run_transport
DOCKER_HOST=unix://$tmp/other.sock TEST_DRIVER=vm expect_failure run_transport
grep -Fq 'DOCKER_HOST redirects' "$tmp/error"
DOCKER_HOST=unix://$tmp/other.sock TEST_DRIVER=vm TEST_ENGINE=docker expect_failure run_transport
CONTAINER_HOST=unix://$tmp/other.sock TEST_DRIVER=vm TEST_ENGINE=podman TEST_DOCKER_INFO=1 expect_failure run_transport
grep -Fq 'CONTAINER_HOST redirects' "$tmp/error"
echo 'ok - VM delivery refuses a redirected launcher endpoint'
# A Docker context whose socket cannot be resolved must not match an unresolvable driver socket.
TEST_DRIVER=vm TEST_DRIVER_SOCKET_MISSING=1 TEST_DOCKER_CONTEXT_HOST=unix://$tmp/missing.sock expect_failure run_transport
TEST_DRIVER=vm TEST_DRIVER_SOCKET_MISSING=1 expect_failure run_transport
grep -Fq "does not resolve to the VM driver's default socket" "$tmp/error"
# A launcher-only override cannot redefine the driver's default socket.
VM_DRIVER_DOCKER_SOCKET=$tmp/other.sock TEST_DRIVER=vm TEST_DOCKER_CONTEXT_HOST=unix://$tmp/other.sock expect_failure run_transport
echo 'ok - VM delivery requires both Docker sockets to resolve to the driver default'
# Podman: a named connection, an explicit default, or a non-machine saved default is refused.
CONTAINER_CONNECTION=work TEST_DRIVER=vm TEST_ENGINE=podman TEST_DOCKER_INFO=1 expect_failure run_transport
grep -Fq 'CONTAINER_CONNECTION selects' "$tmp/error"
TEST_DRIVER=vm TEST_ENGINE=podman TEST_DOCKER_INFO=1 TEST_PODMAN_REMOTE=true \
    TEST_PODMAN_CONNECTIONS='[{"Name":"build","Default":true,"IsMachine":false}]' expect_failure run_transport
grep -Fq 'not a Podman machine' "$tmp/error"
TEST_DRIVER=vm TEST_ENGINE=podman TEST_DOCKER_INFO=1 TEST_PODMAN_REMOTE=true \
    TEST_PODMAN_CONNECTIONS='[{"Name":"build","Default":false,"IsMachine":true}]' expect_failure run_transport
TEST_DRIVER=vm TEST_ENGINE=podman TEST_DOCKER_INFO=1 TEST_PODMAN_REMOTE=unknown expect_failure run_transport
grep -Fq 'cannot determine' "$tmp/error"
TEST_DRIVER=vm TEST_ENGINE=podman TEST_DOCKER_INFO=1 TEST_PODMAN_REMOTE=true \
    TEST_PODMAN_CONNECTIONS='[{"Name":"podman-machine-default","Default":true,"IsMachine":true}]' run_transport > "$tmp/out"
grep -Fxq 'openshell/agent-gator:test' "$tmp/out"
echo 'ok - VM delivery refuses a Podman endpoint the driver does not follow'
DOCKER_HOST=unix://$tmp/other.sock TEST_DRIVER=vm TEST_PUBLISH=registry.test/team/gator:tooling run_transport > "$tmp/out"
echo 'ok - VM registry delivery ignores a redirected endpoint'
TEST_DRIVER=vm TEST_ENGINE=podman TEST_PUBLISH=registry.test/team/gator:tooling run_transport > "$tmp/out"
echo 'ok - VM registry builds may use either engine'
