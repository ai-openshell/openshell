#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# First-class Kubernetes image mounts — narrated user walkthrough.
# See README.md for gateway requirements and the operator admission rule.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE=${WORKSPACE:-default}
SANDBOX_NAME=${SANDBOX_NAME:-imgmnt-$$}
MAX_SANDBOX_NAME_LEN=19
KEEP_SANDBOX=${KEEP_SANDBOX:-0}
DEMO_INTERACTIVE=${DEMO_INTERACTIVE:-1}
DEMO_PAUSE=${DEMO_PAUSE:-1}

if (( ${#SANDBOX_NAME} > MAX_SANDBOX_NAME_LEN )); then
    printf 'SANDBOX_NAME is %s characters; OpenShell allows at most %s. Choose a shorter name and retry.\n' \
        "${#SANDBOX_NAME}" "$MAX_SANDBOX_NAME_LEN" >&2
    exit 1
fi

PRIMARY_IMAGE="mirror.gcr.io/library/alpine:3.21@sha256:ce64758a109eb420d874a118f87920e625e12d3634e03b4a5573fd9f6e5d3507"
MOUNT_IMAGE="mirror.gcr.io/library/alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8"
MOUNT_TARGET="/opt/agent-tools"

OPEN=(openshell --workspace "$WORKSPACE")
POLICY_FILE=""
SANDBOX_CREATED=0

cleanup() {
    local status=$?
    trap - EXIT

    if [[ -n "$POLICY_FILE" ]]; then
        rm -f "$POLICY_FILE"
    fi

    if [[ "$SANDBOX_CREATED" == "1" ]]; then
        if [[ "$KEEP_SANDBOX" == "1" ]]; then
            printf '\nKeeping sandbox %q in workspace %q.\n' "$SANDBOX_NAME" "$WORKSPACE"
        else
            printf '\nCleaning up sandbox %q...\n' "$SANDBOX_NAME"
            "${OPEN[@]}" sandbox delete "$SANDBOX_NAME" >/dev/null 2>&1 || true
        fi
    fi

    exit "$status"
}
trap cleanup EXIT

step() {
    printf '\n▸ %s\n' "$1"
    if [[ "$DEMO_INTERACTIVE" == "1" && -t 0 ]]; then
        read -r -p '  Press Enter to continue...' _ || true
    elif [[ "$DEMO_PAUSE" != "0" ]]; then
        sleep "$DEMO_PAUSE"
    fi
}

print_command() {
    local -a args=("$@")
    local prefix_count=5
    local index arg group

    # Keep the executable, workspace, resource, and action together.
    if [[ "${args[4]}" == "exec" ]]; then
        prefix_count=6
    fi

    printf '\n$'
    for ((index = 0; index < prefix_count; index += 1)); do
        printf ' %q' "${args[index]}"
    done

    for ((index = prefix_count; index < ${#args[@]};)); do
        arg="${args[index]}"
        if [[ "$arg" == "--" ]]; then
            group="--"
            index=$((index + 1))
            while ((index < ${#args[@]})); do
                group+=" $(printf '%q' "${args[index]}")"
                index=$((index + 1))
            done
        elif [[ "$arg" == --* ]]; then
            group="$(printf '%q' "$arg")"
            index=$((index + 1))
            if ((index < ${#args[@]})) && [[ "${args[index]}" != --* ]]; then
                group+=" $(printf '%q' "${args[index]}")"
                index=$((index + 1))
            fi
        else
            group="$(printf '%q' "$arg")"
            index=$((index + 1))
        fi
        printf ' \\\n    %s' "$group"
    done
    printf '\n'
}

run() {
    print_command "$@"
    "$@"
}

capture() {
    local output_name="$1"
    shift
    local output

    print_command "$@"
    output=$("$@")
    printf '  %s\n' "$output"
    printf -v "$output_name" '%s' "$output"
}

for command in openshell mktemp; do
    if ! command -v "$command" >/dev/null 2>&1; then
        printf 'Required command not found: %s\n' "$command" >&2
        exit 1
    fi
done

cat <<EOF
First-class image mounts demo

This walkthrough uses workspace: $WORKSPACE
The selected gateway must be Kubernetes-backed, advertise image-mount support,
and have an operator admission rule for the exact mirror.gcr.io Alpine 3.22
digest used below. The cluster must be able to pull both public images.
See the README.md alongside this script for local gateway setup details.
EOF

if ! "${OPEN[@]}" sandbox list --page-size 1 >/dev/null 2>&1; then
    printf '\nNo reachable active OpenShell gateway. This demo does not start a gateway or port-forward.\n' >&2
    printf 'Follow %s/README.md to start the local Kubernetes gateway, then retry.\n' "$SCRIPT_DIR" >&2
    exit 1
fi

if "${OPEN[@]}" sandbox get "$SANDBOX_NAME" >/dev/null 2>&1; then
    printf '\nSandbox %q already exists in workspace %q. Set SANDBOX_NAME to a different name and retry.\n' \
        "$SANDBOX_NAME" "$WORKSPACE" >&2
    exit 1
fi

POLICY_FILE=$(mktemp)
cat >"$POLICY_FILE" <<'EOF'
version: 1
filesystem_policy:
  include_workdir: true
  read_only: [/bin, /usr, /lib, /lib64, /proc, /dev/urandom, /app, /etc, /var/log]
  # This explicit grant lets the demo show that the image volume itself is
  # still read-only. In a real sandbox, grant only the access the workload needs.
  read_write: [/sandbox, /tmp, /dev/null, /opt/agent-tools]
landlock:
  compatibility: best_effort
process:
  run_as_user: sandbox
  run_as_group: sandbox
network_policies: {}
EOF

step '1/4 — Start the sandbox from the application image'
printf 'The workload starts from Alpine 3.21. The tools image is attached at %s; it does not replace the workload image.\n' \
    "$MOUNT_TARGET"
SANDBOX_CREATED=1
run "${OPEN[@]}" sandbox create \
    --name "$SANDBOX_NAME" \
    --from "$PRIMARY_IMAGE" \
    --image-mount "image=$MOUNT_IMAGE,target=$MOUNT_TARGET" \
    --policy "$POLICY_FILE" \
    --no-auto-providers \
    --no-tty \
    --detach \
    -- sleep infinity

step '2/4 — Check the application image'
printf 'Read the release file from the sandbox root filesystem:\n'
capture PRIMARY_RELEASE "${OPEN[@]}" sandbox exec "$SANDBOX_NAME" --no-tty -- /bin/cat /etc/alpine-release
if [[ "$PRIMARY_RELEASE" != 3.21.* ]]; then
    printf 'Expected the primary Alpine image to report 3.21.x; got %q.\n' "$PRIMARY_RELEASE" >&2
    exit 1
fi

step '3/4 — Use a file from the attached image'
printf 'Read the same path from the attached Alpine 3.22 image:\n'
capture MOUNT_RELEASE "${OPEN[@]}" sandbox exec "$SANDBOX_NAME" --no-tty -- \
    "$MOUNT_TARGET/bin/busybox" cat "$MOUNT_TARGET/etc/alpine-release"
if [[ "$MOUNT_RELEASE" != 3.22.* ]]; then
    printf 'Expected the mounted Alpine image to report 3.22.x; got %q.\n' "$MOUNT_RELEASE" >&2
    exit 1
fi

step '4/4 — Verify the mounted image rejects writes'
printf 'The demo policy grants access to the mount path. Now try creating a file in the source image:\n'
print_command "${OPEN[@]}" sandbox exec "$SANDBOX_NAME" --no-tty -- /bin/sh -s
"${OPEN[@]}" sandbox exec "$SANDBOX_NAME" --no-tty -- /bin/sh -s <<'EOF'
set -eu
error_file=/tmp/image-mount-write-error
if /opt/agent-tools/bin/busybox touch /opt/agent-tools/tmp/.openshell-image-mount-write-check 2>"$error_file"; then
    echo 'Unexpectedly wrote to the image mount.' >&2
    exit 1
fi
if ! /bin/grep -q 'Read-only file system' "$error_file"; then
    /bin/cat "$error_file" >&2
    echo 'The write failed for a reason other than the read-only image mount.' >&2
    exit 1
fi
printf 'Write rejected by the mounted image: '
/bin/cat "$error_file"
EOF

printf '\nWalkthrough complete. The sandbox used Alpine 3.21 as its workload and Alpine 3.22 as a separately mounted, read-only image.\n'
if [[ "$KEEP_SANDBOX" == "1" ]]; then
    printf 'The sandbox will remain available for inspection.\n'
else
    printf 'The demo will delete sandbox %q when it exits. Set KEEP_SANDBOX=1 to keep it.\n' "$SANDBOX_NAME"
fi
