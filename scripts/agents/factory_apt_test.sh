#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Exercise the real image inputs without a gateway or container engine.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
PAYLOAD_PARENT="$(mktemp -d)"
trap 'rm -rf "$PAYLOAD_PARENT"' EXIT
fail() { echo "error: $*" >&2; exit 1; }
source "$SCRIPT_DIR/image.sh"

base="$SCRIPT_DIR/factory-base.Dockerfile"
gator="$ROOT_DIR/.agents/agents/gator/Dockerfile"
labeler="$ROOT_DIR/.agents/agents/labeler/Dockerfile"
grep -Eq '^FROM docker\.io/library/ubuntu:24\.04@sha256:[a-f0-9]{64} AS factory-base$' "$base"
ubuntu_from="$(awk '$1 == "FROM" { print "FROM", $2; exit }' "$base")"
cp "$gator" "$PAYLOAD_PARENT/gator"
if [[ -f "$labeler" || -f "${labeler%/*}/agent.yaml" ]]; then
    cp "$labeler" "$PAYLOAD_PARENT/labeler"
else
    # Checkouts predating the sandbox labeler still exercise the adapter.
    printf '%s\n' "$ubuntu_from" 'RUN apt-get update && apt-get install -y gh' > "$PAYLOAD_PARENT/labeler"
fi
stage_factory_apt "$gator" "$PAYLOAD_PARENT/gator"
stage_factory_apt "$labeler" "$PAYLOAD_PARENT/labeler"

for file in "$PAYLOAD_PARENT/gator" "$PAYLOAD_PARENT/labeler"; do
    grep -Eq 'https://snapshot\.ubuntu\.com/ubuntu/[0-9]{8}T[0-9]{6}Z/' "$file"
    grep -Fq 'Suites: noble noble-updates noble-security' "$file"
    grep -Fq 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' "$file"
    awk '/snapshot.ubuntu.com/ { snapshot++ } /apt-get/ && !snapshot { exit 1 }
         END { if (snapshot != 1) exit 1 }' "$file"
    if grep -Eq 'deb.nodesource.com/setup_|cli.github.com/packages stable|archive.ubuntu.com|security.ubuntu.com' "$file"; then
        fail "live repository in $file"
    fi
done
grep -Fxq 'FROM factory-base AS system' "$PAYLOAD_PARENT/gator"
grep -Fxq 'FROM factory-base' "$PAYLOAD_PARENT/labeler"
grep -Eq 'apt-get install .* gh( |$)' "$PAYLOAD_PARENT/labeler"
if grep -Fq 'CODEX_VERSION' "$PAYLOAD_PARENT/labeler"; then fail 'Gator tools leaked into labeler'; fi
echo 'ok - factory images inherit one signed snapshot before apt runs'

cp "$gator" "$PAYLOAD_PARENT/custom"
stage_factory_apt "$PAYLOAD_PARENT/custom/Dockerfile" "$PAYLOAD_PARENT/custom"
cmp "$gator" "$PAYLOAD_PARENT/custom"
printf 'FROM docker.io/library/ubuntu:24.04@sha256:%064d\n' 0 > "$PAYLOAD_PARENT/mismatch"
printf '%s\n' "$ubuntu_from" 'FROM ubuntu:latest' > "$PAYLOAD_PARENT/extra-stage"
for bad in mismatch extra-stage; do
    if (stage_factory_apt "$labeler" "$PAYLOAD_PARENT/$bad") 2>"$PAYLOAD_PARENT/error"; then
        fail "accepted unexpected labeler base ($bad)"
    fi
    grep -Fq 'matching the pinned Ubuntu factory base' "$PAYLOAD_PARENT/error"
done
echo 'ok - custom images stay untouched and unexpected labeler bases are rejected'
