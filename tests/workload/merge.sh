#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
empty_config=$(mktemp -d)
trap 'rm -rf "$empty_config"' EXIT

publish_once() {
  local ref=$1 error
  shift
  if error=$(docker buildx imagetools inspect --raw "$ref" 2>&1 >/dev/null); then
    echo "Keeping published $ref"
  elif [[ "$error" == *"$ref: not found"* || "$error" == *"manifest unknown"* ]]; then
    docker buildx imagetools create -t "$ref" "$@"
  else
    echo "$error" >&2
    exit 1
  fi
}

# Publish every index even if a new package is still private.
refs=()
failed=0
while (( $# )); do
  refs+=("$1")
  publish_once "$1" "$1-amd64" "$1-arm64"
  publish_once "$2" "$1"
  for ref in "$1" "$2"; do
    if ! docker --config "$empty_config" buildx imagetools inspect --raw "$ref" |
      jq -e '[.manifests[].platform | select(.os == "linux").architecture] |
        contains(["amd64", "arm64"])'; then
      echo "::error::Cannot read both Linux platforms anonymously at $ref. Check GHCR package visibility is public." >&2
      failed=1
    fi
  done
  shift 2
done
(( failed == 0 )) || exit 1

# A rerun of an older commit must not move latest backwards.
if [[ ${GITHUB_REF:-} == refs/heads/main ]]; then
  head=$(git ls-remote --exit-code origin refs/heads/main | cut -f1)
  if [[ "$head" == "$GITHUB_SHA" ]]; then
    for ref in "${refs[@]}"; do
      docker buildx imagetools create -t "${ref%:*}:latest" "$ref"
    done
  fi
fi
