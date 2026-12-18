#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0

# Verify a published OpenShell release from the public channels a user installs
# from: GitHub release assets, Quay images and Quay Helm charts. It never reads
# workflow artifacts.
#
#   verify-published.sh <dev|prerelease|stable> <tag> [source-sha]
#
# The tag is `dev` for the dev channel, otherwise the Git tag (v0.1.2-pre.3,
# v0.1.2). The source commit defaults to the tag's commit; when given, the tag
# must point at it.

set -euo pipefail
shopt -s nullglob

CHANNEL=${1:-}
TAG=${2:-}
SHA=${3:-}
REPO=ai-openshell/openshell
REGISTRY=quay.io/ai-openshell
failed=0
fail() {
  echo "::error::$*"
  failed=1
}

# ls-remote lists the peeled commit of an annotated tag last.
tag_sha=$(git ls-remote "https://github.com/${REPO}" "refs/tags/${TAG}" "refs/tags/${TAG}^{}" | tail -n 1 | cut -f1)
[[ -n "${tag_sha}" ]] || { echo "Tag ${TAG} is not published in ${REPO}" >&2; exit 1; }
if [[ -z "${SHA}" ]]; then
  SHA=${tag_sha}
elif [[ "${SHA}" != "${tag_sha}" ]]; then
  fail "tag ${TAG} points at ${tag_sha}, not ${SHA}"
fi

# Chart version=appVersion pairs; the appVersion is also the image tag.
if [[ "${CHANNEL}/${TAG}" == dev/dev ]]; then
  versions=("0.0.0-dev=dev" "0.0.0-dev.${SHA}=${SHA}")
  binary_version="[0-9]+\.[0-9]+\.[0-9]+-dev\.[0-9]+\+g${SHA:0:7}[0-9a-f]*"
elif [[ "${CHANNEL}/${TAG}" =~ ^(prerelease/v[0-9]+\.[0-9]+\.[0-9]+-pre\.[1-9][0-9]*|stable/v[0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
  semver=${TAG#v}
  versions=("${semver}=${semver}")
  binary_version=${semver//./\\.}
else
  echo "Usage: verify-published.sh <dev|prerelease|stable> <tag> [source-sha]" >&2
  exit 2
fi
echo "Verifying ${CHANNEL} ${TAG} at ${SHA}"

# Assets: every file the checksum files name must download and match.
# Prereleases publish no GitHub release.
if [[ "${CHANNEL}" != prerelease ]]; then
  dir=$(mktemp -d)
  trap 'rm -rf "${dir}"' EXIT
  fetch() {
    curl -fsSL --retry 3 --retry-all-errors -o "${dir}/$1" \
      "https://github.com/${REPO}/releases/download/${TAG}/$1" || { fail "${TAG} has no asset $1"; return 1; }
  }
  fetch openshell.rb || true
  for component in "" -gateway -sandbox -supervisor -prover; do
    sums="openshell${component}-checksums-sha256.txt"
    fetch "${sums}" || continue
    while read -r _ name; do
      fetch "${name#\*}" || true
    done <"${dir}/${sums}"
    (cd "${dir}" && sha256sum -c "${sums}") || fail "assets do not match ${sums}"
  done

  # Embedded versions of the binaries this host can run.
  case "$(uname -sm)" in
    "Linux x86_64") native='*-x86_64-unknown-linux-*.tar.gz' ;;
    "Darwin arm64") native='*-aarch64-apple-darwin.tar.gz' ;;
    *) native='' ;;
  esac
  if [[ -z "${native}" ]]; then
    echo "Skipping the version check: no release binaries for $(uname -sm)"
  else
    mkdir "${dir}/bin"
    for tarball in "${dir}"/${native}; do
      tar -xzf "${tarball}" -C "${dir}/bin" || fail "$(basename "${tarball}") does not extract"
    done
    binaries=("${dir}/bin"/*)
    [[ ${#binaries[@]} -gt 0 ]] || fail "no release binaries for $(uname -sm)"
    for binary in "${binaries[@]}"; do
      name=$(basename "${binary}")
      got=$("${binary}" --version 2>&1 | head -n 1) || true
      if [[ "${got}" =~ ^${name}\ ${binary_version}$ ]]; then
        echo "${got}"
      else
        fail "${name} reports '${got}', expected ${binary_version}"
      fi
    done
  fi
fi

# Images: each tag covers amd64 and arm64, built from the release commit.
expected=$'linux/amd64 '"${SHA}"$'\nlinux/arm64 '"${SHA}"
for component in gateway sandbox supervisor; do
  for version in "${versions[@]}"; do
    ref="${REGISTRY}/${component}:${version#*=}"
    if ! provenance=$(docker buildx imagetools inspect "${ref}" --format '{{json .Provenance}}' 2>&1); then
      fail "${ref} is not published: ${provenance}"
      continue
    fi
    got=$(jq -r 'to_entries | sort_by(.key)[] | "\(.key) \([.value | .. | .vcs?.revision? // empty] | unique | join(","))"' <<<"${provenance}")
    if [[ "${got}" == "${expected}" ]]; then
      echo "${ref}: linux/amd64 and linux/arm64 built from ${SHA}"
    else
      fail "${ref}: expected linux/amd64 and linux/arm64 built from ${SHA}, got: ${got//$'\n'/; }"
    fi
  done
done

# Charts: the right appVersion, render, and reference published images.
for chart in openshell openshell-workspace; do
  for version in "${versions[@]}"; do
    app=${version#*=}
    version=${version%%=*}
    ref="oci://${REGISTRY}/charts/${chart}"
    if ! metadata=$(helm show chart "${ref}" --version "${version}" 2>&1); then
      fail "${chart}:${version} is not published: ${metadata}"
      continue
    fi
    got=$(yq -r .appVersion <<<"${metadata}")
    [[ "${got}" == "${app}" ]] || fail "${chart}:${version} has appVersion ${got}, expected ${app}"
    # Rendering needs no cluster, so skip the check that one serves Agent Sandbox.
    if ! rendered=$(helm template verify "${ref}" --version "${version}" --set agentSandbox.preflight.enabled=false 2>&1); then
      fail "${chart}:${version} does not render: ${rendered}"
      continue
    fi
    images=$(grep -oE "${REGISTRY}/[a-z0-9._-]+(:[A-Za-z0-9._-]+|@sha256:[0-9a-f]+)" <<<"${rendered}" | sort -u || true)
    [[ -n "${images}" || "${chart}" != openshell ]] || fail "${chart}:${version} renders no OpenShell images"
    for image in ${images}; do
      if docker buildx imagetools inspect --raw "${image}" >/dev/null 2>&1; then
        echo "${chart}:${version} references ${image}"
      else
        fail "${chart}:${version} references ${image}, which is not published"
      fi
    done
  done
done

if [[ "${failed}" -ne 0 ]]; then
  echo "Published artifacts for ${CHANNEL} ${TAG} failed verification." >&2
  exit 1
fi
echo "Published artifacts for ${CHANNEL} ${TAG} verified."
