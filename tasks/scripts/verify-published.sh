#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0

# Verify a published OpenShell release from its public channels, as a user
# would fetch it: the GitHub release assets, the Quay images and the Helm charts
# on Quay. It never reads workflow artifacts.
#
#   verify-published.sh <assets|images|charts|all> --channel <dev|prerelease|stable> --tag <tag>
#       [--source-sha <sha>] [--repository <owner/repo>] [--registry <registry>]
#   verify-published.sh asset-list    # print the expected release assets
#
# The tag is `dev` for the dev channel and the Git tag (v0.1.2-pre.3, v0.1.2)
# otherwise. Without --source-sha, the tag's commit is read from the public
# repository; with it, the tag must point at that commit.
#
# The expected asset list comes from the GitHub Release step of
# release-publish.yml (--publish-workflow overrides the path). Release Dev
# publishes the same list; test-verify-published.sh keeps the two in step.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

COMPONENTS=(gateway sandbox supervisor)
CHARTS=(openshell openshell-workspace)
PLATFORMS=(linux/amd64 linux/arm64)

usage() {
  cat >&2 <<'EOF'
Usage: verify-published.sh <assets|images|charts|all> --channel <dev|prerelease|stable> --tag <tag>
           [--source-sha <sha>] [--repository <owner/repo>] [--registry <registry>]
       verify-published.sh asset-list [--publish-workflow <path>]
EOF
  exit 2
}

CHECK=${1:-}
[[ "${CHECK}" =~ ^(assets|images|charts|all|asset-list)$ ]] || usage
shift
CHANNEL=""
TAG=""
SOURCE_SHA=""
REPOSITORY="ai-openshell/openshell"
REGISTRY="quay.io/ai-openshell"
PUBLISH_WORKFLOW="${REPO_ROOT}/.github/workflows/release-publish.yml"
while [[ $# -gt 0 ]]; do
  [[ $# -ge 2 ]] || usage
  case "$1" in
    --channel) CHANNEL=$2 ;;
    --tag) TAG=$2 ;;
    --source-sha) SOURCE_SHA=$2 ;;
    --repository) REPOSITORY=$2 ;;
    --registry) REGISTRY=$2 ;;
    --publish-workflow) PUBLISH_WORKFLOW=$2 ;;
    *) usage ;;
  esac
  shift 2
done

# Assets the GitHub Release step publishes, one per line.
asset_names() {
  yq -r '.jobs.release.steps[] | select(.name == "Create GitHub Release") | .with.files' "$1" |
    sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' -e 's#^release/##'
}

if [[ "${CHECK}" == asset-list ]]; then
  asset_names "${PUBLISH_WORKFLOW}"
  exit 0
fi

FAILURES=0
SUMMARY=()

fail() {
  FAILURES=$((FAILURES + 1))
  SUMMARY+=("FAIL ${CURRENT_CHECK}: $*")
  if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
    echo "::error title=verify-published ${CURRENT_CHECK}::$*"
  else
    echo "FAIL: $*" >&2
  fi
}

ok() {
  echo "ok: $*"
}

note() {
  SUMMARY+=("note ${CURRENT_CHECK}: $*")
  echo "note: $*"
}

case "${CHANNEL}" in
  dev)
    [[ "${TAG}" == dev ]] || { echo "The dev channel publishes the dev tag, not ${TAG}" >&2; exit 2; }
    SEMVER=""
    ;;
  prerelease)
    [[ "${TAG}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+-pre\.[1-9][0-9]*)$ ]] || { echo "Not a prerelease tag: ${TAG}" >&2; exit 2; }
    SEMVER=${BASH_REMATCH[1]}
    ;;
  stable)
    [[ "${TAG}" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]] || { echo "Not a stable tag: ${TAG}" >&2; exit 2; }
    SEMVER=${BASH_REMATCH[1]}
    ;;
  *) usage ;;
esac

WORKDIR=$(mktemp -d)
trap 'rm -rf "${WORKDIR}"' EXIT

# The commit the public tag points at, peeled from an annotated tag.
CURRENT_CHECK=tag
tag_refs=$(git ls-remote "https://github.com/${REPOSITORY}" "refs/tags/${TAG}" "refs/tags/${TAG}^{}") || {
  echo "Could not list tags of ${REPOSITORY}" >&2
  exit 1
}
tag_sha=$(awk -v peeled="refs/tags/${TAG}^{}" '$2 == peeled { print $1; found = 1 } END { if (!found) exit 1 }' <<<"${tag_refs}" ||
  awk -v ref="refs/tags/${TAG}" '$2 == ref { print $1 }' <<<"${tag_refs}")
if [[ -z "${tag_sha}" ]]; then
  echo "Tag ${TAG} is not published in ${REPOSITORY}" >&2
  exit 1
fi
if [[ -z "${SOURCE_SHA}" ]]; then
  SOURCE_SHA=${tag_sha}
elif [[ "${SOURCE_SHA}" != "${tag_sha}" ]]; then
  fail "tag ${TAG} points at ${tag_sha}, not ${SOURCE_SHA}"
fi
echo "Verifying ${CHANNEL} ${TAG} (${SEMVER:-dev}) at ${SOURCE_SHA}"

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum -- "$1" | awk '{ print $1 }'
  else
    shasum -a 256 -- "$1" | awk '{ print $1 }'
  fi
}

# Whether a --version string is the one this release should embed.
expected_version() {
  local version=$1
  if [[ "${CHANNEL}" != dev ]]; then
    [[ "${version}" == "${SEMVER}" ]]
    return
  fi
  # Dev builds are X.Y.Z-dev.N+g<abbreviated sha>.
  [[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+-dev\.[0-9]+\+g([0-9a-f]{7,40})$ ]] &&
    [[ "${SOURCE_SHA}" == "${BASH_REMATCH[1]}"* ]]
}

# Target triple prefix of binaries this host can run.
native_target() {
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) echo x86_64-unknown-linux- ;;
    Linux/aarch64 | Linux/arm64) echo aarch64-unknown-linux- ;;
    Darwin/arm64) echo aarch64-apple-darwin ;;
  esac
}

check_assets() {
  CURRENT_CHECK=assets
  if [[ "${CHANNEL}" == prerelease ]]; then
    note "prereleases publish no GitHub release assets"
    return
  fi

  local names dir name url base
  names=$(asset_names "${PUBLISH_WORKFLOW}")
  [[ -n "${names}" ]] || { fail "no assets listed in ${PUBLISH_WORKFLOW}"; return; }
  dir="${WORKDIR}/assets"
  mkdir -p "${dir}"
  base="https://github.com/${REPOSITORY}/releases/download/${TAG}"

  while read -r name; do
    url="${base}/${name}"
    if curl -fsSL --retry 3 --retry-all-errors -o "${dir}/${name}" "${url}"; then
      ok "downloaded ${name}"
    else
      fail "${name} is not downloadable from ${url}"
      rm -f "${dir}/${name}"
    fi
  done <<<"${names}"

  # Every tarball appears in exactly one checksum file. Releases published by
  # older workflows also list assets that have since moved out of this list.
  local listed="${WORKDIR}/checksums"
  : >"${listed}"
  while read -r name; do
    [[ "${name}" == *-checksums-sha256.txt && -f "${dir}/${name}" ]] || continue
    awk -v file="${name}" 'NF { sub(/^\*/, "", $2); print $2, $1, file }' "${dir}/${name}" >>"${listed}"
  done <<<"${names}"
  local duplicates
  duplicates=$(awk '{ print $1 }' "${listed}" | sort | uniq -d)
  [[ -z "${duplicates}" ]] || fail "listed in more than one checksum file: ${duplicates//$'\n'/ }"
  local entry_name expected others=""
  while read -r entry_name _; do
    [[ -n "${entry_name}" ]] || continue
    grep -qxF "${entry_name}" <<<"${names}" || others+=" ${entry_name}"
  done <"${listed}"
  [[ -z "${others}" ]] || note "checksum files also list assets outside the expected list:${others}"

  local actual native extract version_line binary version tarballs_checked=0 binaries_checked=0
  native=$(native_target)
  while read -r name; do
    [[ "${name}" == *.tar.gz ]] || continue
    expected=$(awk -v file="${name}" '$1 == file { print $2; exit }' "${listed}")
    if [[ -z "${expected}" ]]; then
      fail "${name} is in no checksum file"
    elif [[ -f "${dir}/${name}" ]]; then
      actual=$(sha256 "${dir}/${name}")
      if [[ "${actual}" == "${expected}" ]]; then
        ok "${name} matches its checksum"
      else
        fail "${name} has sha256 ${actual}; its checksum file says ${expected}"
      fi
    fi
    tarballs_checked=$((tarballs_checked + 1))

    [[ -n "${native}" && "${name}" == *"-${native}"* && -f "${dir}/${name}" ]] || continue
    extract="${dir}/${name%.tar.gz}"
    mkdir -p "${extract}"
    if ! tar -xzf "${dir}/${name}" -C "${extract}"; then
      fail "${name} does not extract"
      continue
    fi
    for binary in "${extract}"/*; do
      [[ -f "${binary}" && -x "${binary}" ]] || continue
      binaries_checked=$((binaries_checked + 1))
      if ! version_line=$("${binary}" --version 2>&1 | head -n 1); then
        fail "$(basename "${binary}") from ${name} failed to run --version: ${version_line}"
        continue
      fi
      version=${version_line##* }
      if [[ "${version_line}" == "$(basename "${binary}") ${version}" ]] && expected_version "${version}"; then
        ok "$(basename "${binary}") from ${name} reports ${version}"
      else
        fail "$(basename "${binary}") from ${name} reports '${version_line}', expected ${SEMVER:-a dev build of ${SOURCE_SHA}}"
      fi
    done
  done <<<"${names}"

  [[ "${tarballs_checked}" -gt 0 ]] || fail "the asset list has no tarballs"
  if [[ "${binaries_checked}" -eq 0 ]]; then
    note "no release binary runs on $(uname -s)/$(uname -m); embedded versions not checked"
  fi
}

# Whether a reference resolves on its registry. Caches results per run.
image_exists() {
  local cache="${WORKDIR}/existing-images"
  touch "${cache}"
  grep -qxF "$1" "${cache}" && return 0
  docker buildx imagetools inspect --raw "$1" >/dev/null 2>&1 || return 1
  echo "$1" >>"${cache}"
}

check_images() {
  CURRENT_CHECK=images
  local tags component tag ref raw platform revisions
  if [[ "${CHANNEL}" == dev ]]; then
    tags=(dev "${SOURCE_SHA}")
  else
    tags=("${SEMVER}")
  fi
  for component in "${COMPONENTS[@]}"; do
    for tag in "${tags[@]}"; do
      ref="${REGISTRY}/${component}:${tag}"
      if ! raw=$(docker buildx imagetools inspect --raw "${ref}" 2>&1); then
        fail "${ref} is not published: ${raw}"
        continue
      fi
      for platform in "${PLATFORMS[@]}"; do
        if jq -e --arg os "${platform%/*}" --arg arch "${platform#*/}" \
          'any(.manifests[]?.platform; .os == $os and .architecture == $arch)' <<<"${raw}" >/dev/null; then
          ok "${ref} has ${platform}"
        else
          fail "${ref} has no ${platform} image"
        fi
      done

      # BuildKit records the source revision in each platform's provenance.
      if ! raw=$(docker buildx imagetools inspect "${ref}" --format '{{ json .Provenance }}' 2>&1); then
        fail "could not read the provenance of ${ref}: ${raw}"
        continue
      fi
      for platform in "${PLATFORMS[@]}"; do
        revisions=$(jq -r --arg p "${platform}" \
          '[.[$p] // empty | .. | objects | .vcs?.revision? // empty] | unique | join(" ")' <<<"${raw}" 2>/dev/null || true)
        if [[ "${revisions}" == "${SOURCE_SHA}" ]]; then
          ok "${ref} ${platform} was built from ${SOURCE_SHA}"
        elif [[ -z "${revisions}" ]]; then
          fail "${ref} ${platform} records no source revision"
        else
          fail "${ref} ${platform} was built from ${revisions}, not ${SOURCE_SHA}"
        fi
      done
    done
  done
}

# Image references a rendered chart uses: YAML `image:` fields and the
# `*_image` keys of the gateway's TOML configuration.
rendered_images() {
  grep -oE '(^|[[:space:]"-])(image|[A-Za-z_]+_image)[[:space:]]*[:=][[:space:]]*"?[^"[:space:]]+' |
    sed -E 's/^.*(image|_image)[[:space:]]*[:=][[:space:]]*"?//' |
    sort -u
}

check_charts() {
  CURRENT_CHECK=charts
  local versions chart version app_version dest archive metadata rendered refs ref
  local -a set_args
  if [[ "${CHANNEL}" == dev ]]; then
    versions=("0.0.0-dev=dev" "0.0.0-dev.${SOURCE_SHA}=${SOURCE_SHA}")
  else
    versions=("${SEMVER}=${SEMVER}")
  fi
  for chart in "${CHARTS[@]}"; do
    for version in "${versions[@]}"; do
      app_version=${version#*=}
      version=${version%%=*}
      ref="oci://${REGISTRY}/charts/${chart}"
      dest="${WORKDIR}/charts/${chart}-${version}"
      mkdir -p "${dest}"
      if ! metadata=$(helm pull "${ref}" --version "${version}" --destination "${dest}" 2>&1); then
        fail "${ref}:${version} is not published: ${metadata}"
        continue
      fi
      archive=$(find "${dest}" -name '*.tgz' | head -n 1)
      metadata=$(helm show chart "${archive}")
      if [[ "$(yq -r .version <<<"${metadata}")" == "${version}" &&
        "$(yq -r .appVersion <<<"${metadata}")" == "${app_version}" ]]; then
        ok "${chart}:${version} has appVersion ${app_version}"
      else
        fail "${chart}:${version} is version $(yq -r .version <<<"${metadata}") with appVersion $(yq -r .appVersion <<<"${metadata}"), expected ${version} with ${app_version}"
      fi

      # Rendering needs no cluster; skip the check that one serves Agent Sandbox.
      set_args=()
      [[ "${chart}" == openshell ]] && set_args=(--set agentSandbox.preflight.enabled=false)
      if ! rendered=$(helm template verify-published "${archive}" "${set_args[@]}" 2>&1); then
        fail "${chart}:${version} does not render: ${rendered}"
        continue
      fi
      refs=$(rendered_images <<<"${rendered}" || true)
      if [[ -z "${refs}" ]]; then
        note "${chart}:${version} renders no image references"
        continue
      fi
      while read -r ref; do
        if image_exists "${ref}"; then
          ok "${chart}:${version} references ${ref}, which exists"
        else
          fail "${chart}:${version} references ${ref}, which is not published"
        fi
      done <<<"${refs}"
    done
  done
}

case "${CHECK}" in
  assets) check_assets ;;
  images) check_images ;;
  charts) check_charts ;;
  all)
    check_assets
    check_images
    check_charts
    ;;
esac

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  {
    echo "### Published ${CHECK} for ${CHANNEL} ${TAG}"
    echo
    if [[ ${#SUMMARY[@]} -eq 0 ]]; then
      echo "All ${CHECK} checks passed for \`${SOURCE_SHA}\`."
    else
      printf -- '- %s\n' "${SUMMARY[@]}"
    fi
  } >>"${GITHUB_STEP_SUMMARY}"
fi

if [[ "${FAILURES}" -gt 0 ]]; then
  echo "${FAILURES} published-artifact check(s) failed for ${CHANNEL} ${TAG}." >&2
  exit 1
fi
echo "Published ${CHECK} verified for ${CHANNEL} ${TAG}."
