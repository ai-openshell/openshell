#!/usr/bin/env bash

# SPDX-License-Identifier: Apache-2.0

# Offline tests for verify-published.sh. Stub git, curl, docker and helm
# commands serve a fixture release, then each case breaks one published
# artifact and expects the check to name it.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "${SCRIPT_DIR}/../.." && pwd)
VERIFY="${SCRIPT_DIR}/verify-published.sh"
TEST_DIR=$(mktemp -d)
trap 'rm -rf "${TEST_DIR}"' EXIT

FIXTURE="${TEST_DIR}/fixture"
STUBS="${TEST_DIR}/bin"
mkdir -p "${STUBS}"
export FIXTURE

SHA=0123456789abcdef0123456789abcdef01234567
OTHER_SHA=fedcba9876543210fedcba9876543210fedcba98

# --- Stub commands -----------------------------------------------------------

cat >"${STUBS}/git" <<'EOF'
#!/usr/bin/env bash
[[ "$1" == ls-remote ]] || exit 99
cat "${FIXTURE}/tags"
EOF

cat >"${STUBS}/curl" <<'EOF'
#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out=$2; shift 2 ;;
    -*) shift ;;
    *) url=$1; shift ;;
  esac
done
asset="${FIXTURE}/releases/${url#*/releases/download/}"
[[ -f "${asset}" ]] || { echo "curl: (22) 404" >&2; exit 22; }
cp "${asset}" "${out}"
EOF

# docker buildx imagetools inspect [--raw] <ref> [--format ...]
cat >"${STUBS}/docker" <<'EOF'
#!/usr/bin/env bash
[[ "$1 $2 $3" == "buildx imagetools inspect" ]] || exit 99
shift 3
kind=provenance
for arg in "$@"; do
  case "${arg}" in
    --raw) kind=raw ;;
    --format | '{{ json .Provenance }}') ;;
    *) ref=${arg} ;;
  esac
done
file="${FIXTURE}/registry/${ref//[\/:]/_}.${kind}"
[[ -f "${file}" ]] || { echo "ERROR: ${ref}: not found" >&2; exit 1; }
cat "${file}"
EOF

cat >"${STUBS}/helm" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  pull)
    chart=${2##*/}
    archive="${FIXTURE}/charts/${chart}-$4.tgz"
    [[ -f "${archive}" ]] || { echo "Error: ${2#oci://}:$4: not found" >&2; exit 1; }
    cp "${archive}" "$6/"
    ;;
  show) tar -xzOf "$3" "$(tar -tzf "$3" | grep '/Chart.yaml$')" ;;
  template) tar -xzOf "$3" "$(tar -tzf "$3" | grep '/rendered.yaml$')" ;;
  *) exit 99 ;;
esac
EOF
chmod +x "${STUBS}"/*

# --- Fixture release ---------------------------------------------------------

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum -- "$1" | awk '{ print $1 }'; else shasum -a 256 -- "$1" | awk '{ print $1 }'; fi
}

# A tarball whose binary prints "<name> <version>".
make_tarball() {
  local tarball=$1 version=$2 stage binary
  binary=$(basename "${tarball}" .tar.gz | sed -E 's/-(x86_64|aarch64)-(unknown-linux-(musl|gnu)|apple-darwin)$//')
  stage=$(mktemp -d "${TEST_DIR}/stage.XXXXXX")
  printf '#!/bin/sh\necho "%s %s"\n' "${binary}" "${version}" >"${stage}/${binary}"
  chmod +x "${stage}/${binary}"
  tar -czf "${tarball}" -C "${stage}" "${binary}"
}

# Rewrite every checksum file from the current tarballs.
write_checksums() {
  local dir=$1 tarball binary
  rm -f "${dir}"/*-checksums-sha256.txt
  for tarball in "${dir}"/*.tar.gz; do
    binary=$(basename "${tarball}" .tar.gz | sed -E 's/-(x86_64|aarch64)-(unknown-linux-(musl|gnu)|apple-darwin)$//')
    echo "$(sha256 "${tarball}")  $(basename "${tarball}")" >>"${dir}/${binary}-checksums-sha256.txt"
  done
}

registry_file() {
  echo "${FIXTURE}/registry/${1//[\/:]/_}"
}

publish_image() {
  local ref=$1 revision=$2 platforms=${3:-"amd64 arm64"} arch
  jq -n --arg p "${platforms}" '{
    mediaType: "application/vnd.oci.image.index.v1+json",
    manifests: ([$p | split(" ")[] | {platform: {os: "linux", architecture: .}}]
      + [{platform: {os: "unknown", architecture: "unknown"}}])
  }' >"$(registry_file "${ref}").raw"
  for arch in ${platforms}; do
    jq -n --arg p "linux/${arch}" --arg r "${revision}" \
      '{($p): {SLSA: {runDetails: {metadata: {buildkit_metadata: {vcs: {revision: $r}}}}}}}'
  done | jq -s 'add' >"$(registry_file "${ref}").provenance"
}

publish_chart() {
  local chart=$1 version=$2 app_version=$3 rendered=$4 stage
  stage="${TEST_DIR}/chart-stage/${chart}"
  rm -rf "${stage}"
  mkdir -p "${stage}"
  printf 'apiVersion: v2\nname: %s\nversion: %s\nappVersion: "%s"\n' "${chart}" "${version}" "${app_version}" >"${stage}/Chart.yaml"
  printf '%s\n' "${rendered}" >"${stage}/rendered.yaml"
  tar -czf "${FIXTURE}/charts/${chart}-${version}.tgz" -C "${TEST_DIR}/chart-stage" "${chart}"
}

# make_fixture <channel> <tag> <binary version> <image tags...>
make_fixture() {
  local channel=$1 tag=$2 version=$3 name component image_tag
  shift 3
  rm -rf "${FIXTURE}"
  mkdir -p "${FIXTURE}/releases/${tag}" "${FIXTURE}/registry" "${FIXTURE}/charts"
  printf '%s\trefs/tags/%s\n' "${SHA}" "${tag}" >"${FIXTURE}/tags"
  publish_image nvcr.io/nvidia/base/ubuntu:24.04 "${OTHER_SHA}"
  for image_tag in "$@"; do
    for component in gateway sandbox supervisor; do
      publish_image "quay.io/ai-openshell/${component}:${image_tag}" "${SHA}"
    done
  done

  if [[ "${channel}" != prerelease ]]; then
    while read -r name; do
      case "${name}" in
        *.tar.gz) make_tarball "${FIXTURE}/releases/${tag}/${name}" "${version}" ;;
        *-checksums-sha256.txt) ;;
        *) echo fixture >"${FIXTURE}/releases/${tag}/${name}" ;;
      esac
    done < <("${VERIFY}" asset-list)
    write_checksums "${FIXTURE}/releases/${tag}"
  fi
}

publish_charts() {
  local version=$1 app_version=$2
  publish_chart openshell "${version}" "${app_version}" "$(
    cat <<EOF
image: "quay.io/ai-openshell/gateway:${app_version}"
imagePullPolicy: IfNotPresent
default_image = "nvcr.io/nvidia/base/ubuntu:24.04"
supervisor_image = "quay.io/ai-openshell/supervisor:${app_version}"
supervisor_image_pull_policy = "if_not_present"
EOF
  )"
  publish_chart openshell-workspace "${version}" "${app_version}" "kind: NetworkPolicy"
}

# --- Assertions --------------------------------------------------------------

run_verify() {
  env -u GITHUB_ACTIONS -u GITHUB_STEP_SUMMARY PATH="${STUBS}:${PATH}" "${VERIFY}" "$@" >"${TEST_DIR}/out" 2>&1
}

expect_pass() {
  local description=$1
  shift
  if ! run_verify "$@"; then
    cat "${TEST_DIR}/out" >&2
    echo "FAILED: ${description}: expected success" >&2
    exit 1
  fi
}

expect_fail() {
  local description=$1 pattern=$2
  shift 2
  if run_verify "$@"; then
    cat "${TEST_DIR}/out" >&2
    echo "FAILED: ${description}: expected failure" >&2
    exit 1
  fi
  if ! grep -qE -- "^FAIL: .*${pattern}" "${TEST_DIR}/out"; then
    cat "${TEST_DIR}/out" >&2
    echo "FAILED: ${description}: no failure matching '${pattern}'" >&2
    exit 1
  fi
}

STABLE=(--channel stable --tag v1.2.3)
NATIVE=$(case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) echo x86_64-unknown-linux-musl ;;
  Linux/aarch64 | Linux/arm64) echo aarch64-unknown-linux-musl ;;
  Darwin/arm64) echo aarch64-apple-darwin ;;
  *) echo "Unsupported test host $(uname -s)/$(uname -m)" >&2; exit 1 ;;
esac)

# Release Dev and Publish Release upload the same assets.
diff <("${VERIFY}" asset-list) \
  <(yq -r '.jobs["release-dev"].steps[] | select(.name == "Create / update GitHub Release") | .with.files' \
    "${REPO_ROOT}/.github/workflows/release-dev.yml" | sed -e 's/^[[:space:]]*//' -e '/^$/d' -e 's#^release/##')
"${VERIFY}" asset-list | grep -qx "openshell-prover-x86_64-unknown-linux-musl.tar.gz"

# Stable: everything published correctly.
make_fixture stable v1.2.3 1.2.3 1.2.3
publish_charts 1.2.3 1.2.3
expect_pass "stable release" all "${STABLE[@]}"
expect_pass "stable release with its source commit" all "${STABLE[@]}" --source-sha "${SHA}"
grep -q "^ok: openshell from openshell-${NATIVE}.tar.gz reports 1.2.3$" "${TEST_DIR}/out"
expect_fail "tag at another commit" "points at ${SHA}, not ${OTHER_SHA}" images "${STABLE[@]}" --source-sha "${OTHER_SHA}"

# Assets.
release="${FIXTURE}/releases/v1.2.3"
echo tampered >>"${release}/openshell-sandbox-aarch64-unknown-linux-musl.tar.gz"
expect_fail "checksum drift" "openshell-sandbox-aarch64-unknown-linux-musl.tar.gz has sha256" assets "${STABLE[@]}"
rm "${release}/openshell-sandbox-aarch64-unknown-linux-musl.tar.gz"
expect_fail "missing asset" "openshell-sandbox-aarch64-unknown-linux-musl.tar.gz is not downloadable" assets "${STABLE[@]}"
make_tarball "${release}/openshell-sandbox-aarch64-unknown-linux-musl.tar.gz" 1.2.3
rm "${release}/openshell-prover-checksums-sha256.txt"
expect_fail "missing checksum file" "openshell-prover-checksums-sha256.txt is not downloadable" assets "${STABLE[@]}"
expect_fail "tarball without checksum" "openshell-prover-${NATIVE}.tar.gz is in no checksum file" assets "${STABLE[@]}"
make_tarball "${release}/openshell-${NATIVE}.tar.gz" 1.2.2
write_checksums "${release}"
expect_fail "wrong embedded version" "openshell from openshell-${NATIVE}.tar.gz reports 'openshell 1.2.2', expected 1.2.3" assets "${STABLE[@]}"
make_tarball "${release}/openshell-${NATIVE}.tar.gz" 1.2.3
write_checksums "${release}"
sed -n 1p "${release}/openshell-checksums-sha256.txt" >>"${release}/openshell-gateway-checksums-sha256.txt"
expect_fail "tarball in two checksum files" "listed in more than one checksum file: openshell-" assets "${STABLE[@]}"
write_checksums "${release}"
echo "$(sha256 "${release}/openshell.rb")  openshell-driver-vm-x86_64-unknown-linux-gnu.tar.gz" >>"${release}/openshell-checksums-sha256.txt"
expect_pass "checksum entries for assets an older workflow published" assets "${STABLE[@]}"
grep -q "^note: checksum files also list assets outside the expected list: openshell-driver-vm" "${TEST_DIR}/out"

# Images.
rm "$(registry_file quay.io/ai-openshell/gateway:1.2.3).raw"
expect_fail "unpromoted image" "quay.io/ai-openshell/gateway:1.2.3 is not published" images "${STABLE[@]}"
publish_image quay.io/ai-openshell/sandbox:1.2.3 "${SHA}" amd64
expect_fail "missing architecture" "quay.io/ai-openshell/sandbox:1.2.3 has no linux/arm64 image" images "${STABLE[@]}"
publish_image quay.io/ai-openshell/supervisor:1.2.3 "${OTHER_SHA}"
expect_fail "image from another commit" "supervisor:1.2.3 linux/amd64 was built from ${OTHER_SHA}, not ${SHA}" images "${STABLE[@]}"
echo '{}' >"$(registry_file quay.io/ai-openshell/supervisor:1.2.3).provenance"
expect_fail "image without provenance" "supervisor:1.2.3 linux/arm64 records no source revision" images "${STABLE[@]}"

# Charts.
publish_image quay.io/ai-openshell/gateway:1.2.3 "${SHA}"
publish_image quay.io/ai-openshell/supervisor:1.2.3 "${SHA}"
rm "$(registry_file nvcr.io/nvidia/base/ubuntu:24.04).raw"
expect_fail "chart references a missing image" "openshell:1.2.3 references nvcr.io/nvidia/base/ubuntu:24.04, which is not published" charts "${STABLE[@]}"
publish_image nvcr.io/nvidia/base/ubuntu:24.04 "${OTHER_SHA}"
publish_charts 1.2.3 1.2.2
expect_fail "chart with the wrong appVersion" "openshell:1.2.3 is version 1.2.3 with appVersion 1.2.2, expected 1.2.3 with 1.2.3" charts "${STABLE[@]}"
expect_fail "chart references an unpublished image tag" "references quay.io/ai-openshell/gateway:1.2.2, which is not published" charts "${STABLE[@]}"
rm "${FIXTURE}/charts/openshell-workspace-1.2.3.tgz"
expect_fail "missing chart" "oci://quay.io/ai-openshell/charts/openshell-workspace:1.2.3 is not published" charts "${STABLE[@]}"

# Dev: the dev and commit tags, and the floating and pinned charts.
DEV=(--channel dev --tag dev)
make_fixture dev dev "1.2.4-dev.7+g${SHA:0:9}" dev "${SHA}"
publish_charts 0.0.0-dev dev
publish_charts "0.0.0-dev.${SHA}" "${SHA}"
expect_pass "dev release" all "${DEV[@]}"
publish_image "quay.io/ai-openshell/gateway:${SHA}" "${SHA}" arm64
expect_fail "dev commit tag missing an architecture" "gateway:${SHA} has no linux/amd64 image" images "${DEV[@]}"
rm "${FIXTURE}/charts/openshell-0.0.0-dev.${SHA}.tgz"
expect_fail "missing pinned dev chart" "charts/openshell:0.0.0-dev.${SHA} is not published" charts "${DEV[@]}"
make_tarball "${FIXTURE}/releases/dev/openshell-${NATIVE}.tar.gz" "1.2.4-dev.7+g${OTHER_SHA:0:9}"
write_checksums "${FIXTURE}/releases/dev"
expect_fail "dev binary from another commit" "reports 'openshell 1.2.4-dev.7\+g${OTHER_SHA:0:9}'" assets "${DEV[@]}"

# Prerelease: no GitHub release assets; version-tagged images and charts.
PRE=(--channel prerelease --tag v1.2.4-pre.2)
make_fixture prerelease v1.2.4-pre.2 unused 1.2.4-pre.2
publish_charts 1.2.4-pre.2 1.2.4-pre.2
expect_pass "prerelease" all "${PRE[@]}"
grep -q "^note: prereleases publish no GitHub release assets$" "${TEST_DIR}/out"

# Arguments.
if run_verify all --channel stable --tag v1.2.4-pre.2; then
  echo "FAILED: a prerelease tag was accepted on the stable channel" >&2
  exit 1
fi
if run_verify all --channel dev --tag v1.2.3; then
  echo "FAILED: a version tag was accepted on the dev channel" >&2
  exit 1
fi

echo "verify-published tests passed"
