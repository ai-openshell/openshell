#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

# Fetches the ANS identity extension at a pinned commit and runs its OpenShell
# smoke test. That test downloads the OpenShell release it pins, starts a
# gateway on the Docker driver with the extension registered, creates
# sandboxes, and asserts the identity guarantees described in README.md.

ANS_OPENSHELL_REPO="${ANS_OPENSHELL_REPO:-https://github.com/agentnameservice/ans-openshell.git}"
# The commit is the pin. It is the v0.2.0 release. Git tags can be moved, so
# the tag is named here only for readers.
ANS_OPENSHELL_COMMIT="${ANS_OPENSHELL_COMMIT:-fe5aff24c6968a60f97e2ae9b5630dc48c3b680a}"

usage() {
  cat <<USAGE
usage: $0 [--keep-running|--print-config]

Fetches the ANS identity extension at commit ${ANS_OPENSHELL_COMMIT:0:12} into a
temporary directory and runs its OpenShell smoke test. Arguments are passed
through.

Options:
  --keep-running   Leave the gateway, middleware, receiving service and sandbox
                   running after the checks pass, until Ctrl-C.
  --print-config   Print the rendered gateway and middleware configuration
                   and exit.
  -h, --help       Show this help.

Environment:
  ANS_SMOKE_HOST         Non-loopback IPv4 address of this machine that sandbox
                         containers can reach. Detected when unset.
  ANS_SMOKE_CACHE        Where OpenShell release assets are cached.
  ANS_OPENSHELL_COMMIT   Full commit SHA of the extension to run instead of the
                         pinned one.
  ANS_OPENSHELL_REPO     Git URL of the extension repository.
USAGE
}

for arg in "$@"; do
  case "$arg" in
    --keep-running | --print-config) ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ ! "$ANS_OPENSHELL_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
  echo "ANS_OPENSHELL_COMMIT must be a full 40-character commit SHA" >&2
  exit 2
fi

for cmd in git go docker curl jq ps tar; do
  command -v "$cmd" >/dev/null 2>&1 || {
    echo "missing required command: $cmd" >&2
    exit 1
  }
done

WORK="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK"
}
trap cleanup EXIT
# Bash runs these after the smoke test returns, so the test finishes removing
# its own sandboxes, processes, and keys before its checkout goes.
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

EXTENSION="$WORK/ans-openshell"
echo "INFO fetching the ANS identity extension at $ANS_OPENSHELL_COMMIT"
git -c init.defaultBranch=main init --quiet "$EXTENSION"
git -C "$EXTENSION" remote add origin "$ANS_OPENSHELL_REPO"
git -C "$EXTENSION" fetch --quiet --depth 1 origin "$ANS_OPENSHELL_COMMIT"
git -C "$EXTENSION" -c advice.detachedHead=false checkout --quiet FETCH_HEAD

fetched="$(git -C "$EXTENSION" rev-parse HEAD)"
if [[ "$fetched" != "$ANS_OPENSHELL_COMMIT" ]]; then
  echo "fetched commit $fetched is not the pinned commit $ANS_OPENSHELL_COMMIT" >&2
  exit 1
fi

"$EXTENSION/examples/openshell-smoke/smoke.sh" "$@"
