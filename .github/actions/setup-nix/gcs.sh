# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

readonly bucket=nv-openshelldev-20260515213431-nix-cache
readonly public_key='openshell-nix-cache-1:RNlgP1rboSPr58HXP9VSJsq0b/9cCrCsyoI3wp8t7Xg='
readonly port=${NIX_GCS_CACHE_PORT:-18081}
[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || exit 2
readonly addr="127.0.0.1:$port"
readonly url="http://$addr"

mode=$1
shift
key_file=
pid=

cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  if [[ -n ${key_file:-} ]]; then rm -f "$key_file"; fi
}
trap cleanup EXIT

start_proxy() {
  local protocol="$1"
  local rclone
  if [[ ${RUNNER_OS:-} == Linux && ${RUNNER_ARCH:-} == X64 ]]; then
    rclone=$(mktemp -d "$RUNNER_TEMP/rclone.XXXXXXXX")
    mkdir "$rclone/bin"
    curl -fsSL --retry 3 https://downloads.rclone.org/v1.75.0/rclone-v1.75.0-linux-amd64.zip -o "$rclone/rclone.zip"
    echo "aa2804e08f48250e71009c727124b6341cd0288465804a9a09d14663cabafbaa  $rclone/rclone.zip" | sha256sum --check
    unzip -jq "$rclone/rclone.zip" '*/rclone' -d "$rclone/bin"
    chmod 700 "$rclone/bin/rclone"
  else
    rclone=$(nix build --no-link --print-out-paths --inputs-from . 'nixpkgs#rclone^out')
  fi
  "$rclone/bin/rclone" serve "$protocol" ":gcs,env_auth:$bucket" \
    --addr "$addr" --gcs-bucket-policy-only </dev/null >"$RUNNER_TEMP/rclone-$protocol.log" 2>&1 &
  pid=$!

  # Wait for the proxy and verify it can read the cache.
  curl -fsS --retry 5 --retry-connrefused -o /dev/null "$url/nix-cache-info"
  kill -0 "$pid"
}

if [[ $mode == publish && $# -gt 0 ]]; then
  umask 077
  key_file=$(mktemp)
  # Keep the key out of command arguments, workflow outputs and the checkout.
  printf 'Authorization: Bearer %s\n' "${NIX_GCS_SIGNER_TOKEN:?}" |
    curl -fsS -H @- 'https://secretmanager.googleapis.com/v1/projects/nv-openshelldev-20260515213431/secrets/nix-cache-signing-key/versions/1:access' |
    jq -er '.payload.data' | base64 --decode > "$key_file"
  unset NIX_GCS_SIGNER_TOKEN
  if [[ $(nix key convert-secret-to-public < "$key_file") != "$public_key" ]]; then
    echo "Secret Manager signing key does not match the trusted GCS public key" >&2
    exit 1
  fi

  # Only WebDAV accepts the HTTP PUTs used by nix copy.
  start_proxy webdav
  status=$(curl -sS -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 0' "$url/nar/")
  case "$status" in
    207) ;;
    404) curl -fsS -X MKCOL "$url/nar" ;;
    *) echo "PROPFIND nar/ returned HTTP $status" >&2; exit 1 ;;
  esac
  nix copy --to "$url?secret-key=$key_file" -- "$@"
elif [[ $mode == read ]]; then
  # Restic serves direct Nix cache lookups without directory listings.
  start_proxy restic
  cat >> "$GITHUB_ENV" <<EOF
NIX_CONFIG<<GCS_NIX_CONFIG
${NIX_CONFIG:-}
extra-substituters = $url?priority=41
extra-trusted-public-keys = $public_key
fallback = true
GCS_NIX_CONFIG
EOF
  # Leave the proxy to the Actions runner's end-of-job process cleanup.
  trap - EXIT
else
  exit 2
fi
