# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

readonly bucket=nv-openshelldev-20260515213431-nix-cache
readonly port=${NIX_CACHE_PORT:-18081}
[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || exit 2
readonly addr="127.0.0.1:$port"
readonly url="http://$addr"

umask 077
tmp=$(mktemp -d)
cleanup() {
  if [[ -n ${pid:-} ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" || true
  fi
  rm -rf "$tmp"
}
trap cleanup EXIT

start_proxy() {
  local protocol="$1"
  local rclone
  rclone=$(nix build --no-link --print-out-paths --inputs-from . 'nixpkgs#rclone^out')
  "$rclone/bin/rclone" serve "$protocol" ":gcs,env_auth:$bucket" \
    --addr "$addr" --gcs-bucket-policy-only &
  pid=$!

  # Wait for the proxy and verify it can read the cache.
  curl -fsS --retry 5 --retry-connrefused "$url/nix-cache-info"
  kill -0 "$pid"
}

if [[ $1 == publish ]]; then
  printf '%s\n' "${SIGNING_KEY:?Missing NIX_CACHE_SIGNING_KEY}" > "$tmp/key"
  unset SIGNING_KEY
  [[ $(nix key convert-secret-to-public < "$tmp/key") == "$PUBLIC_KEY" ]]

  # Only WebDAV accepts the HTTP PUTs used by nix copy.
  start_proxy webdav
  status=$(curl -sS -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 0' "$url/nar/")
  case "$status" in
    207) ;;
    404) curl -fsS -X MKCOL "$url/nar" ;;
    *) echo "PROPFIND nar/ returned HTTP $status" >&2; exit 1 ;;
  esac
  nix copy --to "$url?secret-key=$tmp/key" .#openshell-test-runner
elif [[ $1 == read ]]; then
  # Restic serves direct Nix cache lookups without directory listings.
  start_proxy restic
  nix build --no-link --fallback --extra-substituters "$url?priority=1" \
    --extra-trusted-public-keys "$PUBLIC_KEY" .#openshell-test-runner
else
  exit 2
fi
