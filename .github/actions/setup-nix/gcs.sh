# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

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

case "$1" in
  publish)
    printf '%s\n' "${SIGNING_KEY:?Missing NIX_CACHE_SIGNING_KEY}" > "$tmp/key"
    unset SIGNING_KEY
    [[ $(nix key convert-secret-to-public < "$tmp/key") == "$PUBLIC_KEY" ]]
    protocol=webdav
    ;;
  read) protocol=restic ;;
  *) exit 2 ;;
esac

rclone=$(nix build --no-link --print-out-paths --inputs-from . 'nixpkgs#rclone^out')
addr=127.0.0.1:18081
url=http://$addr
"$rclone/bin/rclone" serve "$protocol" :gcs,env_auth:nv-openshelldev-20260515213431-nix-cache \
  --addr "$addr" --gcs-bucket-policy-only &
pid=$!

# Terraform provisions nix-cache-info. Wait for the proxy and verify access.
curl -fsS --retry 5 --retry-connrefused "$url/nix-cache-info"
kill -0 "$pid"

if [[ $protocol == webdav ]]; then
  status=$(curl -sS -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 0' "$url/nar/")
  case "$status" in
    207) ;;
    404) curl -fsS -X MKCOL "$url/nar" ;;
    *) echo "PROPFIND nar/ returned HTTP $status" >&2; exit 1 ;;
  esac
  nix copy --to "$url?secret-key=$tmp/key" .#openshell-test-runner
else
  nix build --no-link --fallback --extra-substituters "$url?priority=1" \
    --extra-trusted-public-keys "$PUBLIC_KEY" .#openshell-test-runner
fi
