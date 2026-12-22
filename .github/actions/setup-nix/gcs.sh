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
status=$(curl -sS --retry 5 --retry-connrefused -o /dev/null -w '%{http_code}' "$url/nix-cache-info")
kill -0 "$pid"
if [[ $protocol == webdav && $status == 404 ]]; then
  printf 'StoreDir: /nix/store\n' | curl -fsS -T - "$url/nix-cache-info"
elif [[ $status != 200 ]]; then
  echo "nix-cache-info returned HTTP $status" >&2
  exit 1
fi

if [[ $protocol == webdav ]]; then
  status=$(curl -sS -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 0' "$url/nar/")
  case "$status" in
    207) ;;
    404) curl -fsS -X MKCOL "$url/nar" ;;
    *) echo "PROPFIND returned HTTP $status" >&2; exit 1 ;;
  esac

  # Nix skips existing narinfos even if lifecycle expiry removed the archive.
  check_archive() {
    local name=${1##*/} hash info archive code
    hash=${name%%-*}
    info="$url/$hash.narinfo"
    code=$(curl -sS -o "$tmp/$hash" -w '%{http_code}' "$info") || return 1
    [[ $code != 404 ]] || return 0
    [[ $code == 200 ]] || { echo "$info returned HTTP $code" >&2; return 1; }
    archive=$(sed -n 's/^URL: //p' "$tmp/$hash")
    [[ $archive =~ ^nar/[a-z0-9]+\.nar(\.[a-z0-9]+)?$ ]] || return 1
    code=$(curl -sSI -o /dev/null -w '%{http_code}' "$url/$archive") || return 1
    case "$code" in
      200) ;;
      404) curl -fsS -X DELETE "$info" ;;
      *) echo "$archive returned HTTP $code" >&2; return 1 ;;
    esac
  }
  export -f check_archive
  export url tmp
  nix path-info -r .#openshell-test-runner | xargs -P 12 -n 1 bash -c 'check_archive "$1"' _
  nix copy --narinfo-cache-positive-ttl 0 --to "$url?secret-key=$tmp/key" .#openshell-test-runner
else
  nix build --no-link --fallback --extra-substituters "$url?priority=1" \
    --extra-trusted-public-keys "$PUBLIC_KEY" .#openshell-test-runner
fi
