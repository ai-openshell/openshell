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

if [[ $protocol == webdav ]]; then
  # WebDAV GET/HEAD can report backend errors as 404. PROPFIND distinguishes them.
  missing() {
    local status
    status=$(curl -sS --retry 5 --retry-connrefused -o /dev/null -w '%{http_code}' \
      -X PROPFIND -H 'Depth: 0' "$1") || exit 2
    case "$status" in
      207) return 1 ;;
      404) return 0 ;;
      *) echo "PROPFIND $1 returned HTTP $status" >&2; exit 2 ;;
    esac
  }
  if missing "$url/nix-cache-info"; then
    kill -0 "$pid"
    printf 'StoreDir: /nix/store\n' | curl -fsS -T - "$url/nix-cache-info"
  fi
  kill -0 "$pid"
  if missing "$url/nar/"; then
    curl -fsS -X MKCOL "$url/nar"
  fi

  # Nix skips existing narinfos even if lifecycle expiry removed the archive.
  check_archive() {
    local name=${1##*/} hash info archive
    hash=${name%%-*}
    info="$url/$hash.narinfo"
    if missing "$info"; then return 0; fi
    curl -fsS -o "$tmp/$hash" "$info" || return 1
    archive=$(sed -n 's/^URL: //p' "$tmp/$hash")
    [[ $archive =~ ^nar/[a-z0-9]+\.nar(\.[a-z0-9]+)?$ ]] || return 1
    if missing "$url/$archive"; then
      curl -fsS -X DELETE "$info"
    fi
  }
  export -f missing check_archive
  export url tmp
  nix path-info -r .#openshell-test-runner | xargs -P 12 -n 1 bash -c 'check_archive "$1"' _
  nix copy --narinfo-cache-positive-ttl 0 --to "$url?secret-key=$tmp/key" .#openshell-test-runner
else
  curl -fsS --retry 5 --retry-connrefused "$url/nix-cache-info"
  kill -0 "$pid"
  nix build --no-link --fallback --extra-substituters "$url?priority=1" \
    --extra-trusted-public-keys "$PUBLIC_KEY" .#openshell-test-runner
fi
