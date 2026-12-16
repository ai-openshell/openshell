#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
manifest=tests/crypto-consumer/Cargo.toml
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"

for feature in core-minimal core-default core-all sdk policy; do
  echo "Checking isolated consumer: $feature"
  tree=$(cargo tree --locked --manifest-path "$manifest" --no-default-features --features "$feature" --edges normal,build --target all --prefix none)
  if grep -Eq '^(aws-lc-rs|aws-lc-sys|aws-lc-fips-sys|ring) v' <<< "$tree"; then
    echo "ERROR: $feature selected a crypto implementation" >&2
    echo "$tree" >&2
    exit 1
  fi
done

# This graph deliberately includes the host's Ring/RustCrypto implementations.
# AWS-LC would override rcgen's Ring selection, even if both features were set.
tree=$(cargo tree --locked --manifest-path "$manifest" --features runtime --edges normal,build,dev --target all --prefix none)
if grep -Eq '^(aws-lc-rs|aws-lc-sys|aws-lc-fips-sys) v' <<< "$tree"; then
  echo "ERROR: consumer's Ring selection was overridden" >&2
  echo "$tree" >&2
  exit 1
fi

tree=$(cargo tree --locked --manifest-path "$manifest" --features openssl-runtime --edges normal,build,dev --target all --prefix none)
if grep -Eq '^(aws-lc-rs|aws-lc-sys|aws-lc-fips-sys|ring|openssl-src) v' <<< "$tree"; then
  echo "ERROR: OpenSSL consumer selected another or vendored implementation" >&2
  exit 1
fi

for feature in core-aws-lc sdk-aws-lc; do
  tree=$(cargo tree --locked --manifest-path "$manifest" --features "$feature" --edges normal,build --target all --prefix none --format '{p} {f}')
  if ! grep -E '^openshell-crypto v.*[ ,]aws-lc(,|$)' <<< "$tree" >/dev/null; then
    echo "ERROR: $feature did not enable AWS-LC" >&2
    exit 1
  fi
done

# Every executable must resolve an executable backend by default. The desktop
# compute drivers take it from openshell-driver-sdk's defaults while their
# manifests are frozen (moving to ai-openshell/desktop, #5200, #6167). The
# minimal VM build is guest-init only and performs no crypto, so it carries no
# backend by design.
products=$(cargo metadata --locked --no-deps --format-version 1 | jq -r '.workspace_members as $members | .packages[] | select(.id as $id | $members | index($id)) | select(any(.targets[]; .kind | index("bin"))) | .name')
for product in $products; do
  for mode in default minimal; do
    if [[ "$product" == openshell-driver-vm && "$mode" == minimal ]]; then continue; fi
    # The gateway and the launched drivers select their crypto backend through
    # a default feature (the crypto-aws-lc/crypto-openssl toggle); a
    # --no-default-features build of them is not a shippable configuration and
    # legitimately carries no backend. The default-mode check below locks the
    # backend for the configurations that ship.
    if [[ "$mode" == minimal ]] && [[ "$product" == openshell-gateway || "$product" == openshell-driver-kubernetes || "$product" == openshell-driver-kubernetes-secrets || "$product" == openshell-driver-vault || "$product" == openshell-driver-mxc || "$product" == openshell-driver-sdk ]]; then continue; fi
    args=(--locked -p "$product")
    if [[ "$mode" == minimal ]]; then args+=(--no-default-features); fi
    tree=$(cargo tree "${args[@]}" --edges normal,build --target all --prefix none --format '{p} {f}')
    if ! grep -E '^openshell-crypto v.*[ ,]aws-lc(,|$)' <<< "$tree" >/dev/null; then
      echo "ERROR: $product ($mode) lost its AWS-LC backend" >&2
      exit 1
    fi
  done
done

cargo check --locked --manifest-path "$manifest" --no-default-features --features core-all,sdk,policy --lib
cargo test --locked --manifest-path "$manifest" --features runtime
cargo test --locked --manifest-path "$manifest" --features openssl-runtime
