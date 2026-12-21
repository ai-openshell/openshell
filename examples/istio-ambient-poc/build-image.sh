#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
case "$(uname -m)" in
  arm64|aarch64) poc_target=aarch64-unknown-linux-gnu ;;
  x86_64) poc_target=x86_64-unknown-linux-gnu ;;
  *) echo 'unsupported host architecture' >&2; exit 1 ;;
esac
CARGO_TARGET_DIR="$ROOT/target" cargo zigbuild --manifest-path examples/istio-ambient-poc/Cargo.toml \
  --target "${poc_target}.2.28" --release
mkdir -p examples/istio-ambient-poc/.build
cp "target/$poc_target/release/openshell-istio-ambient-poc" examples/istio-ambient-poc/.build/ambient-poc
docker build -f examples/istio-ambient-poc/Dockerfile -t "${AMBIENT_POC_IMAGE:-openshell/ambient-poc:dev}" .
