#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=e2e/support/openshift-auth-probe.sh
source "${ROOT}/e2e/support/openshift-auth-probe.sh"
dir="$(mktemp -d)"
trap 'rm -rf "${dir}"' EXIT

curl() {
  local headers="" cert=0 url="" arg
  while [ "$#" -gt 0 ]; do
    arg="$1"; shift
    case "${arg}" in
      -D) headers="$1"; shift ;;
      --cert) cert=1; shift ;;
      https://*) url="${arg}" ;;
    esac
  done
  [ "${cert}" = "${mock_cert}" ] || return 1
  [ "${url}" = 'https://route.example/openshell.v1.OpenShell/GetCurrentUser' ] || return 1
  cat >/dev/null
  [ "${mock_failure}" = 0 ] || return 56
  printf 'grpc-status: %s\r\n' "${mock_grpc}" >"${headers}"
  printf '%s' "${mock_http}"
}

mock_cert=0 mock_failure=0 mock_grpc=16 mock_http='200 2'
openshift_probe_user_auth route.example "${dir}" 16
mock_cert=1 mock_grpc=0
openshift_probe_user_auth route.example "${dir}" 0 --cert client.crt --key client.key
mock_grpc=16
if openshift_probe_user_auth route.example "${dir}" 0 --cert client.crt --key client.key 2>/dev/null; then exit 1; fi
mock_cert=0 mock_grpc=0
if openshift_probe_user_auth route.example "${dir}" 16 2>/dev/null; then exit 1; fi
mock_grpc=7
if openshift_probe_user_auth route.example "${dir}" 16 2>/dev/null; then exit 1; fi
mock_grpc=''
if openshift_probe_user_auth route.example "${dir}" 16 2>/dev/null; then exit 1; fi
mock_grpc=16 mock_http='200 1.1'
if openshift_probe_user_auth route.example "${dir}" 16 2>/dev/null; then exit 1; fi
mock_http='503 2'
if openshift_probe_user_auth route.example "${dir}" 16 2>/dev/null; then exit 1; fi
mock_http='200 2' mock_failure=1
if openshift_probe_user_auth route.example "${dir}" 16 2>/dev/null; then exit 1; fi
echo 'OpenShift authentication probe tests passed'
