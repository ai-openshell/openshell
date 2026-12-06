#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Check an empty GetCurrentUser RPC over TLS. curl includes gRPC trailers in
# the header dump; requiring HTTP/2 and the exact status avoids treating a
# transport or protocol error as an authentication rejection.
openshift_probe_user_auth() {
  local host="$1" pki_dir="$2" expected="$3"
  shift 3
  local headers="${pki_dir}/auth-probe.headers" response grpc_status
  if ! response="$(printf '\0\0\0\0\0' | curl -sS --http2 --max-time 10 \
    --cacert "${pki_dir}/ca.crt" "$@" \
    -H 'content-type: application/grpc' -H 'te: trailers' \
    --data-binary @- -o /dev/null -D "${headers}" \
    -w '%{http_code} %{http_version}' \
    "https://${host}/openshell.v1.OpenShell/GetCurrentUser")"; then
    echo "ERROR: GetCurrentUser probe to ${host} failed" >&2
    return 1
  fi
  grpc_status="$(awk 'tolower($1) == "grpc-status:" { gsub("\r", "", $2); status = $2; count++ } END { if (count == 1) print status }' "${headers}")"
  if [ "${response}" != '200 2' ] || [ "${grpc_status}" != "${expected}" ]; then
    echo "ERROR: GetCurrentUser probe returned HTTP/version ${response}, grpc-status ${grpc_status:-missing}; expected 200/2 and ${expected}" >&2
    return 1
  fi
}
