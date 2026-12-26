#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run inside the sandbox with the Salesforce provider attached.
set -euo pipefail

: "${SF_INSTANCE_URL:?set SF_INSTANCE_URL to https://<your My Domain host>}"
if [[ ! ${SF_ACCESS_TOKEN:-} =~ ^openshell:resolve:env:[[:alnum:]_]+_SF_ACCESS_TOKEN$ ]]; then
  echo "Expected an OpenShell placeholder for SF_ACCESS_TOKEN; attach the Salesforce provider" >&2
  exit 2
fi

# sf checks the JWT header locally. Preserve the entire issued suffix so
# the proxy can resolve the alias under the original credential binding.
header=$(printf '{"alg":"none","typ":"JWT"}' | base64 | tr '+/' '-_' | tr -d '=')
SF_ACCESS_TOKEN="${header}.e30.OPENSHELL-RESOLVE-ENV-${SF_ACCESS_TOKEN#openshell:resolve:env:}" \
  sf org login access-token --instance-url "$SF_INSTANCE_URL" \
    --no-prompt --alias "${SF_ALIAS:-org}" --set-default
