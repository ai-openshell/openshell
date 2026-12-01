#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Print the rows that .github/workflows/e2e-suites.yml runs, as one JSON array
# with one row per environment, installer and suite. The rows come from the
# matrix files given as arguments, tests/suites/ci-matrix.yaml by default; see
# that file for the format and e2e-suite-rows.jq for the expansion.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
suites="${root}/tests/suites"
if [[ $# -eq 0 ]]; then
    set -- "${suites}/ci-matrix.yaml"
fi

# Every crate under tests/suites/: its directory, whether it is a workspace,
# and its Cargo package name.
crates="$(cd "${suites}" && find . -name target -prune -o -name Cargo.toml -print \
    | sed 's|^\./||' | LC_ALL=C sort \
    | while IFS= read -r manifest; do
        dir="$(dirname "${manifest}")" yq -p toml -o=json -I=0 \
            '{"dir": strenv(dir), "workspace": has("workspace"), "package": (.package.name // null)}' "${manifest}"
    done | jq -cs .)"

rows="$(for file in "$@"; do
    yq -o=json -I=0 . "${file}" \
        | jq -c --arg file "${file#"${root}/"}" --argjson crates "${crates}" -f "${root}/tasks/scripts/e2e-suite-rows.jq"
done)"
jq -cs 'add' <<< "${rows}"
