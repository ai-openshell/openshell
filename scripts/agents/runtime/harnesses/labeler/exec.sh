#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
export GH_TOKEN="${GITHUB_TOKEN:?missing GitHub provider}"
exec uv run --no-project --python /usr/bin/python3 python /opt/openshell/.agents/agents/labeler/bin/sandbox.py "$1"
