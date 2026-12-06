#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
AGENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$AGENT_DIR/../../.." && pwd)"
if [[ $# -eq 0 || "$1" == --help ]]; then
    echo 'Usage: labeler/run.sh <issue-or-PR> [launcher options] [-- runner options]'
    echo 'Runner options include --trusted-actor LOGIN (required), --executor LOGIN, --dry-run, --force.'
    exit 0
fi
item="$1"
shift
launcher=()
while [[ $# -gt 0 && "$1" != -- ]]; do
    launcher+=("$1")
    shift
done
[[ $# -eq 0 ]] || shift
# Validate credentials before importing profiles or building an image.
[[ -n "${ANTHROPIC_API_KEY:-}${CLAUDE_CODE_OAUTH_TOKEN:-}" ]] || {
    echo 'Set ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN' >&2; exit 2;
}
export OPENSHELL_WORKSPACE="${OPENSHELL_WORKSPACE:-factory}"
task="$(uv run --no-project python -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$item" "$@")"
exec bash "$ROOT_DIR/scripts/agents/run.sh" --agent "$AGENT_DIR" "${launcher[@]}" "$task"
