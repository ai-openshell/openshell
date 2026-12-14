#!/usr/bin/env bash

set -euo pipefail

AGENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$AGENT_DIR/../../.." && pwd)"

repo=ai-openshell/openshell
for arg in "$@"; do
    case "$arg" in
        repo=*) repo="${arg#repo=}" ;;
        approve_pull_requests=*)
            echo "error: approve_pull_requests comes from the target repository's .github/gator.yaml" >&2
            exit 1
            ;;
    esac
done

# The target's .github/gator.yaml decides whether Gator may approve pull
# requests there. Without the file, Gator only reviews.
approve=false
if config="$(gh api -H 'Accept: application/vnd.github.raw' "repos/$repo/contents/.github/gator.yaml" 2>/dev/null)"; then
    approve="$(ruby -ryaml -e '
        c = YAML.safe_load(ARGV[0])
        abort ".github/gator.yaml must be {version: 1, approve_pull_requests: true|false}" unless
            c.is_a?(Hash) && c["version"] == 1 && (c.keys - %w[version approve_pull_requests]).empty? &&
            [true, false].include?(c.fetch("approve_pull_requests", false))
        puts c.fetch("approve_pull_requests", false)
    ' "$config")"
fi

exec bash "$ROOT_DIR/scripts/agents/run.sh" --agent "$AGENT_DIR" \
    --option "approve_pull_requests=$approve" "$@"
