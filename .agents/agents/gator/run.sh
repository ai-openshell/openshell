#!/usr/bin/env bash

set -euo pipefail

AGENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$AGENT_DIR/../../.." && pwd)"

fail() {
    echo "error: $*" >&2
    exit 1
}

# Find the target repository among the launcher arguments. The task prompt
# follows the options, so stop at the first argument that is not an option.
repo=ai-openshell/openshell
read_config=1
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    case "${args[i]}" in
        --option)
            case "${args[i + 1]:-}" in
                repo=*) repo="${args[i + 1]#repo=}" ;;
                approve_pull_requests=*)
                    fail "approve_pull_requests comes from the target repository's .github/gator.yaml"
                    ;;
            esac
            i=$((i + 1))
            ;;
        --agent | --gateway | --name | --from | --image | --k3d-cluster | --publish-image | \
            --harness | --github-provider | --codex-provider | --codex-access-key | --codex-bin | \
            --poll-interval)
            i=$((i + 1))
            ;;
        -h | --help | --build-only) read_config=0 ;;
        --) break ;;
        -*) ;;
        *) break ;;
    esac
done

# .github/gator.yaml on the target repository's default branch decides whether
# Gator may approve pull requests there. A missing file means review only.
approve=false
if [[ "$read_config" == 1 && "$repo" =~ ^ai-openshell/[A-Za-z0-9._-]+$ ]]; then
    err="$(mktemp)"
    trap 'rm -f "$err"' EXIT
    if config="$(gh api -H 'Accept: application/vnd.github.raw' \
        "repos/$repo/contents/.github/gator.yaml" 2>"$err")"; then
        approve="$(ruby -ryaml -e '
            config = YAML.safe_load(ARGV.fetch(0))
            abort "#{ARGV.fetch(1)}: .github/gator.yaml must be a mapping" unless config.is_a?(Hash)
            unknown = config.keys - %w[version approve_pull_requests]
            abort "#{ARGV.fetch(1)}: unknown .github/gator.yaml keys: #{unknown.join(", ")}" unless unknown.empty?
            abort "#{ARGV.fetch(1)}: .github/gator.yaml must set version: 1" unless config["version"] == 1
            value = config.fetch("approve_pull_requests", false)
            abort "#{ARGV.fetch(1)}: approve_pull_requests must be true or false" unless [true, false].include?(value)
            puts value
        ' "$config" "$repo")" || exit 1
    elif ! grep -q 'HTTP 404' "$err"; then
        cat "$err" >&2
        fail "could not read .github/gator.yaml from $repo"
    fi
fi

exec bash "$ROOT_DIR/scripts/agents/run.sh" --agent "$AGENT_DIR" \
    --option "approve_pull_requests=$approve" "$@"
