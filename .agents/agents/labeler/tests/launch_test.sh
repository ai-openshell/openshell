#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
cat > "$tmp/bin/openshell" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$TEST_CALLS"
case "$*" in
    *'gateway info --output json') echo '{"compute_drivers":[{"name":"kubernetes"}]}' ;;
    *'provider get'*) exit 1 ;;
    *'sandbox create'*) printf '%s\n' "$@" > "$TEST_LAUNCH" ;;
    *'profile '*|*'provider create'*) ;;
    *) exit 90 ;;
esac
STUB
cat > "$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == 'auth token' ]] || exit 90
printf 'fixture-token'
STUB
cat > "$tmp/bin/ruby" <<'STUB'
#!/usr/bin/env bash
echo 'Ruby must not be called by the launcher' >&2
exit 95
STUB
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" TEST_CALLS="$tmp/calls" TEST_LAUNCH="$tmp/launch"
image="quay.io/example/labeler@sha256:$(printf 'a%.0s' {1..64})"
for auth in api oauth; do
    : > "$TEST_CALLS"
    unset ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN
    if [[ "$auth" == api ]]; then export ANTHROPIC_API_KEY=fixture-key;
    else export CLAUDE_CODE_OAUTH_TOKEN=fixture-oauth; fi
    bash "$ROOT_DIR/.agents/agents/labeler/run.sh" 5406 --gateway override --image "$image" -- \
        --trusted-actor maintainer --dry-run > "$tmp/output" 2>&1 || { cat "$tmp/output"; exit 1; }
    grep -Fq -- '--gateway override sandbox create' "$TEST_CALLS"
    grep -Fxq 'OPENSHELL_AGENT_RUN_MODE=once' "$TEST_LAUNCH"
    grep -Fq -- '--trusted-actor' "$TEST_LAUNCH"
    if [[ "$auth" == api ]]; then
        grep -Fq -- '--credential ANTHROPIC_API_KEY' "$TEST_CALLS"
        if grep -Fq -- '--credential CLAUDE_CODE_OAUTH_TOKEN' "$TEST_CALLS"; then exit 1; fi
    else
        grep -Fq -- '--credential CLAUDE_CODE_OAUTH_TOKEN' "$TEST_CALLS"
        if grep -Fq -- '--credential ANTHROPIC_API_KEY' "$TEST_CALLS"; then exit 1; fi
    fi
done
unset ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN
: > "$TEST_CALLS"
if bash "$ROOT_DIR/.agents/agents/labeler/run.sh" 5406 --image "$image" -- --trusted-actor maintainer > "$tmp/output" 2>&1; then exit 1; fi
[[ ! -s "$TEST_CALLS" ]]
echo 'ok - labeler launch accepts either credential, omits empty optional credentials, and forwards runtime assignment'
