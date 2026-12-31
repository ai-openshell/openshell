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
    *'sandbox create'*)
        printf '%s\n' "$@" > "$TEST_LAUNCH"
        if [[ -n "${BARRIER:-}" ]]; then
            touch "$BARRIER/$IDENTITY"
            for _ in {1..200}; do
                [[ -f "$BARRIER/api" && -f "$BARRIER/oauth" ]] && break
                sleep 0.05
            done
            [[ -f "$BARRIER/api" && -f "$BARRIER/oauth" ]]
        fi
        case "${OUTCOME:-preview}" in
            partial|error)
                printf '{"status":"%s"}\n' "$OUTCOME"
                printf 'OPENSHELL_AGENT_RESULT {"status":"terminal_failure","reason":"%s"}\n' "$OUTCOME"
                exit 1 ;;
            timeout) exit 124 ;;
        esac
        sleep 0.1
        echo '{"status":"preview","commands":["gh api graphql"]}'
        echo 'OPENSHELL_AGENT_RESULT {"status":"complete","reason":"preview"}'
        # The command completed but CLI teardown failed after printing the report.
        if [[ "${OUTCOME:-}" == cleanup-* ]]; then exit 1; fi
        ;;
    *'provider create'*)
        if [[ "$*" == *'--credential GITHUB_TOKEN'* ]]; then
            [[ "$GITHUB_TOKEN" == "fixture-${IDENTITY:-token}" ]]
        fi
        ;;
    *'profile import'*)
        id=$(yq -r '.id' "${!#}")
        [[ "$id" =~ ^(github|claude)-labeler-[0-9a-f]{14}$ ]] || exit 3
        if [[ "$id" == "${CONFLICT:-none}"-* ]]; then echo 'already exists' >&2; exit 1; fi
        ;;
    *'sandbox delete'*) [[ "${OUTCOME:-}" != cleanup-detach ]] ;;
    *'profile delete'*|*'provider delete'*|*'sandbox provider detach'*) ;;
    *) exit 90 ;;
esac
STUB
cat > "$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
[[ "$*" == 'auth token' ]] || exit 90
printf 'fixture-%s' "${IDENTITY:-token}"
STUB
cat > "$tmp/bin/ruby" <<'STUB'
#!/usr/bin/env bash
echo 'Ruby must not be called by the launcher' >&2
exit 95
STUB
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH" TEST_CALLS="$tmp/calls" TEST_LAUNCH="$tmp/launch"
image="quay.io/example/labeler@sha256:$(printf 'a%.0s' {1..64})"
export BARRIER="$tmp"
launch() {
    local auth="$1"
    export IDENTITY="$auth" TEST_CALLS="$tmp/$auth.calls" TEST_LAUNCH="$tmp/$auth.launch"
    unset ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN
    if [[ "$auth" == api ]]; then export ANTHROPIC_API_KEY=fixture-key;
    else export CLAUDE_CODE_OAUTH_TOKEN=fixture-oauth; fi
    bash "$ROOT_DIR/.agents/agents/labeler/run.sh" 5406 --gateway override --image "$image" -- \
        --trusted-actor maintainer --dry-run > "$tmp/$auth.out" 2>&1 || { cat "$tmp/$auth.out"; exit 1; }
    grep -Fq 'gh api graphql' "$tmp/$auth.out"
    if grep -Fxq -- '--detach' "$TEST_LAUNCH"; then exit 1; fi
    for profile in github-labeler claude-labeler; do
        name=$(awk -v profile="$profile" '$0 ~ ("^" profile "-") {print}' "$TEST_LAUNCH")
        [[ -n "$name" ]]
        grep -Fq "provider create --name $name --type $name " "$TEST_CALLS"
        grep -Fq "provider delete $name" "$TEST_CALLS"
        grep -Fq "profile delete $name" "$TEST_CALLS"
    done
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
}
launch api &
api_pid=$!
launch oauth &
oauth_pid=$!
wait "$api_pid"
wait "$oauth_pid"
unset BARRIER
for profile in github-labeler claude-labeler; do
    [[ "$(grep -h "^$profile-" "$tmp/"*.launch | sort -u | wc -l)" -eq 2 ]]
done
unset ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN
: > "$TEST_CALLS"
if bash "$ROOT_DIR/.agents/agents/labeler/run.sh" 5406 --image "$image" -- --trusted-actor maintainer > "$tmp/output" 2>&1; then exit 1; fi
[[ ! -s "$TEST_CALLS" ]]
echo 'ok - labeler launch accepts either credential, omits empty optional credentials, and forwards runtime assignment'
# A model edit is a launch input even when the tooling image is reused.
cp -R "$ROOT_DIR/.agents/agents/labeler" "$tmp/agent"
yq -i '.classifier.model = "claude-sonnet-4-20250514"' "$tmp/agent/agent.yaml"
export ANTHROPIC_API_KEY=fixture-key
bash "$ROOT_DIR/scripts/agents/run.sh" --agent "$tmp/agent" --gateway override --image "$image" '[]' > "$tmp/output" 2>&1 || { cat "$tmp/output"; exit 1; }
uv run --no-project python -c 'import json, sys; from pathlib import Path; line=next(line for line in Path(sys.argv[1]).read_text().splitlines() if line.startswith("OPENSHELL_AGENT_CLASSIFIER_CONFIG=")); assert json.loads(line.split("=",1)[1])["model"] == "claude-sonnet-4-20250514"' "$TEST_LAUNCH"
echo 'ok - manifest classifier settings reach a prebuilt sandbox at runtime'


# Never reuse an existing profile. Unwind the first provider if the second fails.
for profile in github-labeler claude-labeler; do
    : > "$TEST_CALLS"
    if CONFLICT="$profile" bash "$ROOT_DIR/.agents/agents/labeler/run.sh" 5406 --image "$image" -- --trusted-actor maintainer > "$tmp/output" 2>&1; then exit 1; fi
    grep -Fq "cannot create isolated profile $profile-" "$tmp/output"
    if grep -Fq "provider create --name $profile-" "$TEST_CALLS"; then exit 1; fi
    if [[ "$profile" == claude-labeler ]]; then grep -Fq 'provider delete github-labeler-' "$TEST_CALLS"; fi
done
for outcome in preview partial error timeout cleanup-retry cleanup-detach; do
    keep=--keep
    if [[ "$outcome" == cleanup-* ]]; then keep=; fi
    : > "$TEST_CALLS"
    rc=0
    OUTCOME="$outcome" bash "$ROOT_DIR/.agents/agents/labeler/run.sh" 5406 ${keep:+"$keep"} --image "$image" -- --trusted-actor maintainer > "$tmp/output" 2>&1 || rc=$?
    if [[ "$outcome" == preview ]]; then [[ "$rc" == 0 ]]; else [[ "$rc" == 1 ]]; fi
    for profile in github-labeler claude-labeler; do
        name=$(awk -v profile="$profile" '$0 ~ ("^" profile "-") {print}' "$TEST_LAUNCH")
        awk -v name="$name" -v outcome="$outcome" '
            /sandbox delete/ {deleted=NR}
            /sandbox provider detach/ && $NF==name {detached=NR}
            /provider delete/ && $NF==name {provider=NR}
            /profile delete/ && $NF==name {profile=NR}
            END {
                if (outcome=="cleanup-detach") {
                    if (deleted && deleted < detached) first=detached
                } else if (outcome=="cleanup-retry" || outcome=="timeout") first=deleted
                else if (!deleted) first=detached
                exit !(first && first < provider && provider < profile)
            }' "$TEST_CALLS" || { cat "$TEST_CALLS"; exit 1; }
    done
done

# Exercise the workflow guard before gateway setup for both dispatch modes.
guard=$(yq -r '.jobs.preview.steps[0].run' "$ROOT_DIR/.github/workflows/labeler.yml")
export ITEM=5406 DIGEST="${image##*@}"
approved="quay.io/ai-openshell/factory/labeler@$DIGEST"
IMAGE="$approved" bash -e -c "$guard"
for invalid in 05406 https://github.com/ai-openshell/openshell/issues/5406; do
    if ITEM="$invalid" IMAGE="$approved" bash -e -c "$guard"; then exit 1; fi
done
for mode in true false; do
    for rejected in "$image" "${approved%a}b"; do
        if DRY_RUN="$mode" IMAGE="$rejected" bash -e -c "$guard" 2>/dev/null; then exit 1; fi
    done
done
