#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

GATOR_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT_DIR="$GATOR_DIR/bin"
WRAPPER="$SCRIPT_DIR/gh"

# Fail locally if CI renames a job used by the approval guard.
ruby -rjson -ryaml -e '
  script = File.read(ARGV.fetch(0))
  catalog = JSON.parse(script.match(/local catalog='\''(\[.*?\])'\''/m)[1])
  root = ARGV.fetch(1)
  catalog.each do |suite|
    path = File.join(root, ".github/workflows", suite.fetch("workflow"))
    workflow = YAML.load_file(path, aliases: true)
    names = workflow.fetch("jobs").flat_map do |id, job|
      if job["uses"]&.start_with?("./.github/workflows/")
        called = YAML.load_file(File.join(root, job.fetch("uses")), aliases: true)
        called.fetch("jobs").map { |key, value| "#{id} / #{value.fetch("name", key)}" }
      elsif job.dig("strategy", "matrix", "include")
        job.dig("strategy", "matrix", "include").map do |entry|
          job.fetch("name", id).gsub("${{ matrix.arch }}", entry.fetch("arch", ""))
        end
      else
        [job.fetch("name", id)]
      end
    end
    abort "Approval suite mapping drift: #{suite}" unless names.include?(suite.fetch("job"))
  end
' "$WRAPPER" "$(cd "$GATOR_DIR/../../.." && pwd)"

assert_status() {
    local expected="$1"
    local actual="$2"
    local name="$3"

    if [[ "$actual" -ne "$expected" ]]; then
        printf 'FAIL: %s: expected status %s, got %s\n' "$name" "$expected" "$actual" >&2
        exit 1
    fi
}

make_mock_gh() {
    local dir="$1"
    local existing_body="$2"
    local current_is_draft="${3:-false}"
    local lookup_failure="${4:-}"
    export MOCK_EXISTING_BODY="$existing_body"
    export MOCK_CURRENT_IS_DRAFT="$current_is_draft"
    export MOCK_LOOKUP_FAILURE="$lookup_failure"

    cat > "$dir/mock-gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' "$*" >> "$MOCK_GH_LOG"

if [[ "$1" == "api" && "$2" == "user" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "user" ]] || exit 1
    printf '{"id":42}\n'
    exit 0
fi

if [[ "$1" == "api" && "$2" == "repos/ai-openshell/openshell/pulls/1865" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "pull" ]] || exit 1
    jq -n --arg sha '0e4d7af7722fbedce2307d571b0c937a1eb3250f' --argjson draft "$MOCK_CURRENT_IS_DRAFT" '{head:{sha:$sha},draft:$draft}'
    exit 0
fi

if [[ "$1" == "api" && "$2" == "repos/ai-openshell/openshell/issues/1865/comments" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "comments" ]] || exit 1
    jq -n --argjson id "${MOCK_EXISTING_AUTHOR_ID:-42}" \
        --arg body "$MOCK_EXISTING_BODY" --arg extra "${MOCK_EXTRA_EXISTING_BODY:-}" \
        '[$body, $extra] | map(select(length > 0) | {user:{id:$id},body:.})' |
        jq -r "${!#}"
    exit 0
fi

if [[ "$1" == "api" && "$2" == "repos/ai-openshell/openshell/pulls/1865/reviews" ]]; then
    [[ "$MOCK_LOOKUP_FAILURE" != "reviews" ]] || exit 1
    jq -n --argjson id "${MOCK_EXISTING_AUTHOR_ID:-42}" --arg body "${MOCK_EXISTING_REVIEW_BODY:-}" \
        '[$body | select(length > 0) | {user:{id:$id},body:.}]' |
        jq -r "${!#}"
    exit 0
fi

if [[ "$1" == "api" && "$*" == *"repos/ai-openshell/openshell/pulls/1865/reviews"* ]]; then
    printf '%s\n' 'review posted'
    exit 0
fi

if [[ "$1" == "api" && "$*" == *"repos/ai-openshell/openshell/issues/1865/comments"* ]]; then
    printf '%s\n' 'posted'
    exit 0
fi

printf '%s\n' 'unhandled mock-gh call' >&2
exit 2
MOCK
    chmod +x "$dir/mock-gh"
}

run_case() {
    local name="$1"
    local existing_body="$2"
    local post_body="$3"
    local expected_status="$4"
    local current_is_draft="${5:-false}"
    local lookup_failure="${6:-}"

    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    export MOCK_GH_LOG="$tmp/gh.log"
    make_mock_gh "$tmp" "$existing_body" "$current_is_draft" "$lookup_failure"

    printf '{"body":%s}\n' "$(jq -Rn --arg body "$post_body" '$body')" > "$tmp/body.json"

    set +e
    OPENSHELL_REAL_GH="$tmp/mock-gh" "$WRAPPER" api --method POST repos/ai-openshell/openshell/issues/1865/comments --input "$tmp/body.json" >/tmp/gh-wrapper-test.out 2>/tmp/gh-wrapper-test.err
    local status=$?
    set -e

    assert_status "$expected_status" "$status" "$name"
    rm -rf "$tmp"
    trap - RETURN
}

run_review_case() {
    local name="$1"
    local existing_body="$2"
    local expected_status="$3"

    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' RETURN
    export MOCK_GH_LOG="$tmp/gh.log"
    make_mock_gh "$tmp" "$existing_body"

    jq -n \
        --arg body '> **gator-agent**

## PR Review Status

The review is ready for author follow-up.

<details>
<summary>Gator metadata</summary>

- Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' \
        --arg payload '- Gator payload: `5`

</details>' \
        --arg inline_body '> **gator-agent**

**Warning:** Keep this validation bound to the accepted value.' \
        '{
            event: "COMMENT",
            body: ($body + "\n" + $payload),
            comments: [{
                path: "crates/example/src/lib.rs",
                line: 42,
                side: "RIGHT",
                body: $inline_body
            }]
        }' > "$tmp/review.json"

    set +e
    OPENSHELL_REAL_GH="$tmp/mock-gh" "$WRAPPER" api --method POST repos/ai-openshell/openshell/pulls/1865/reviews --input "$tmp/review.json" >/tmp/gh-wrapper-test.out 2>/tmp/gh-wrapper-test.err
    local status=$?
    set -e

    assert_status "$expected_status" "$status" "$name"
    rm -rf "$tmp"
    trap - RETURN
}

same_sha_body='> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`'

OPENSHELL_AGENT_OPTION_GITHUB=app MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_review_case "App can review a head already reviewed by the operator" "" 0
OPENSHELL_AGENT_OPTION_GITHUB=app MOCK_EXISTING_AUTHOR_ID=363243726 MOCK_EXISTING_REVIEW_BODY="$same_sha_body" \
    run_review_case "App cannot review the same head twice" "" 20
MOCK_EXISTING_AUTHOR_ID=43 \
    run_review_case "other operators do not reserve the current user's review slot" "$same_sha_body" 0
run_case "fails closed without the authenticated user identity" "" "$same_sha_body" 21 false user

run_case "blocks duplicate marked comment" \
    "$same_sha_body" \
    '> **gator-agent**

## Re-check After CI Update' \
    20

run_case "allows first marked comment" \
    '> **gator-agent**

## PR Review Status

Head SHA: `different-sha`' \
    '> **gator-agent**

## Follow-Up Needed' \
    0

run_case "allows first versioned review disposition" \
    '' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`' \
    0

run_case "allows unmarked comment" \
    "$same_sha_body" \
    '/ok to test 0e4d7af7722fbedce2307d571b0c937a1eb3250f' \
    0

run_case "allows terminal cleanup" \
    "$same_sha_body" \
    '> **gator-agent**

## Monitoring Complete' \
    0

run_case "allows a same-SHA author nudge" \
    "$same_sha_body" \
    '> **gator-agent**

## Author Follow-Up Nudge

This PR has been in `gator:in-review` for more than 48 business hours with unresolved review feedback.

@author, please respond to the review comments or push an update.' \
    0

run_case "blocks a same-SHA status comment that is not a TTL nudge" \
    "$same_sha_body" \
    '> **gator-agent**

## CI Update

Checks completed for the current head.' \
    20

run_case "blocks new reviewer failure disposition" \
    '' \
    '> **gator-agent**

## Blocked

Gator is blocked from completing the required independent re-review for current head `0e4d7af7722fbedce2307d571b0c937a1eb3250f` because the `principal-engineer-reviewer` sub-agent failed before producing a review result due to a Codex token refresh/authentication error.' \
    20

run_case "ignores legacy reviewer failure disposition" \
    '> **gator-agent**

## Blocked

Gator is blocked from completing the required independent re-review for current head `0e4d7af7722fbedce2307d571b0c937a1eb3250f` because the `principal-engineer-reviewer` sub-agent failed before producing a review result due to a Codex token refresh/authentication error.' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`' \
    0

draft_blocked_body='> **gator-agent**

## Blocked

Gator is blocked because PR #1865 is still marked as a draft.

Next action: @author, mark the pull request ready for review.

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`'

run_case "ignores draft blocker after PR is ready" \
    "$draft_blocked_body" \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `5`' \
    0 \
    false

run_case "blocks duplicate draft blocker while PR remains draft" \
    "$draft_blocked_body" \
    '> **gator-agent**

## Blocked

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' \
    20 \
    true

run_review_case "allows first batched inline review as one disposition" \
    '' \
    0

run_review_case "blocks a later batched inline review for the same SHA" \
    "$same_sha_body" \
    20

run_case "rejects an unversioned review disposition" \
    '' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' \
    22

run_case "fails closed when comment history lookup fails" \
    '' \
    '> **gator-agent**

## PR Review Status

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Gator payload: `2`' \
    21 \
    false \
    comments

process_blocked_body='> **gator-agent**

## Blocked

Required workflows await native approval. Code review remains deferred.

Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`
Review mode: `initial; reviewer deferred for process blockers`
Blocked reason: `test_dispatch_required`'

run_review_case "allows first review after a deferred process report" \
    "$process_blocked_body" 0
MOCK_EXTRA_EXISTING_BODY="$same_sha_body" \
    run_review_case "an actual review still blocks alongside a process report" \
    "$process_blocked_body" 20
run_case "does not allow repeated process reports" \
    "$process_blocked_body" "$process_blocked_body" 20
run_case "does not allow CI updates after a process report" \
    "$process_blocked_body" '> **gator-agent**

## CI Update' 20
run_case "does not allow a review while still draft" \
    "$process_blocked_body" '> **gator-agent**

## PR Review Status' 20 true
run_review_case "does not ignore a blocker with review findings" \
    "$process_blocked_body
Carried finding: GATOR-11111111-01" 20
run_review_case "does not ignore an actual review mentioning deferral" \
    "$process_blocked_body
## PR Review Status
The review found a blocking regression." 20
run_review_case "does not infer review deferral from a generic blocker" \
    '> **gator-agent**

## Blocked
Head SHA: `0e4d7af7722fbedce2307d571b0c937a1eb3250f`' 20

# The App approval is independent of the code-review disposition.
approval_dir="$(mktemp -d)"
cat > "$approval_dir/mock-gh" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$APPROVAL_LOG"
head=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
review_fixture() {
    jq -n --arg head "${APPROVAL_REVIEW_HEAD:-$head}" \
        --arg state "${APPROVAL_PRIOR_STATE:-COMMENTED}" \
        --arg next "${APPROVAL_NEXT_STATE:-gator:watch-pipeline}" \
        --arg findings "${APPROVAL_FINDINGS:-}" \
        --arg decision "${APPROVAL_MAINTAINER_DECISION:-no}" \
        --arg blocked "${APPROVAL_BLOCKED_REASON:-}" \
        --argjson author "${APPROVAL_REVIEW_AUTHOR:-363243726}" '
        [{
            id: 1, user:{id:$author}, state:$state, commit_id:$head,
            body:"> **gator-agent**\n\n## PR Review Status\n\n\($findings)\n\n<details>\n<summary>Gator metadata</summary>\n\n- Head SHA: `\($head)`\n- Maintainer decision required: \($decision)\n- Next state: `\($next)`\n- Blocked reason: \($blocked)\n\n</details>"
        }]'
}
case "$*" in
    'api repos/ai-openshell/openshell/pulls/77')
        labels="${APPROVAL_LABELS:-[]}"
        if [[ "${APPROVAL_LABEL_RACE:-false}" == true ]] &&
            [[ "$(grep -Fxc 'api repos/ai-openshell/openshell/pulls/77' "$APPROVAL_LOG")" -gt 1 ]]; then
            labels='["test:e2e-kubernetes"]'
        fi
        jq -n --arg author "$APPROVAL_AUTHOR" --argjson draft "${APPROVAL_DRAFT:-false}" \
            --arg head "$head" --arg base "${APPROVAL_BASE_REF:-main}" --argjson labels "$labels" \
            '{state:"open",draft:$draft,user:{login:$author},labels:($labels | map({name:.})),head:{sha:$head},base:{ref:$base,repo:{default_branch:"main"}}}' ;;
    *'/actions/workflows/'*'/runs?'*)
        [[ "${APPROVAL_SUITE_LOOKUP_FAIL:-false}" != true ]] || exit 1
        workflow="${2#*/actions/workflows/}"
        workflow="${workflow%%/*}"
        jq -n --arg head "${APPROVAL_SUITE_HEAD:-$head}" --arg workflow "${APPROVAL_SUITE_WORKFLOW:-$workflow}" \
            --arg event "${APPROVAL_SUITE_EVENT:-pull_request}" \
            --arg history "${APPROVAL_SUITE_HISTORY:-none}" \
            --arg partial "${APPROVAL_SUITE_PARTIAL_JOB:-}" '
            {id:100,head_sha:$head,event:$event,path:(".github/workflows/" + $workflow),
             run_attempt:1,created_at:"2026-12-01T00:00:00Z",run_started_at:"2026-12-01T00:00:00Z",
             updated_at:"2026-12-01T00:05:00Z",status:"completed",conclusion:"success"} as $run |
            [{workflow_runs: (if $history == "none" then [] else
                [$run + {id:200,run_started_at:"2026-12-02T00:00:00Z",updated_at:"2026-12-02T00:05:00Z"}] end)},
             {workflow_runs:[$run + (
                if ($history | startswith("rerun-")) or $partial != "" then
                    {run_attempt:2,run_started_at:(if $history == "rerun-queued" then "2026-12-01T00:00:00Z" else "2026-12-03T00:00:00Z" end),
                     updated_at:"2026-12-03T00:00:00Z",
                     status:(if $history == "rerun-pending" then "in_progress" elif $history == "rerun-queued" then "queued" else "completed" end),
                     conclusion:(if $history == "rerun-failed" then "failure" else null end)}
                else {} end)]}]' ;;
    *'/actions/runs/'*'/jobs?filter=all&per_page=100 --paginate --slurp')
        run_id="${2#*/actions/runs/}"
        run_id="${run_id%%/*}"
        windows=false
        if [[ "$(grep '/actions/workflows/' "$APPROVAL_LOG" | tail -n 1)" == *windows-msvc.yml* ]]; then
            windows=true
        fi
        jq -n --arg head "${APPROVAL_SUITE_HEAD:-$head}" \
            --arg conclusion "${APPROVAL_SUITE_CONCLUSION:-success}" \
            --arg status "${APPROVAL_SUITE_STATUS:-completed}" \
            --arg omit "${APPROVAL_SUITE_OMIT:-}" \
            --arg history "${APPROVAL_SUITE_HISTORY:-none}" --arg run "$run_id" --argjson windows "$windows" \
            --arg partial "${APPROVAL_SUITE_PARTIAL_JOB:-}" \
            --arg replacement "${APPROVAL_SUITE_REPLACEMENT:-success}" \
            --argjson duplicate "${APPROVAL_SUITE_NEW_FAILURE:-false}" '
            [
                "Core E2E result",
                "Kubernetes HA E2E result",
                "Kubernetes Credential Drivers E2E result",
                "continuity-integration / E2E suites result",
                "PR lint and test (x64)",
                "PR lint and test (arm64)"
            ] | map(select(. != $omit) | {
                id:1,run_attempt:1,name:.,head_sha:$head,status:$status,conclusion:$conclusion,
                started_at:(if $run == "200" then "2026-12-02T00:00:00Z" else "2026-12-01T00:00:00Z" end)
            }) |
            if $duplicate then . + [.[0] + {id:2,conclusion:"failure"}] else . end |
            if $run == "100" and $history == "rerun-failed" then
                . + map(.id = 10 | .run_attempt = 2 | .conclusion = "failure" | .started_at = "2026-12-03T00:00:00Z")
            elif $run == "100" and $history == "rerun-pending" then
                . + map(.id = 10 | .run_attempt = 2 | .status = "queued" | .conclusion = null | .started_at = null)
            else . end |
            if $partial != "" and $run == "100" then
                map(if .name == $partial then .conclusion = "failure" else . end) +
                [{id:20,run_attempt:2,name:$partial,status:(if $replacement == "pending" then "queued" else "completed" end),
                  conclusion:(if $replacement == "pending" then null else $replacement end),
                  started_at:(if $replacement == "pending" then null else "2026-12-03T00:00:00Z" end)}]
            else . end |
            if $history == "partial-newer-pass" and $run == "100" then
                map(if .name == "PR lint and test (x64)" then .conclusion = "failure" else . end)
            else . end |
            if $run == "200" then
                if $history == "noop" then map(.conclusion = "skipped" | .status = "completed")
                elif $history == "failed" then map(.conclusion = "failure")
                elif $history == "pending" then map(.status = "queued" | .conclusion = null)
                elif $history == "missing" then []
                else . end
            else . end |
            . + [
                {id:3,name:"Resolve PR metadata",status:"completed",conclusion:"success"},
                {id:4,name:"version",status:"completed",
                 conclusion:(if $run == "200" and $history == "noop" then "skipped" else "success" end)}
            ] |
            if $run == "200" and $history == "noop" and $windows then
                # Windows no-op jobs retain their unexpanded matrix name.
                [{id:1,name:"PR lint and test (${{ matrix.arch }})",status:"completed",conclusion:"skipped"}]
            else . end |
            # Split results across pages to exercise pagination.
            [{jobs:.[0:2]}, {jobs:.[2:]}]' ;;
    *'contents/MAINTAINERS.md --raw-field ref=main')
        printf '| Name | GitHub |\n| --- | --- |\n| Mae | [@Maint-One](https://github.com/Maint-One) |\nThanks to [@helper] for help.\n' ;;
    'api repos/ai-openshell/openshell/rules/branches/main')
        jq -n --arg name "${APPROVAL_CHECK_NAME:-OpenShell / Maintainer Approval}" \
            --argjson integration "${APPROVAL_CHECK_INTEGRATION:-15368}" '
            [{type:"required_status_checks",parameters:{required_status_checks:[
                {context:$name,integration_id:$integration}, {context:"CI",integration_id:15368}
            ]}}]' ;;
    'api repos/ai-openshell/openshell/rules/branches/release%2Fnext') printf '[]\n' ;;
    'pr checks 77 --repo ai-openshell/openshell --required --json name,bucket')
        jq -n --arg bucket "${APPROVAL_CI_BUCKET:-pass}" '
            if $bucket == "missing" then [] else [{name:"CI",bucket:$bucket}] end' ;;
    'api graphql --paginate '*)
        jq -n --arg head "$head" --arg decision "${APPROVAL_REVIEW_DECISION:-REVIEW_REQUIRED}" \
            --argjson open "${APPROVAL_OPEN_THREAD:-false}" \
            --arg resolver "${APPROVAL_RESOLVER:-}" \
            --arg carried_resolver "${APPROVAL_CARRIED_RESOLVER:-}" \
            --argjson thread_author "${APPROVAL_THREAD_AUTHOR:-363243726}" '
            def thread($id; $resolved; $login):
                {id:$id,isResolved:$resolved,resolvedBy:(if $login == "" then null else {login:$login} end),
                 comments:{nodes:[{databaseId:2,author:{databaseId:$thread_author},body:"> **gator-agent**\n\n\($id)"}]}};
            {data:{repository:{pullRequest:{
                author:{login:"maintainer"},headRefOid:$head,baseRefOid:("b"*40),reviewDecision:$decision,
                reviewThreads:{nodes:[
                    (if $open or $resolver != "" then thread("GATOR-aaaaaaaa-01"; ($open | not); $resolver) else empty end),
                    (if $carried_resolver != "" then thread("GATOR-bbbbbbbb-01"; true; $carried_resolver) else empty end)
                ]}
            }}}}' ;;
    'api repos/ai-openshell/openshell/pulls/77/reviews?per_page=100 --paginate')
        if [[ "${APPROVAL_REVIEW_SOURCE:-review}" == review ]]; then review_fixture; else printf '[]\n'; fi ;;
    'api repos/ai-openshell/openshell/issues/77/comments?per_page=100 --paginate')
        if [[ "${APPROVAL_REVIEW_SOURCE:-review}" == issue ]]; then review_fixture; else printf '[]\n'; fi ;;
    *) ;;
esac
MOCK
chmod +x "$approval_dir/mock-gh"
approve() {
    local identity="$1" author="$2" commit="$3"
    : > "$approval_dir/log"
    jq -n --arg commit "$commit" '{event:"APPROVE",commit_id:$commit,body:"> **gator-agent**\n\n## Gator Approval"}' > "$approval_dir/review.json"
    PATH="$(dirname "$WRAPPER"):$PATH" \
        APPROVAL_LOG="$approval_dir/log" APPROVAL_AUTHOR="$author" OPENSHELL_AGENT_OPTION_GITHUB="$identity" \
        OPENSHELL_REAL_GH="$approval_dir/mock-gh" "$WRAPPER" api --method POST \
        repos/ai-openshell/openshell/pulls/77/reviews --input "$approval_dir/review.json" \
        >/dev/null 2>"$approval_dir/err"
}
head77=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
approve app maint-one "$head77" || { cat "$approval_dir/err" >&2; exit 1; }
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]
APPROVAL_REVIEW_SOURCE=issue approve app maint-one "$head77"
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]
(
    export APPROVAL_NEXT_STATE=gator:blocked
    export APPROVAL_BLOCKED_REASON=test_dispatch_required
    export APPROVAL_LABELS='["test:e2e","test:e2e-kubernetes","test:e2e:continuity","test:windows"]'
    approve app maint-one "$head77" || { cat "$approval_dir/err" >&2; exit 1; }
    for condition in \
        APPROVAL_SUITE_CONCLUSION=skipped \
        APPROVAL_SUITE_CONCLUSION=failure \
        APPROVAL_SUITE_CONCLUSION=cancelled \
        APPROVAL_SUITE_STATUS=queued \
        APPROVAL_SUITE_STATUS=in_progress \
        APPROVAL_SUITE_HEAD=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
        APPROVAL_SUITE_WORKFLOW=unrelated.yml \
        APPROVAL_SUITE_EVENT=push \
        APPROVAL_SUITE_LOOKUP_FAIL=true \
        APPROVAL_SUITE_NEW_FAILURE=true \
        'APPROVAL_SUITE_OMIT=Core E2E result' \
        'APPROVAL_SUITE_OMIT=Kubernetes HA E2E result' \
        'APPROVAL_SUITE_OMIT=Kubernetes Credential Drivers E2E result' \
        'APPROVAL_SUITE_OMIT=continuity-integration / E2E suites result' \
        'APPROVAL_SUITE_OMIT=PR lint and test (x64)' \
        'APPROVAL_SUITE_OMIT=PR lint and test (arm64)'; do
        if (export "$condition"; approve app maint-one "$head77"); then
            echo "FAIL: selected suites approved with $condition" >&2
            exit 1
        fi
        if [[ "$condition" == APPROVAL_SUITE_OMIT=* ]]; then
            grep -Fq "selected suite '${condition#*=}' in " "$approval_dir/err"
        fi
        if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
    done
    APPROVAL_SUITE_HISTORY=noop approve app maint-one "$head77"
    for history in failed pending missing rerun-failed rerun-pending rerun-queued; do
        if APPROVAL_SUITE_HISTORY="$history" approve app maint-one "$head77"; then
            echo "FAIL: older passing coverage hid newer applicable $history run" >&2
            exit 1
        fi
        grep -Fq "selected suite '" "$approval_dir/err"
        if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
    done
    # Preserve untouched passes across a partial rerun, regardless of suite.
    for spec in 'test:windows|PR lint and test (arm64)' 'test:e2e-kubernetes|Kubernetes HA E2E result'; do
        (
            export APPROVAL_LABELS="[\"${spec%%|*}\"]"
            export APPROVAL_SUITE_PARTIAL_JOB="${spec#*|}"
            approve app maint-one "$head77"
            for replacement in failure pending; do
                if APPROVAL_SUITE_REPLACEMENT="$replacement" approve app maint-one "$head77"; then
                    echo "FAIL: partial rerun ignored $replacement replacement" >&2
                    exit 1
                fi
                if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
            done
        )
    done
    APPROVAL_LABELS='["test:windows"]' APPROVAL_SUITE_PARTIAL_JOB='PR lint and test (arm64)' \
        APPROVAL_SUITE_HISTORY=partial-newer-pass approve app maint-one "$head77"
    # Only selected results are required; unrelated suites may be skipped.
    for labels in '["test:e2e"]' '["test:e2e-kubernetes"]' '["test:e2e:continuity"]' '["test:windows"]'; do
        APPROVAL_LABELS="$labels" approve app maint-one "$head77"
    done
    APPROVAL_LABELS='["test:windows"]' APPROVAL_SUITE_OMIT='Kubernetes HA E2E result' \
        approve app maint-one "$head77"
    APPROVAL_LABELS='[]' APPROVAL_SUITE_CONCLUSION=skipped APPROVAL_CI_BUCKET=skipping \
        approve app maint-one "$head77"
    if APPROVAL_LABELS='[]' APPROVAL_LABEL_RACE=true approve app maint-one "$head77"; then
        echo 'FAIL: approved after selected test labels changed' >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
)
(
    export APPROVAL_NEXT_STATE=gator:blocked
    export APPROVAL_BLOCKED_REASON='`test_dispatch_required`'
    export APPROVAL_FINDINGS=$'Blocking findings:\n- None.\n\nCarried findings:\n- None.'
    approve app maint-one "$head77"
    for condition in \
        APPROVAL_CI_BUCKET=pending \
        APPROVAL_CI_BUCKET=fail \
        APPROVAL_CI_BUCKET=missing \
        APPROVAL_BLOCKED_REASON=merge_conflicts \
        APPROVAL_BLOCKED_REASON= \
        APPROVAL_MAINTAINER_DECISION=yes \
        'APPROVAL_FINDINGS=Blocking findings:
- GATOR-aaaaaaaa-01: Still needs a fix'; do
        # Assign only the named fixture variable for this invocation.
        if (export "$condition"; approve app maint-one "$head77"); then
            echo "FAIL: test-dispatch recovery approved with $condition" >&2
            exit 1
        fi
        if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
    done
)
for case in "user maint-one $head77" "app contributor $head77" "app helper $head77" "app maint-one bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"; do
    # shellcheck disable=SC2086
    if approve $case; then echo "FAIL: approval allowed for: $case" >&2; exit 1; fi
    if grep -q -- '--method POST' "$approval_dir/log"; then echo "FAIL: approval posted for: $case" >&2; exit 1; fi
done
if APPROVAL_CHECK_NAME='Only CI' approve app maint-one "$head77"; then
    echo 'FAIL: approved without a required maintainer approval gate' >&2
    exit 1
fi
if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
for condition in \
    APPROVAL_CHECK_INTEGRATION=null \
    APPROVAL_BASE_REF=release/next \
    APPROVAL_REVIEW_SOURCE=none \
    APPROVAL_REVIEW_HEAD=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb \
    APPROVAL_REVIEW_AUTHOR=43 \
    APPROVAL_NEXT_STATE=gator:in-review \
    APPROVAL_OPEN_THREAD=true \
    APPROVAL_REVIEW_DECISION=CHANGES_REQUESTED \
    APPROVAL_CI_BUCKET=pending \
    APPROVAL_CI_BUCKET=fail \
    APPROVAL_CI_BUCKET=missing; do
    export "$condition"
    if approve app maint-one "$head77"; then
        echo "FAIL: approval allowed for $condition" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
    unset "${condition%%=*}"
done

# All same-head cases reuse the original App disposition, including its state.
export APPROVAL_NEXT_STATE=gator:in-review
export APPROVAL_FINDINGS=$'Blocking findings:\n- `GATOR-aaaaaaaa-01` · Fix the new finding\n\nCarried findings:\n- `GATOR-bbbbbbbb-01`: Address the earlier finding\n\nNon-blocking suggestions:\n- Follow up separately in GATOR-aaaaaaaa-02'
export APPROVAL_RESOLVER=Maint-One APPROVAL_CARRIED_RESOLVER=maint-one
for condition in \
    APPROVAL_OPEN_THREAD=true \
    APPROVAL_RESOLVER=contributor \
    APPROVAL_RESOLVER=gator-review-bot[bot] \
    APPROVAL_CARRIED_RESOLVER= \
    APPROVAL_THREAD_AUTHOR=43 \
    APPROVAL_MAINTAINER_DECISION='yes — scope decision' \
    APPROVAL_CI_BUCKET=pending; do
    if (export "$condition"; approve app maint-one "$head77"); then
        echo "FAIL: same-head approval allowed for $condition" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
done
if APPROVAL_FINDINGS="${APPROVAL_FINDINGS/Non-blocking suggestions:/Blocking findings:}" approve app maint-one "$head77"; then
    echo 'FAIL: same-head approval allowed for an untracked blocker' >&2
    exit 1
fi
if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
approve app maint-one "$head77" || { cat "$approval_dir/err" >&2; exit 1; }
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]

# A blank line within one findings list must not hide the second blocker.
export APPROVAL_FINDINGS="${APPROVAL_FINDINGS//$'Carried findings:\n'/}"
if APPROVAL_CARRIED_RESOLVER= approve app maint-one "$head77"; then
    echo 'FAIL: same-head approval skipped a blocker after a blank line' >&2
    exit 1
fi
if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
approve app maint-one "$head77" || { cat "$approval_dir/err" >&2; exit 1; }
[[ "$(grep -c -- '--method POST' "$approval_dir/log")" == 1 ]]
unset APPROVAL_NEXT_STATE APPROVAL_FINDINGS APPROVAL_RESOLVER APPROVAL_CARRIED_RESOLVER

for state in APPROVED DISMISSED; do
    if APPROVAL_PRIOR_STATE="$state" approve app maint-one "$head77"; then
        echo "FAIL: duplicate approval posted after $state" >&2
        exit 1
    fi
    if grep -q -- '--method POST' "$approval_dir/log"; then exit 1; fi
done
for arg in --approve -a; do
    if OPENSHELL_AGENT_OPTION_GITHUB=app OPENSHELL_REAL_GH="$approval_dir/mock-gh" \
        APPROVAL_LOG="$approval_dir/log" "$WRAPPER" pr review 77 "$arg" >/dev/null 2>&1; then
        echo "FAIL: gh pr review accepted an App approval without an explicit reviewed commit" >&2
        exit 1
    fi
done
# The App and user identities can both submit a COMMENT review.
jq -n '{event:"COMMENT",body:"note"}' > "$approval_dir/review.json"
for identity in user app; do
    APPROVAL_LOG="$approval_dir/log" OPENSHELL_AGENT_OPTION_GITHUB="$identity" \
        OPENSHELL_REAL_GH="$approval_dir/mock-gh" "$WRAPPER" api --method POST \
        repos/ai-openshell/openshell/pulls/77/reviews --input "$approval_dir/review.json" >/dev/null
done
profile="$(dirname "$WRAPPER")/../providers/github-app-gator.yaml"
ruby -ryaml -e '
  endpoints = YAML.safe_load_file(ARGV.fetch(0)).fetch("endpoints")
  writes = endpoints.flat_map { |e| e.fetch("rules", []) }
    .filter_map { |rule| rule["allow"] }.select { |rule| rule["method"] == "POST" }
  abort "App cannot submit reviews to OpenShell" unless writes.any? { |rule| rule.fetch("path") == "/repos/ai-openshell/openshell/pulls/*/reviews" }
' "$profile"
rm -rf "$approval_dir"

printf 'PASS: gh same-SHA guard tests\n'
