#!/usr/bin/env bash

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

SUPERVISOR_UNDER_TEST="${SUPERVISOR_UNDER_TEST:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/supervisor.sh}"

fail() {
    printf 'not ok - %s\n' "$*" >&2
    exit 1
}

assert_contains() {
    local file="$1"
    local expected="$2"
    if ! grep -Fq "$expected" "$file"; then
        printf 'missing expected text: %s\n' "$expected" >&2
        printf '%s\n' '--- output ---' >&2
        sed -n '1,200p' "$file" >&2
        fail "assert_contains failed"
    fi
}

make_payload() {
    local dir="$1"
    local adapter_body="$2"

    mkdir -p "$dir/runtime/harnesses/test"
    printf 'test prompt\n' > "$dir/agent-prompt.md"
    cp "$SUPERVISOR_UNDER_TEST" "$dir/runtime/supervisor.sh"
    cat > "$dir/runtime/harnesses/test/exec.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
$adapter_body
EOF
    chmod +x "$dir/runtime/harnesses/test/exec.sh"
}

run_supervisor() {
    local payload_dir="$1"
    local mode="$2"
    local output_file="$3"

    set +e
    OPENSHELL_AGENT_HARNESS=test \
        OPENSHELL_AGENT_RUN_MODE="$mode" \
        OPENSHELL_AGENT_POLL_INTERVAL_SECONDS="${OPENSHELL_AGENT_POLL_INTERVAL_SECONDS:-1}" \
        OPENSHELL_AGENT_MAX_TRANSIENT_FAILURES=2 \
        OPENSHELL_AGENT_HEARTBEAT_SECONDS="${OPENSHELL_AGENT_HEARTBEAT_SECONDS:-0}" \
        OPENSHELL_AGENT_STATE_DIR="${OPENSHELL_AGENT_TEST_STATE_DIR:-$payload_dir/state}" \
        OPENSHELL_AGENT_STATE_HISTORY_LIMIT="${OPENSHELL_AGENT_STATE_HISTORY_LIMIT:-100}" \
        OPENSHELL_AGENT_TEST_STATE="${OPENSHELL_AGENT_TEST_STATE:-}" \
        bash "$payload_dir/runtime/supervisor.sh" > "$output_file" 2>&1
    local status=$?
    set -e
    return "$status"
}

test_once_requires_sentinel() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" "exit 0"

    if run_supervisor "$tmp/payload" once "$tmp/output"; then
        fail "once mode succeeded without sentinel"
    fi
    printf 'ok - once requires sentinel\n'
}

test_watch_retries_missing_sentinel_until_complete() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
state_file="${OPENSHELL_AGENT_TEST_STATE:?}"
count=0
if [[ -f "$state_file" ]]; then
    count="$(cat "$state_file")"
fi
count=$((count + 1))
printf "%s\n" "$count" > "$state_file"
if [[ "$count" -lt 3 ]]; then
    printf "%s\n" "ERROR: stream disconnected before completion" >&2
    exit 1
fi
printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
'

    OPENSHELL_AGENT_TEST_STATE="$tmp/state" run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/output" "transient watch failure 1"
    assert_contains "$tmp/output" "transient watch failure 2"
    assert_contains "$tmp/output" "openshell-agent: complete (done)"
    printf 'ok - watch retries missing sentinel until complete\n'
}

test_watch_retries_invalid_status_until_complete() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
state_file="${OPENSHELL_AGENT_TEST_STATE:?}"
count=0
if [[ -f "$state_file" ]]; then
    count="$(cat "$state_file")"
fi
count=$((count + 1))
printf "%s\n" "$count" > "$state_file"
if [[ "$count" -lt 2 ]]; then
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"nonsense\",\"reason\":\"bad\"}"
    exit 0
fi
printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
'

    OPENSHELL_AGENT_TEST_STATE="$tmp/state" run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/output" "invalid OPENSHELL_AGENT_RESULT status: nonsense"
    assert_contains "$tmp/output" "openshell-agent: complete (done)"
    printf 'ok - watch retries invalid status until complete\n'
}

test_watch_retries_malformed_terminal_json_until_complete() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
state_file="${OPENSHELL_AGENT_TEST_STATE:?}"
count=0
if [[ -f "$state_file" ]]; then
    count="$(cat "$state_file")"
fi
count=$((count + 1))
printf "%s\n" "$count" > "$state_file"
if [[ "$count" -lt 2 ]]; then
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\""
    exit 0
fi
printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
'

    OPENSHELL_AGENT_TEST_STATE="$tmp/state" run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/output" "malformed OPENSHELL_AGENT_RESULT JSON"
    assert_contains "$tmp/output" "openshell-agent: complete (done)"
    printf 'ok - watch retries malformed terminal JSON until complete\n'
}

test_watch_retries_failed_alias_until_complete() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
state_file="${OPENSHELL_AGENT_TEST_STATE:?}"
count=0
if [[ -f "$state_file" ]]; then
    count="$(cat "$state_file")"
fi
count=$((count + 1))
printf "%s\n" "$count" > "$state_file"
if [[ "$count" -lt 2 ]]; then
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"failed\",\"reason\":\"legacy\"}"
    exit 0
fi
printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
'

    OPENSHELL_AGENT_TEST_STATE="$tmp/state" run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/output" "invalid OPENSHELL_AGENT_RESULT status: failed"
    assert_contains "$tmp/output" "openshell-agent: complete (done)"
    printf 'ok - watch retries failed alias until complete\n'
}

test_watch_terminal_failure_exits() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" 'printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"terminal_failure\",\"reason\":\"fatal\"}"'

    if run_supervisor "$tmp/payload" watch "$tmp/output"; then
        fail "watch mode succeeded after terminal failure"
    fi
    assert_contains "$tmp/output" "openshell-agent: terminal failure (fatal)"
    printf 'ok - watch terminal failure exits\n'
}

test_watch_transient_failure_honors_next_poll_seconds() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
state_file="${OPENSHELL_AGENT_TEST_STATE:?}"
count=0
if [[ -f "$state_file" ]]; then
    count="$(cat "$state_file")"
fi
count=$((count + 1))
printf "%s\n" "$count" > "$state_file"
if [[ "$count" -lt 2 ]]; then
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"transient_failure\",\"reason\":\"github_transport_eof\",\"next_poll_seconds\":1}"
    exit 0
fi
printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
'

    OPENSHELL_AGENT_TEST_STATE="$tmp/state" \
        OPENSHELL_AGENT_POLL_INTERVAL_SECONDS=10 \
        run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/output" "transient watch failure 1 (github_transport_eof); retrying in 1s"
    assert_contains "$tmp/output" "openshell-agent: complete (done)"
    jq -e '.trigger == "retry"' "$tmp/payload/state/status.json" >/dev/null
    printf 'ok - watch transient failure honors next_poll_seconds\n'
}

test_watch_prints_active_cycle_heartbeat() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
sleep 2
printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
'

    OPENSHELL_AGENT_HEARTBEAT_SECONDS=1 run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/output" "openshell-agent: still running watch cycle 1 with harness test after 1s"
    assert_contains "$tmp/output" "openshell-agent: complete (done)"
    printf 'ok - watch prints active cycle heartbeat\n'
}

test_watch_without_wake_fifo() (
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/state"
    echo untouched > "$tmp/state/wake.fifo"
    make_payload "$tmp/payload" "$(cat <<'ADAPTER'
if [[ "$(jq -r .cycle "$OPENSHELL_AGENT_STATE_DIR/status.json")" == 1 ]]; then
    echo 'OPENSHELL_AGENT_RESULT {"status":"waiting","next_poll_seconds":2}'
else
    echo 'OPENSHELL_AGENT_RESULT {"status":"complete"}'
fi
ADAPTER
)"
    OPENSHELL_AGENT_TEST_STATE_DIR="$tmp/state" OPENSHELL_AGENT_HEARTBEAT_SECONDS=1 \
        run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/output" "wake disabled"
    assert_contains "$tmp/output" "still waiting"
    [[ "$(cat "$tmp/state/wake.fifo")" == untouched ]] || fail "replaced a non-pipe"
    jq -es '
        map(.trigger) == ["startup","startup","schedule","schedule"]
        and .[-1].result.status == "complete"
    ' "$tmp/state/history.jsonl" >/dev/null
    printf 'ok - failed wake setup preserves scheduled cycles and heartbeats\n'
)

wait_for() {
    local output="$1" i
    shift
    for ((i = 0; i < 60; i++)); do
        if "$@" 2>/dev/null; then return; fi
        sleep 0.05
    done
    cat "$output" >&2
    fail "timed out waiting for $*"
}

test_watch_wake() (
    local heartbeat="$1" tmp pid
    tmp="$(mktemp -d)"
    export OPENSHELL_AGENT_STATE_DIR="$tmp/state"
    make_payload "$tmp/payload" "$(cat <<'ADAPTER'
state="$OPENSHELL_AGENT_STATE_DIR"
cycle="$(jq -r .cycle "$state/status.json")"
cat "$1" > "$state/prompt-$cycle"
case "$cycle" in
    1) echo 'OPENSHELL_AGENT_RESULT {"status":"blocked","next_poll_seconds":900,"notes":"keep me"}' ;;
    2)
        touch "$state/active"
        until [[ -f "$state/release" ]]; do sleep 0.05; done
        echo 'OPENSHELL_AGENT_RESULT {"status":"waiting","next_poll_seconds":900,"notes":"finished normally"}'
        ;;
    3) echo 'OPENSHELL_AGENT_RESULT {"status":"waiting","next_poll_seconds":1}' ;;
    4) echo 'OPENSHELL_AGENT_RESULT {"status":"complete"}' ;;
esac
ADAPTER
)"
    OPENSHELL_AGENT_HARNESS=test OPENSHELL_AGENT_RUN_MODE=watch \
        OPENSHELL_AGENT_HEARTBEAT_SECONDS="$heartbeat" \
        bash "$tmp/payload/runtime/supervisor.sh" > "$tmp/output" 2>&1 &
    pid=$!
    trap '
        if [[ -n "$pid" ]]; then
            [[ ! -d "$tmp/state" ]] || touch "$tmp/state/release"
            kill "$pid" 2>/dev/null || true
            wait "$pid" || true
        fi
        rm -rf "$tmp"
    ' EXIT

    if [[ "$heartbeat" == 0 ]]; then
        wait_for "$tmp/output" grep -q 'sleeping 900s outside harness' "$tmp/output"
    else
        wait_for "$tmp/output" grep -q 'still waiting' "$tmp/output"
    fi
    bash "$tmp/payload/runtime/supervisor.sh" wake
    wait_for "$tmp/output" test -f "$tmp/state/active"
    jq -e '.cycle == 2 and .supervisor_state == "running" and .trigger == "wake"' \
        "$tmp/state/status.json" >/dev/null

    # Keep the adapter busy until both requests have been acknowledged.
    bash "$tmp/payload/runtime/supervisor.sh" wake
    bash "$tmp/payload/runtime/supervisor.sh" wake
    [[ ! -e "$tmp/state/prompt-3" ]] || fail "overlapping harness cycles"
    touch "$tmp/state/release"
    wait_for "$tmp/output" test -f "$tmp/state/prompt-3"
    wait_for "$tmp/output" grep -q '"supervisor_state":"terminal"' "$tmp/state/status.json"
    wait "$pid"
    pid=""
    cmp "$tmp/state/prompt-1" "$tmp/state/prompt-3"
    jq -es '
        map(.trigger) == ["startup","startup","wake","wake","wake","wake","schedule","schedule"]
        and .[1].result.notes == "keep me"
        and .[3].result.notes == "finished normally" and .[3].harness_exit_code == 0
        and .[-1].cycle == 4 and .[-1].result.status == "complete"
    ' "$tmp/state/history.jsonl" >/dev/null
    [[ ! -e "$tmp/state/wake.fifo" ]] || fail "wake pipe survived exit"
    printf 'ok - wake interrupts sleep, queues one follow-up and resumes schedule (heartbeat %s)\n' "$heartbeat"
)

test_watch_replaces_stale_wake_fifo() (
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/state"
    mkfifo "$tmp/state/wake.fifo"
    make_payload "$tmp/payload" "echo 'OPENSHELL_AGENT_RESULT {\"status\":\"complete\"}'"
    OPENSHELL_AGENT_TEST_STATE_DIR="$tmp/state" run_supervisor "$tmp/payload" watch "$tmp/output"
    if grep -q 'wake disabled' "$tmp/output"; then fail "leftover wake pipe disabled wake"; fi
    printf 'ok - watcher replaces a wake pipe left by a killed supervisor\n'
)

test_python_json_fallback() (
    local tmp tool writer path
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    mkdir "$tmp/bin"
    # Keep jq available to the assertions but hide it from the second supervisor.
    for tool in bash date dirname env grep mkdir mktemp mv node python3 rm sed tail tee; do
        ln -s "$(command -v "$tool")" "$tmp/bin/$tool"
    done
    if PATH="$tmp/bin" command -v jq >/dev/null; then fail "jq visible on fallback PATH"; fi
    make_payload "$tmp/payload" "echo 'OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"notes\":\"finished\"}'"
    for writer in jq python; do
        path="$PATH"
        if [[ "$writer" == python ]]; then path="$tmp/bin"; fi
        PATH="$path" OPENSHELL_AGENT_TEST_STATE_DIR="$tmp/$writer" \
            run_supervisor "$tmp/payload" once "$tmp/$writer.log"
        jq -Sc 'del(.recorded_at)' "$tmp/$writer/history.jsonl" > "$tmp/$writer.jsonl"
    done
    cmp "$tmp/jq.jsonl" "$tmp/python.jsonl" || fail "jq and Python state records differ"
    printf 'ok - Python fallback matches jq state records\n'
)

test_wake_ignores_stray_bytes() (
    local tmp pid
    tmp="$(mktemp -d)"
    export OPENSHELL_AGENT_STATE_DIR="$tmp/state"
    make_payload "$tmp/payload" "$(cat <<'ADAPTER'
if [[ "$(jq -r .cycle "$OPENSHELL_AGENT_STATE_DIR/status.json")" == 1 ]]; then
    printf '\n\0' > "$OPENSHELL_AGENT_STATE_DIR/wake.fifo"
    echo 'OPENSHELL_AGENT_RESULT {"status":"waiting","next_poll_seconds":900}'
else
    echo 'OPENSHELL_AGENT_RESULT {"status":"complete"}'
fi
ADAPTER
)"
    OPENSHELL_AGENT_HARNESS=test OPENSHELL_AGENT_RUN_MODE=watch OPENSHELL_AGENT_HEARTBEAT_SECONDS=0 \
        bash "$tmp/payload/runtime/supervisor.sh" > "$tmp/output" 2>&1 &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
    wait_for "$tmp/output" grep -q 'openshell-agent: complete' "$tmp/output"
    printf 'ok - stray bytes after a wake do not block the supervisor\n'
)

test_wake_requires_live_watcher() (
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    export OPENSHELL_AGENT_STATE_DIR="$tmp/state"
    mkdir "$tmp/state"
    if bash "$SUPERVISOR_UNDER_TEST" wake > "$tmp/output" 2>&1; then
        fail "wake succeeded without a watcher"
    fi
    echo untouched > "$tmp/state/wake.fifo"
    if bash "$SUPERVISOR_UNDER_TEST" wake > "$tmp/output" 2>&1; then
        fail "wake accepted a regular file"
    fi
    [[ "$(cat "$tmp/state/wake.fifo")" == untouched ]] || fail "wake overwrote a regular file"
    rm "$tmp/state/wake.fifo"
    mkfifo "$tmp/state/wake.fifo"
    if bash "$SUPERVISOR_UNDER_TEST" wake > "$tmp/output" 2>&1; then
        fail "wake succeeded on a stale pipe"
    fi
    assert_contains "$tmp/output" "no running watch-mode supervisor"
    printf 'ok - wake refuses missing and stale watchers\n'
)

test_persists_agent_notes_and_terminal_state() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" 'printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\",\"notes\":\"The current head is ready. No further action is needed.\"}"'

    run_supervisor "$tmp/payload" once "$tmp/output"
    assert_contains "$tmp/payload/state/status.json" '"supervisor_state":"terminal"'
    assert_contains "$tmp/payload/state/status.json" '"trigger":"once"'
    assert_contains "$tmp/payload/state/status.json" '"notes":"The current head is ready. No further action is needed."'
    assert_contains "$tmp/payload/state/status.json" '"harness_exit_code":0'
    [[ "$(wc -l < "$tmp/payload/state/history.jsonl")" -eq 2 ]] || fail "expected running and terminal history records"
    printf 'ok - persists agent notes and terminal state\n'
}

test_bounds_state_history() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
state_file="${OPENSHELL_AGENT_TEST_STATE:?}"
count=0
if [[ -f "$state_file" ]]; then count="$(cat "$state_file")"; fi
count=$((count + 1))
printf "%s\n" "$count" > "$state_file"
if [[ "$count" -lt 2 ]]; then
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"waiting\",\"reason\":\"checks_pending\",\"next_poll_seconds\":1,\"notes\":\"Checks are still running. Gator will inspect them next cycle.\"}"
else
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\",\"notes\":\"The work is complete.\"}"
fi
'

    OPENSHELL_AGENT_TEST_STATE="$tmp/count" \
        OPENSHELL_AGENT_STATE_HISTORY_LIMIT=2 \
        run_supervisor "$tmp/payload" watch "$tmp/output"
    [[ "$(wc -l < "$tmp/payload/state/history.jsonl")" -eq 2 ]] || fail "expected bounded history"
    assert_contains "$tmp/payload/state/history.jsonl" '"cycle":2'
    assert_contains "$tmp/payload/state/status.json" '"notes":"The work is complete."'
    printf 'ok - bounds state history\n'
}

test_runtime_prompt_is_literal_and_stable() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
[[ -z "${OPENSHELL_AGENT_TASK+x}" ]] || exit 20
cat "$1" > "${OPENSHELL_AGENT_TEST_STATE}.prompt"
state_file="${OPENSHELL_AGENT_TEST_STATE}"
if [[ ! -f "$state_file" ]]; then
    cp "${state_file}.prompt" "${state_file}.first"
    touch "$state_file"
    # Even if a cycle could alter the template, it must not change the captured
    # instructions for the next cycle.
    printf "tampered prompt" > "$(dirname "${BASH_SOURCE[0]}")/../../../agent-prompt.md"
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"waiting\",\"reason\":\"checks_pending\",\"next_poll_seconds\":1}"
else
    cmp "${state_file}.first" "${state_file}.prompt"
    printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
fi
'
    printf '%s\n' '{{HARNESS}}/{{RUN_MODE}}/{{POLL_INTERVAL_SECONDS}}' '{{USER_PROMPT}}' > "$tmp/payload/agent-prompt.md"
    # Shell syntax, template tokens, and sentinel-like text in the assignment
    # must all remain literal instruction data.
    local task='Review PR #123; $(exit 99) `exit 98` {{RUN_MODE}} & /ok to test'
    OPENSHELL_AGENT_TASK="$task" OPENSHELL_AGENT_TEST_STATE="$tmp/count" \
        run_supervisor "$tmp/payload" watch "$tmp/output"
    assert_contains "$tmp/count.prompt" 'test/watch/1'
    assert_contains "$tmp/count.prompt" "$task"
    [[ "$(grep -Fc "$task" "$tmp/count.prompt")" -eq 1 ]] || fail "task duplicated"
    printf 'ok - runtime prompt is literal and stable across cycles\n'
}

test_missing_runtime_task_fails_closed() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" 'touch "${OPENSHELL_AGENT_TEST_STATE}"'
    printf '%s\n' '{{USER_PROMPT}}' > "$tmp/payload/agent-prompt.md"
    if OPENSHELL_AGENT_TASK='' OPENSHELL_AGENT_TEST_STATE="$tmp/started" \
        run_supervisor "$tmp/payload" once "$tmp/output"; then
        fail "missing task accepted"
    fi
    [[ ! -e "$tmp/started" ]] || fail "harness started without task"
    assert_contains "$tmp/output" 'Missing or unsupported runtime prompt variable: USER_PROMPT'
    printf 'ok - missing runtime task fails closed\n'
}

test_renders_runtime_options() {
    local tmp
    tmp="$(mktemp -d)"
    make_payload "$tmp/payload" '
cat "$1" > "${OPENSHELL_AGENT_TEST_STATE}.prompt"
printf "%s\n" "OPENSHELL_AGENT_RESULT {\"status\":\"complete\",\"reason\":\"done\"}"
'
    printf '%s\n' 'Reviewer: {{OPTION_REVIEWER}}' '{{USER_PROMPT}}' > "$tmp/payload/agent-prompt.md"
    OPENSHELL_AGENT_OPTION_REVIEWER=team OPENSHELL_AGENT_TASK=task \
        OPENSHELL_AGENT_TEST_STATE="$tmp/state" run_supervisor "$tmp/payload" once "$tmp/output" ||
        fail "runtime option prompt failed"
    assert_contains "$tmp/state.prompt" 'Reviewer: team'
    # A template that uses an option the launcher did not pass fails closed.
    if OPENSHELL_AGENT_TASK=task OPENSHELL_AGENT_TEST_STATE="$tmp/missing" \
        run_supervisor "$tmp/payload" once "$tmp/output"; then
        fail "missing runtime option accepted"
    fi
    assert_contains "$tmp/output" 'Missing or unsupported runtime prompt variable: OPTION_REVIEWER'
    printf 'ok - runtime options render into the prompt and fail closed when missing\n'
}

test_once_requires_sentinel
test_renders_runtime_options
test_watch_retries_missing_sentinel_until_complete
test_watch_retries_invalid_status_until_complete
test_watch_retries_malformed_terminal_json_until_complete
test_watch_retries_failed_alias_until_complete
test_watch_terminal_failure_exits
test_watch_transient_failure_honors_next_poll_seconds
test_watch_prints_active_cycle_heartbeat
test_watch_without_wake_fifo
test_watch_wake 1
test_watch_wake 0
test_watch_replaces_stale_wake_fifo
test_python_json_fallback
test_wake_ignores_stray_bytes
test_wake_requires_live_watcher
test_persists_agent_notes_and_terminal_state
test_bounds_state_history
test_runtime_prompt_is_literal_and_stable
test_missing_runtime_task_fails_closed
