#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
script="$(dirname "$0")/release-notes-override.sh"
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT
export OVERRIDE_NOTES='' OVERRIDE_CANDIDATE='' SELECTED_CANDIDATE='' NOTES_ONLY=false RELEASE_TAG=v0.1.13
bash "$script" validate
bash "$script" validate-selected
# Keep command substitution literal to test that notes never execute as shell code.
# shellcheck disable=SC2016
export OVERRIDE_NOTES='Notes for v0.1.13-pre.7
$(touch SHOULD_NOT_RUN)'
export OVERRIDE_CANDIDATE=v0.1.13-pre.7
export SELECTED_CANDIDATE=v0.1.13-pre.7
bash "$script" validate
bash "$script" write "$tmpdir/notes.md"
# shellcheck disable=SC2016
expected='Notes for v0.1.13
$(touch SHOULD_NOT_RUN)'
[[ $(cat "$tmpdir/notes.md") == "$expected" ]]
[[ ! -e SHOULD_NOT_RUN ]]
export SELECTED_CANDIDATE=v0.1.13-pre.8
if bash "$script" validate; then exit 1; fi
export SELECTED_CANDIDATE=''
if bash "$script" validate-selected; then exit 1; fi
export OVERRIDE_NOTES=' '
if bash "$script" validate; then exit 1; fi
export OVERRIDE_NOTES='notes' OVERRIDE_CANDIDATE=''
if bash "$script" validate; then exit 1; fi
export OVERRIDE_NOTES='' OVERRIDE_CANDIDATE=v0.1.13-pre.7
if bash "$script" validate; then exit 1; fi
export OVERRIDE_NOTES='notes' NOTES_ONLY=true
if bash "$script" validate; then exit 1; fi
printf 'release notes override tests passed\n'
