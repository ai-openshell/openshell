#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
notes=${OVERRIDE_NOTES:-}
candidate=${OVERRIDE_CANDIDATE:-}
selected=${SELECTED_CANDIDATE:-}
if [[ -z $notes && -z $candidate ]]; then
  [[ ${1:-validate} == validate || ${1:-validate} == validate-selected ]] || {
    echo 'No release notes override supplied' >&2
    exit 1
  }
  exit 0
fi
if [[ -z ${notes//[[:space:]]/} || -z $candidate ]]; then
  echo 'Both nonempty override notes and their prerelease candidate are required' >&2
  exit 1
fi
if [[ ${NOTES_ONLY:-false} == true ]]; then
  echo 'Release notes overrides cannot be used with notes-only' >&2
  exit 1
fi
if [[ -n $selected && $candidate != "$selected" ]]; then
  echo 'Release notes override candidate does not match the selected prerelease' >&2
  exit 1
fi
case ${1:-validate} in
  validate) ;;
  validate-selected) : "${selected:?selected candidate required}" ;;
  write)
    : "${selected:?selected candidate required}"
    : "${RELEASE_TAG:?stable release tag required}"
    : "${2:?output path required}"
    printf '%s\n' "${notes//"$candidate"/"$RELEASE_TAG"}" > "$2"
    ;;
  *) echo 'Unknown action' >&2; exit 1 ;;
esac
