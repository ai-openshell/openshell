#!/usr/bin/env bash
# Print a JSON profile of an issue or PR author: identity, affiliation, and
# contribution counts in the repo, excluding the item itself. Read-only.
# Usage: bash submitter.sh <issue-or-pr-number> [owner/repo] [repository-id]
set -euo pipefail

num="${1#\#}"
repo="${2:-ai-openshell/openshell}"

root="repos/$repo"
if [[ -n "${3:-}" ]]; then
  [[ "$3" =~ ^[1-9][0-9]*$ ]] || exit 2
  root="repositories/$3"
fi
item=$(gh api "$root/issues/$num" \
  --jq '{login: .user.login, association: .author_association, is_pr: (.pull_request != null)}')
login=$(jq -r .login <<<"$item")

user=$(gh api "users/$login" --jq '{name, company, location, blog, bio, created_at}')

# The repository issues endpoint includes PRs. Its pagination links retain
# the repository ID. Discard partial history if any page fails.
history=$(gh api -X GET "$root/issues" --paginate \
  -f creator="$login" -f state=all -f per_page=100 \
  --jq '[.[] | {number, state, state_reason, is_pr: (.pull_request != null),
                 merged: (.pull_request.merged_at != null)}]' | jq -s 'add // []') || history=null

printf '%s\n' "$history" | jq --argjson num "$num" --argjson item "$item" --argjson user "$user" \
  ' . as $all | {
      login: $item.login,
      profile_url: "https://github.com/\($item.login)",
      is_pr: $item.is_pr,
      name: $user.name,
      company: $user.company,
      location: $user.location,
      bio: $user.bio,
      blog: $user.blog,
      account_created: $user.created_at,
      author_association: $item.association,
      # null when contribution history is unavailable.
      counts_excluding_this_item: (if $all == null then null else
        [$all[] | select(.number != $num)
         | if .is_pr then
             (if .state == "open" then "prs_open"
              elif .merged then "prs_merged"
              else "prs_closed_unmerged" end)
           elif .state == "open" then "issues_open"
           elif .state_reason == "not_planned" then "issues_not_planned"
           elif .state_reason == "duplicate" then "issues_duplicate"
           else "issues_completed" end]
        | reduce .[] as $b (
            {prs_merged: 0, prs_closed_unmerged: 0, prs_open: 0, issues_completed: 0,
             issues_not_planned: 0, issues_duplicate: 0, issues_open: 0};
            .[$b] += 1)
      end)
    }'
