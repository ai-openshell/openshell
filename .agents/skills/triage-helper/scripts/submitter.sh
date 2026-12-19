#!/usr/bin/env bash
# Print a JSON profile of an issue or PR author: identity, affiliation, and
# contribution counts in the repo, excluding the item itself. Read-only.
# Usage: bash submitter.sh <issue-or-pr-number> [owner/repo]
set -euo pipefail

num="${1#\#}"
repo="${2:-ai-openshell/openshell}"

item=$(gh api "repos/$repo/issues/$num" \
  --jq '{login: .user.login, association: .author_association, state, state_reason,
         is_pr: (.pull_request != null), merged: (.pull_request.merged_at != null)}')
login=$(jq -r .login <<<"$item")

user=$(gh api "users/$login" --jq '{name, company, location, blog, bio, created_at}')

# Read-only: every call below is an HTTP GET.
count() {
  gh api -X GET search/issues -f q="repo:$repo author:$login $1" -f per_page=1 --jq .total_count
}
counts=$(jq -n \
  --argjson prs_merged          "$(count 'is:pr is:merged')" \
  --argjson prs_closed_unmerged "$(count 'is:pr is:closed is:unmerged')" \
  --argjson prs_open            "$(count 'is:pr is:open')" \
  --argjson issues_completed    "$(count 'is:issue is:closed reason:completed')" \
  --argjson issues_not_planned  "$(count 'is:issue is:closed reason:"not planned"')" \
  --argjson issues_duplicate    "$(count 'is:issue is:closed reason:duplicate')" \
  --argjson issues_open         "$(count 'is:issue is:open')" \
  '$ARGS.named')

# Remove the item under triage from its own bucket so counts are "other" work.
jq -n --argjson item "$item" --argjson user "$user" --argjson counts "$counts" '
  ($item | if .is_pr then
             (if .state == "open" then "prs_open"
              elif .merged then "prs_merged"
              else "prs_closed_unmerged" end)
           elif .state == "open" then "issues_open"
           elif .state_reason == "not_planned" then "issues_not_planned"
           elif .state_reason == "duplicate" then "issues_duplicate"
           else "issues_completed" end) as $self
  | {
      login: $item.login,
      profile_url: "https://github.com/\($item.login)",
      name: $user.name,
      company: $user.company,
      location: $user.location,
      bio: $user.bio,
      blog: $user.blog,
      account_created: $user.created_at,
      author_association: $item.association,
      counts_excluding_this_item: ($counts | .[$self] -= 1)
    }'
