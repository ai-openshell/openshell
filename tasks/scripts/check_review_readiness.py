#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Ensure pull requests are ready for review by the appropriate people."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, replace
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[2] / ".agents" / "agents" / "labeler" / "bin"),
)

from acceptance import ACCEPTED_LABEL, evaluate_pr_accepted_work
from check_maintainer_approval import parse_maintainers

HEADER = ["Name", "GitHub ID", "Company/Organization"]
LABEL = re.compile(r"(?:area|topic):[a-z0-9]+(?:[-:][a-z0-9]+)*")
PROFILE = re.compile(r"\[@([a-z0-9-]+)\]\(https://github\.com/([a-z0-9-]+)/?\)", re.I)
ACCEPTANCE_ERROR = (
    "PR is not accepted work: the author needs repository write access "
    "or state:accepted on the PR or a referenced issue"
)
DRAFT_COMMENT_MARKER = "<!-- openshell-review-readiness:unaccepted-work -->"
DRAFT_COMMENT = (
    "This PR has been automatically moved to draft because it's not associated "
    "with an issue that is accepted work. You're welcome to continue to work on "
    'it while it\'s in draft mode; it will be allowed to move to "Ready for Review" '
    "when the issue or PR have been marked accepted.\n\n" + DRAFT_COMMENT_MARKER
)

ASSIGNMENT_MARKER = "<!-- openshell-review-readiness:assignment-failure -->"
ADD_LABEL = """mutation($input: AddLabelsToLabelableInput!) {
  addLabelsToLabelable(input: $input) { labelable { __typename } }
}"""


class LabelRoutingError(ValueError):
    """The PR's area or topic labels prevent requesting reviewers."""


class MaintainerEditsError(ValueError):
    """A ready PR from a personal fork does not allow edits by maintainers."""


def needs_maintainer_edits(pr: dict, repository: str) -> bool:
    """Whether a ready PR must allow maintainer edits but does not.

    GitHub only offers the setting on PRs from personal forks, so PRs from
    branches in the target repository and from organization-owned forks are
    exempt, as are PRs whose fork was deleted.
    """
    head_repo = (pr.get("head") or {}).get("repo")
    if pr["draft"] or not head_repo or head_repo.get("full_name") == repository:
        return False
    if (head_repo.get("owner") or {}).get("type") == "Organization":
        return False
    return not pr.get("maintainer_can_modify")


def _api_action(method: str, path: str) -> str:
    """Name the step a failed `gh api` call was performing."""
    if path.endswith("/requested_reviewers"):
        return (
            "Removing reviewer requests"
            if method == "DELETE"
            else "Requesting reviewers"
        )
    if path.endswith("/labels") and method == "POST":
        return "Adding labels"
    if "/comments" in path and method in {"POST", "PATCH"}:
        return "Commenting on the PR"
    if method == "GET":
        return "Reading the PR from GitHub"
    return "A GitHub API call"


def _escape_annotation(text: str, *, prop: bool = False) -> str:
    """Escape text for a GitHub Actions workflow command."""
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    if prop:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def describe_failure(exc: Exception) -> tuple[str, str]:
    """Return a short category and an actionable message for a failure."""
    if isinstance(exc, LabelRoutingError):
        return "PR labels", str(exc)
    if isinstance(exc, MaintainerEditsError):
        return "Maintainer edits", str(exc)
    if isinstance(exc, subprocess.CalledProcessError):
        command = [str(part) for part in exc.cmd]
        method = "GET"
        if "--method" in command[:-1]:
            method = command[command.index("--method") + 1]
        path = command[2] if len(command) > 2 else ""
        message = (
            f"{_api_action(method, path)} failed with a GitHub API error: "
            f"gh api {method} {path}"
        )
        detail = (exc.stderr or "").strip()
        if detail:
            message += f": {detail}"
        message += f" (exit status {exc.returncode})"
        return "GitHub API error", message
    return "error", str(exc)


def _report(level: str, category: str, message: str, *, stream=None, env=None) -> None:
    stream = sys.stderr if stream is None else stream
    env = os.environ if env is None else env
    print(f"Review readiness: {message}", file=stream)
    if env.get("GITHUB_ACTIONS") == "true":
        title = _escape_annotation(f"Review Readiness: {category}", prop=True)
        print(f"::{level} title={title}::{_escape_annotation(message)}", file=stream)


def report_failure(exc: Exception, *, stream=None, env=None) -> None:
    """Print the failure, plus an Actions error annotation when in Actions."""
    _report("error", *describe_failure(exc), stream=stream, env=env)


def report_assignment_failure(message: str, *, stream=None, env=None) -> None:
    """Print a reviewer assignment failure as a warning that passes the check."""
    _report("warning", "reviewer assignment", message, stream=stream, env=env)


@dataclass(frozen=True)
class ReviewPlan:
    add: tuple[str, ...]
    remove: tuple[str, ...]
    accepted_work: bool | None = None
    add_labels: tuple[str, ...] = ()
    assignment_error: str = ""


def parse_reviewers(markdown: str) -> dict[str, set[str]]:
    """Read category headings and three-column tables, validating identities.

    This reads the roster's plain Markdown format, not arbitrary Markdown.
    Empty tables are valid; duplicate categories or members are errors.
    """
    tables = {}
    label = None
    for raw in markdown.splitlines():
        line = raw.strip()
        if line.startswith("#"):
            label = line.removeprefix("### ")
            if not LABEL.fullmatch(label):
                label = None
                continue
            if label in tables:
                raise ValueError(f"duplicate category {label}")
            tables[label] = []
        elif label and line.startswith("|"):
            if not line.endswith("|"):
                raise ValueError(f"{label}: table rows need enclosing pipes")
            tables[label].append([cell.strip() for cell in line[1:-1].split("|")])
    if not tables:
        raise ValueError("no area/topic membership tables found")
    categories = {}
    for label, rows in tables.items():
        if (
            len(rows) < 2
            or rows[0] != HEADER
            or len(rows[1]) != 3
            or not all(re.fullmatch(r":?-{3,}:?", cell) for cell in rows[1])
        ):
            raise ValueError(f"{label}: expected a three-column membership table")
        members = set()
        for row in rows[2:]:
            match = PROFILE.fullmatch(row[1]) if len(row) == 3 else None
            if not match or match[1].lower() != match[2].lower():
                raise ValueError(f"{label}: GitHub ID must link to the same profile")
            login = match[1].lower()
            if login in members:
                raise ValueError(f"{label}: duplicate member @{login}")
            members.add(login)
        categories[label] = members
    return categories


def select_reviewers(categories: dict[str, set[str]], labels: set[str]) -> set[str]:
    """Return matching handles for one primary area and any number of topics."""
    relevant = {label for label in labels if label.startswith(("area:", "topic:"))}
    areas = sorted(label for label in relevant if label.startswith("area:"))
    if not areas:
        raise LabelRoutingError(
            "This PR has no area label. A ready PR needs exactly one; add one."
        )
    if len(areas) > 1:
        raise LabelRoutingError(
            f"This PR has more than one area label: {', '.join(areas)}. "
            "A ready PR needs exactly one; remove the others."
        )
    unknown = relevant - categories.keys()
    if unknown:
        names = ", ".join(sorted(unknown))
        if len(unknown) == 1:
            raise LabelRoutingError(
                f"There is an invalid area or topic label on this PR: {names}. "
                "Remove it."
            )
        raise LabelRoutingError(
            f"There are invalid area and topic labels on this PR: {names}. Remove them."
        )
    return set().union(*(categories[label] for label in relevant))


def engaged_reviewers(*feeds: list[dict]) -> set[str]:
    """Include every review state, general comment, and inline comment."""
    return {
        entry["user"]["login"].lower()
        for feed in feeds
        for entry in feed
        if (entry.get("user") or {}).get("login")
    }


def manual_reviewers(events: list[dict], requested: set[str]) -> set[str]:
    """Reconstruct human additions/removals; preserve unknown provenance too.

    Bot actors identify automated changes. A human request stays protected
    through repeated requests until removal. Human removals are also protected
    from immediate re-requesting. Team events do not affect individual requests.
    """
    active, manual = set(), set()
    changes = [
        event
        for event in events
        if event.get("event") in {"review_requested", "review_request_removed"}
    ]
    for event in sorted(changes, key=lambda entry: entry["id"]):
        login = (event.get("requested_reviewer") or {}).get("login")
        if not login:
            continue
        login = login.lower()
        automated = (event.get("actor") or {}).get("type") == "Bot"
        if event["event"] == "review_requested":
            if login not in active:
                manual.discard(login)
            active.add(login)
            if not automated:
                manual.add(login)
        else:
            active.discard(login)
            if automated:
                manual.discard(login)
            else:
                manual.add(login)
    return manual | ({login.lower() for login in requested} - active)


def plan_review_requests(
    selected: set[str],
    *,
    requested: set[str],
    engaged: set[str],
    manual: set[str],
) -> ReviewPlan:
    """Compute changes without IO, preserving engaged and manual reviewer state."""
    selected, requested, engaged, manual = (
        {login.lower() for login in group}
        for group in (selected, requested, engaged, manual)
    )
    protected = engaged | manual
    return ReviewPlan(
        tuple(sorted(selected - requested - protected)),
        tuple(sorted(requested - selected - protected)),
    )


def _api(path: str, *, method: str = "GET", data=None, pages: bool = False):
    command = ["gh", "api", path, "--method", method]
    if pages:
        command.extend(["--paginate", "--slurp"])
    if data is not None:
        command.extend(["--input", "-"])
    result = subprocess.run(
        command,
        input=json.dumps(data) if data is not None else None,
        capture_output=True,
        text=True,
        check=True,
    )
    value = json.loads(result.stdout) if result.stdout.strip() else None
    if pages:
        if not isinstance(value, list) or not all(
            isinstance(page, list) for page in value
        ):
            raise ValueError("expected a paginated GitHub API response")
        return [item for page in value for item in page]
    return value


def _graphql(query: str, **variables):
    return _api(
        "graphql", method="POST", data={"query": query, "variables": variables}
    )["data"]


def _load_reviewers(repository: str, number: int, pr: dict) -> dict[str, set[str]]:
    root = f"repos/{repository}"
    pull = f"{root}/pulls/{number}"
    reviews = _api(f"{pull}/reviews?per_page=100", pages=True)
    comments = _api(f"{root}/issues/{number}/comments?per_page=100", pages=True)
    inline = _api(f"{pull}/comments?per_page=100", pages=True)
    timeline = _api(f"{root}/issues/{number}/timeline?per_page=100", pages=True)
    requested = {user["login"].lower() for user in pr["requested_reviewers"]}
    return {
        "requested": requested,
        "engaged": engaged_reviewers(reviews, comments, inline),
        "manual": manual_reviewers(timeline, requested),
    }


def _referenced_issues(repository: str, number: int, body: str):
    """Yield description references first, then closing links, without duplicates."""
    escaped = re.escape(repository)
    references = (
        rf"https://github\.com/{escaped}/issues/(\d+)\b"
        rf"|(?<![\w/])(?:{escaped})?#(\d+)\b"
    )
    seen = {
        int(url_number or short_number)
        for url_number, short_number in re.findall(references, body, re.I)
    }
    yield from sorted(seen)
    owner, repo = repository.split("/")
    cursor = None
    while True:
        data = _graphql(
            """query($owner: String!, $repo: String!, $number: Int!, $cursor: String) {
              repository(owner: $owner, name: $repo) {
                pullRequest(number: $number) {
                  closingIssuesReferences(first: 100, after: $cursor) {
                    nodes { number repository { nameWithOwner } }
                    pageInfo { hasNextPage endCursor }
                  }
                }
              }
            }""",
            owner=owner,
            repo=repo,
            number=number,
            cursor=cursor,
        )
        linked = data["repository"]["pullRequest"]["closingIssuesReferences"]
        for issue in linked["nodes"]:
            if (
                issue["repository"]["nameWithOwner"].lower() == repository.lower()
                and issue["number"] not in seen
            ):
                seen.add(issue["number"])
                yield issue["number"]
        if not linked["pageInfo"]["hasNextPage"]:
            return
        cursor = linked["pageInfo"]["endCursor"]


def _accepted_work(repository: str, number: int, pr: dict) -> bool:
    """Accept write access or acceptance recorded on the PR or a referenced issue."""
    if pr["user"]["login"].lower() == "dependabot[bot]":
        return True
    if any(label["name"] == "state:accepted" for label in pr["labels"]):
        return True
    owner, repo = repository.split("/")
    author = pr["user"]["login"].lower()
    cursor = None
    while True:
        data = _graphql(
            """query($owner: String!, $repo: String!, $author: String!, $cursor: String) {
              repository(owner: $owner, name: $repo) {
                collaborators(first: 100, query: $author, after: $cursor) {
                  edges { permission node { login } }
                  pageInfo { hasNextPage endCursor }
                }
              }
            }""",
            owner=owner,
            repo=repo,
            author=author,
            cursor=cursor,
        )
        members = data["repository"]["collaborators"]
        member = next(
            (
                edge
                for edge in members["edges"]
                if edge["node"]["login"].lower() == author
            ),
            None,
        )
        if member:
            if member["permission"] in {"WRITE", "MAINTAIN", "ADMIN"}:
                return True
            break
        if not members["pageInfo"]["hasNextPage"]:
            break
        cursor = members["pageInfo"]["endCursor"]

    for issue_number in _referenced_issues(repository, number, pr.get("body") or ""):
        cursor = None
        while True:
            try:
                data = _graphql(
                    """query($owner: String!, $repo: String!, $number: Int!, $cursor: String) {
                      repository(owner: $owner, name: $repo) {
                        issueOrPullRequest(number: $number) {
                          ... on Issue {
                            labels(first: 100, after: $cursor) {
                              nodes { name }
                              pageInfo { hasNextPage endCursor }
                            }
                          }
                        }
                      }
                    }""",
                    owner=owner,
                    repo=repo,
                    number=issue_number,
                    cursor=cursor,
                )
            except subprocess.CalledProcessError as exc:
                errors = json.loads(exc.stdout or "{}").get("errors", [])
                if errors and all(error.get("type") == "NOT_FOUND" for error in errors):
                    break
                raise
            issue = data["repository"]["issueOrPullRequest"]
            if not issue or "labels" not in issue:
                break
            if any(
                label["name"] == "state:accepted" for label in issue["labels"]["nodes"]
            ):
                return True
            if not issue["labels"]["pageInfo"]["hasNextPage"]:
                break
            cursor = issue["labels"]["pageInfo"]["endCursor"]
    return False


def _routing_key(pr: dict):
    return (
        pr["state"],
        pr["draft"],
        {
            label["name"]
            for label in pr["labels"]
            if label["name"].startswith(("area:", "topic:"))
        },
    )


def _add_accepted_label(repository: str, pr: dict, evidence: dict) -> None:
    label = _api(f"repos/{repository}/labels/state%3Aaccepted")
    rationale = json.dumps(
        {"schema": "openshell-acceptance-v1", **evidence}, separators=(",", ":")
    )
    result = _api(
        "graphql",
        method="POST",
        data={
            "query": ADD_LABEL,
            "variables": {
                "input": {
                    "labelableId": pr["node_id"],
                    "labels": [{"labelId": label["node_id"], "rationale": rationale}],
                }
            },
        },
    )
    if result.get("errors") or not result.get("data", {}).get("addLabelsToLabelable"):
        raise ValueError("Could not apply accepted-work label with evidence")


def assignment_failure_comment(message: str, run_url: str = "") -> str:
    """Return the PR comment body for a failed reviewer request or removal."""
    rerun = f"re-run the [workflow]({run_url})" if run_url else "re-run the check"
    return (
        f"{ASSIGNMENT_MARKER}\n"
        "Review Readiness could not update reviewer requests for this PR. "
        "This does not fail the check. A maintainer can request reviewers "
        f"directly, or fix the cause and {rerun}.\n\n"
        f"```text\n{message}\n```\n"
    )


def _note_assignment_failure(repository: str, number: int, message: str) -> None:
    """Create or update the single assignment-failure comment on the PR."""
    root = f"repos/{repository}"
    server, run = os.environ.get("GITHUB_SERVER_URL"), os.environ.get("GITHUB_RUN_ID")
    run_url = f"{server}/{repository}/actions/runs/{run}" if server and run else ""
    body = assignment_failure_comment(message, run_url)
    comments = _api(f"{root}/issues/{number}/comments?per_page=100", pages=True)
    existing = next(
        (
            comment
            for comment in comments
            if (comment.get("user") or {}).get("type") == "Bot"
            and (comment.get("body") or "").startswith(ASSIGNMENT_MARKER)
        ),
        None,
    )
    if existing:
        _api(
            f"{root}/issues/comments/{existing['id']}",
            method="PATCH",
            data={"body": body},
        )
    else:
        _api(f"{root}/issues/{number}/comments", method="POST", data={"body": body})


def _apply_review_requests(
    repository: str, number: int, pr: dict, selected: set[str], plan: ReviewPlan
) -> ReviewPlan:
    pull = f"repos/{repository}/pulls/{number}"
    endpoint = f"{pull}/requested_reviewers"
    if plan.add:
        _api(endpoint, method="POST", data={"reviewers": list(plan.add)})
    if plan.remove:
        # Re-read human choices and engagement immediately before removals.
        latest = _api(pull)
        if _routing_key(latest) != _routing_key(pr):
            raise ValueError("PR routing changed; rerun reconciliation")
        refreshed = plan_review_requests(
            selected, **_load_reviewers(repository, number, latest)
        )
        plan = replace(plan, remove=refreshed.remove)
        if plan.remove:
            _api(endpoint, method="DELETE", data={"reviewers": list(plan.remove)})
    return plan


def check_review_readiness(
    reviewers: Path | dict[str, set[str]],
    repository: str,
    number: int,
    *,
    apply=False,
    event="opened",
    label_accepted_work=False,
    maintainers: set[str] | None = None,
) -> ReviewPlan | None:
    """Plan labeling and routing; callers serialize runs for the same PR.

    Enable label_accepted_work for newly opened PRs, including drafts. Acceptance
    is independent of readiness and classification; only reviewer routing needs
    a ready PR with an area label. Labeling never removes an existing label.
    """
    pull = f"repos/{repository}/pulls/{number}"
    pr = _api(pull)
    if pr["state"] != "open":
        return None
    accepted = None
    add_labels = ()
    labels = {label["name"] for label in pr["labels"]}
    if label_accepted_work:
        evidence = evaluate_pr_accepted_work(
            repository, pr, maintainers or set(), api=_api
        )
        accepted = evidence is not None
        if accepted and ACCEPTED_LABEL not in labels:
            add_labels = (ACCEPTED_LABEL,)
            if apply:
                _add_accepted_label(repository, pr, evidence)
    if (
        not pr["draft"]
        and event in {"opened", "ready_for_review"}
        and accepted is not True
        and not _accepted_work(repository, number, pr)
    ):
        if apply:
            _graphql(
                """mutation($id: ID!) {
                  convertPullRequestToDraft(input: {pullRequestId: $id}) {
                    pullRequest { isDraft }
                  }
                }""",
                id=pr["node_id"],
            )
            comments = f"repos/{repository}/issues/{number}/comments"
            previous = _api(f"{comments}?per_page=100", pages=True)
            if not any(
                DRAFT_COMMENT_MARKER in (comment.get("body") or "")
                for comment in previous
            ):
                _api(comments, method="POST", data={"body": DRAFT_COMMENT})
        raise ValueError(ACCEPTANCE_ERROR)
    if needs_maintainer_edits(pr, repository):
        raise MaintainerEditsError(
            "Allow edits by maintainers is off, so this PR is not ready for review. "
            "Turn on 'Allow edits by maintainers' in the PR sidebar, or run "
            f"`gh api -X PATCH {pull} -F maintainer_can_modify=true`, then re-run "
            "this check. Create PRs with `gh pr create`, which enables it by default."
        )
    if pr["draft"] or not any(label.startswith("area:") for label in labels):
        if pr["draft"] and not label_accepted_work:
            return None
        return ReviewPlan((), (), accepted, add_labels)
    categories = (
        reviewers
        if isinstance(reviewers, dict)
        else parse_reviewers(reviewers.read_text(encoding="utf-8"))
    )
    selected = select_reviewers(categories, labels)
    selected -= {pr["user"]["login"].lower()}
    plan = replace(
        plan_review_requests(selected, **_load_reviewers(repository, number, pr)),
        accepted_work=accepted,
        add_labels=add_labels,
    )
    if apply:
        try:
            plan = _apply_review_requests(repository, number, pr, selected, plan)
        except subprocess.CalledProcessError as exc:
            # Roster or GitHub problems are not the PR's fault; note them instead.
            message = describe_failure(exc)[1]
            try:
                _note_assignment_failure(repository, number, message)
            except (subprocess.CalledProcessError, ValueError) as comment_exc:
                message += f" {describe_failure(comment_exc)[1]}"
            plan = replace(plan, assignment_error=message)
    return plan


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reviewers", type=Path, default=Path("REVIEWERS.md"))
    parser.add_argument("--maintainers", type=Path, default=Path("MAINTAINERS.md"))
    parser.add_argument(
        "--label-accepted-work",
        action="store_true",
        help="check and label accepted work on a newly opened PR",
    )
    parser.add_argument("--repo", required=True, help="target OWNER/REPO")
    parser.add_argument("--pr", required=True, type=int, help="pull request number")
    parser.add_argument(
        "--event-path",
        type=Path,
        help="PR event payload for --acceptance-only; otherwise fetch current PR metadata",
    )
    parser.add_argument(
        "--event",
        default="opened",
        choices=("opened", "ready_for_review", "labeled", "unlabeled"),
        help="PR event; acceptance is checked on opened and ready_for_review",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--acceptance-only",
        action="store_true",
        help="report acceptance without reading the roster or changing the PR",
    )
    mode.add_argument(
        "--apply", action="store_true", help="update requests or draft unaccepted work"
    )
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo) or args.pr <= 0:
        parser.error("--repo must be OWNER/REPO and --pr must be positive")
    try:
        if args.acceptance_only:
            if args.event_path:
                pr = json.loads(args.event_path.read_text(encoding="utf-8"))[
                    "pull_request"
                ]
            else:
                owner, repo = args.repo.split("/")
                cursor, labels = None, []
                while True:
                    pr = _graphql(
                        """query($owner: String!, $repo: String!, $number: Int!, $cursor: String) {
                          repository(owner: $owner, name: $repo) {
                            pullRequest(number: $number) {
                              user: author { login }
                              body
                              labels(first: 100, after: $cursor) {
                                nodes { name }
                                pageInfo { hasNextPage endCursor }
                              }
                            }
                          }
                        }""",
                        owner=owner,
                        repo=repo,
                        number=args.pr,
                        cursor=cursor,
                    )["repository"]["pullRequest"]
                    page = pr["labels"]
                    labels.extend(page["nodes"])
                    if not page["pageInfo"]["hasNextPage"]:
                        break
                    cursor = page["pageInfo"]["endCursor"]
                pr["labels"] = labels
            if not _accepted_work(args.repo, args.pr, pr):
                raise ValueError(ACCEPTANCE_ERROR)
            result = {"accepted": True}
        else:
            maintainers = (
                parse_maintainers(args.maintainers.read_text(encoding="utf-8"))
                if args.label_accepted_work
                else None
            )
            plan = check_review_readiness(
                args.reviewers,
                args.repo,
                args.pr,
                apply=args.apply,
                event=args.event,
                label_accepted_work=args.label_accepted_work,
                maintainers=maintainers,
            )
            result = (
                asdict(plan) if plan is not None else {"skipped": "closed or draft PR"}
            )
    except (
        OSError,
        UnicodeError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.CalledProcessError,
    ) as exc:
        report_failure(exc)
        return 1
    if not args.acceptance_only and plan is not None and plan.assignment_error:
        report_assignment_failure(plan.assignment_error)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
