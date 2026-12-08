# SPDX-License-Identifier: Apache-2.0
"""Select a review-triggered Maintainer Approval run for a synchronized PR."""

import json
import os
import subprocess
from pathlib import Path

from check_maintainer_approval import (
    GATOR_BOT_ID,
    latest_decisive_reviews,
    parse_maintainers,
)


def refresh_action(approved, run):
    if approved:
        if run is None:
            return "review"
        if run["status"] == "completed" and run["conclusion"] == "failure":
            return "rerun"
    return "wait"


def api(path, *args):
    return json.loads(subprocess.check_output(["gh", "api", path, *args]))


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    number = int(os.environ["PR_NUMBER"])
    head = os.environ["HEAD_SHA"]
    pr = api(f"repos/{repo}/pulls/{number}")
    if pr["state"] != "open" or pr["head"]["sha"] != head:
        return
    pages = api(f"repos/{repo}/pulls/{number}/reviews", "--paginate", "--slurp")
    reviews = [review for page in pages for review in page]
    maintainers = parse_maintainers(Path("MAINTAINERS.md").read_text())
    approved = any(
        review["state"] == "APPROVED"
        and (
            login in maintainers
            or (
                review["user"]["id"] == GATOR_BOT_ID
                and review["commit_id"] == head
                and pr["user"]["login"].lower() in maintainers
            )
        )
        for login, review in latest_decisive_reviews(reviews).items()
    )
    if not approved:
        return

    # Positive PR association prevents rerunning a different PR sharing this SHA.
    pages = api(
        f"repos/{repo}/actions/workflows/maintainer-approval.yml/runs"
        f"?event=pull_request_review&head_sha={head}&per_page=100",
        "--paginate",
        "--slurp",
    )
    runs = (
        run
        for page in pages
        for run in page["workflow_runs"]
        if run["display_title"] == f"Maintainer Approval for PR #{number}"
        or any(link["number"] == number for link in run["pull_requests"])
    )
    run = max(runs, key=lambda item: item["run_number"], default=None)
    action = refresh_action(approved, run)
    with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
        print(f"action={action}", file=output)
        if action == "rerun":
            print(f"run_id={run['id']}", file=output)


if __name__ == "__main__":
    main()
