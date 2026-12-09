# SPDX-License-Identifier: Apache-2.0
"""Request a fresh review run only when a force-push left an old run behind."""

import json
import os
import subprocess
from pathlib import Path


def api(endpoint, *args):
    return json.loads(subprocess.check_output(["gh", "api", endpoint, *args]))


def needs_refresh(event):
    pr = event["pull_request"]
    number = pr["number"]
    owner, repo = event["repository"]["full_name"].split("/")
    head = event["after"]
    query = """
      query($owner:String!, $repo:String!, $number:Int!) {
        repository(owner:$owner,name:$repo) { pullRequest(number:$number) {
          headRefOid
          timelineItems(last:1,itemTypes:[HEAD_REF_FORCE_PUSHED_EVENT]) {
            nodes { ... on HeadRefForcePushedEvent { beforeCommit { oid } afterCommit { oid } } }
          }
        } }
      }
    """
    live = api(
        "graphql",
        "-f",
        f"query={query}",
        "-f",
        f"owner={owner}",
        "-f",
        f"repo={repo}",
        "-F",
        f"number={number}",
    )["data"]["repository"]["pullRequest"]
    pushes = live["timelineItems"]["nodes"]
    if (
        live["headRefOid"] != head
        or not pushes
        or pushes[0]
        != {"beforeCommit": {"oid": event["before"]}, "afterCommit": {"oid": head}}
    ):
        return False

    # GitHub can omit pull_requests on fork runs. For older runs without our
    # PR-specific title, match the head repository/branch only if unambiguous.
    root = f"repos/{owner}/{repo}"
    branch = pr["head"]["ref"]
    pages = api(
        f"{root}/actions/workflows/maintainer-approval.yml/runs",
        "-X",
        "GET",
        "-f",
        f"branch={branch}",
        "-f",
        f"created=>={pr['created_at']}",
        "-F",
        "per_page=100",
        "--paginate",
        "--slurp",
    )
    unique_branch = None
    found = False
    for page in pages:
        for run in page["workflow_runs"]:
            if (run["head_repository"] or {}).get("id") != pr["head"]["repo"]["id"]:
                continue
            links = run["pull_requests"]
            if links:
                if not any(link["number"] == number for link in links):
                    continue
            elif run["display_title"] != f"Maintainer Approval for PR #{number}":
                if unique_branch is None:
                    siblings = api(
                        f"{root}/pulls",
                        "-X",
                        "GET",
                        "-f",
                        "state=all",
                        "-f",
                        f"head={pr['head']['repo']['owner']['login']}:{branch}",
                        "-F",
                        "per_page=100",
                        "--paginate",
                        "--slurp",
                    )
                    unique_branch = all(
                        p["number"] == number
                        for group in siblings
                        for p in group
                        if not p["closed_at"] or p["closed_at"] >= pr["created_at"]
                    )
                if not unique_branch:
                    continue
            if run["head_sha"] == head:
                return False
            found = True
    return found


if __name__ == "__main__":
    if needs_refresh(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            print("action=review", file=output)
