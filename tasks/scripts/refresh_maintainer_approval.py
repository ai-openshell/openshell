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
    repo = event["repository"]["full_name"]
    head = event["after"]
    query = """
      query($id:ID!) {
        node(id:$id) { ... on PullRequest {
          headRefOid
          timelineItems(last:1,itemTypes:[HEAD_REF_FORCE_PUSHED_EVENT]) {
            nodes { ... on HeadRefForcePushedEvent { beforeCommit { oid } afterCommit { oid } } }
          }
        } }
      }
    """
    live = api("graphql", "-f", f"query={query}", "-f", f"id={pr['node_id']}")["data"][
        "node"
    ]
    pushes = live["timelineItems"]["nodes"]
    if (
        live["headRefOid"] != head
        or not pushes
        or pushes[0]
        != {"beforeCommit": {"oid": event["before"]}, "afterCommit": {"oid": head}}
    ):
        return False

    pages = api(
        f"repos/{repo}/actions/workflows/maintainer-approval.yml/runs",
        "--method",
        "GET",
        "-f",
        f"branch={pr['head']['ref']}",
        "--paginate",
        "--slurp",
    )
    runs = (
        run
        for page in pages
        for run in page["workflow_runs"]
        if any(link["number"] == number for link in run["pull_requests"])
        or (
            not run["pull_requests"]
            and run["display_title"] == f"Maintainer Approval for PR #{number}"
        )
    )
    latest = max(runs, key=lambda run: run["run_number"], default=None)
    return latest is not None and latest["head_sha"] != head


if __name__ == "__main__":
    if needs_refresh(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            print("refresh=true", file=output)
