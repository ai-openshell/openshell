# SPDX-License-Identifier: Apache-2.0
"""Request a fresh review run only when a force-push left an old run behind."""

import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlencode


def api(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", endpoint]))


def needs_refresh(event):
    pr = event["pull_request"]
    repo = event["repository"]["full_name"]
    head = event["after"]
    comparison = api(f"repos/{repo}/compare/{event['before']}...{head}?per_page=1")
    if comparison["status"] not in {"behind", "diverged"}:
        return False

    query = urlencode({"branch": pr["head"]["ref"], "per_page": 1})
    runs = api(f"repos/{repo}/actions/workflows/maintainer-approval.yml/runs?{query}")
    latest = runs["workflow_runs"]
    return bool(latest) and latest[0]["head_sha"] != head


if __name__ == "__main__":
    if needs_refresh(json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())):
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as output:
            print("refresh=true", file=output)
