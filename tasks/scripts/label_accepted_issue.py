#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Label a newly opened issue as accepted work when its author qualifies.

Preview with --repo OWNER/REPO --issue NUMBER; add --apply to add state:accepted.
Authors listed in the merged MAINTAINERS.md or holding write, maintain, or admin
repository permission qualify; see CONTRIBUTING.md#accepted-work. The label
rationale records the qualifying basis. Labeling never removes a label.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(
    0,
    str(Path(__file__).resolve().parents[2] / ".agents" / "agents" / "labeler" / "bin"),
)

import check_review_readiness as readiness
from acceptance import ACCEPTED_LABEL, evaluate_issue_accepted_work
from check_maintainer_approval import parse_maintainers


def label_accepted_issue(
    repository: str, number: int, maintainers: set[str], *, apply: bool = False
) -> dict:
    """Evaluate the issue author and, with apply, add the missing label."""
    issue = readiness._api(f"repos/{repository}/issues/{number}")
    if "pull_request" in issue or issue["state"] != "open":
        return {"skipped": "closed issue or pull request"}
    evidence = evaluate_issue_accepted_work(
        repository, issue, maintainers, api=readiness._api
    )
    add = evidence is not None and ACCEPTED_LABEL not in {
        label["name"] for label in issue["labels"]
    }
    if add and apply:
        readiness.add_accepted_label(repository, issue, evidence)
    return {"evidence": evidence, "add_labels": [ACCEPTED_LABEL] if add else []}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--maintainers", type=Path, default=Path("MAINTAINERS.md"))
    parser.add_argument("--repo", required=True, help="target OWNER/REPO")
    parser.add_argument("--issue", required=True, type=int, help="issue number")
    parser.add_argument(
        "--apply", action="store_true", help="add the label; otherwise preview JSON"
    )
    args = parser.parse_args(argv)
    if (
        not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo)
        or args.issue <= 0
    ):
        parser.error("--repo must be OWNER/REPO and --issue must be positive")
    try:
        maintainers = parse_maintainers(args.maintainers.read_text(encoding="utf-8"))
        result = label_accepted_issue(
            args.repo, args.issue, maintainers, apply=args.apply
        )
    except (
        OSError,
        UnicodeError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.CalledProcessError,
    ) as exc:
        readiness.report_failure(exc)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
