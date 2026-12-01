# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for labeling newly opened accepted-work issues."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_review_readiness as readiness
import label_accepted_issue as labeler

REPO = "owner/repo"
MAINTAINERS = "| Name | GitHub |\n| --- | --- |\n| M | [@maintainer](https://github.com/maintainer) |\n"


def issue(login="maintainer", *, state="open", labels=(), **extra):
    return {
        "number": 7,
        "node_id": "I_node",
        "state": state,
        "user": {"login": login},
        "labels": [{"name": name} for name in labels],
        **extra,
    }


class LabelAcceptedIssueTests(unittest.TestCase):
    def run_label(self, responses, *, apply=True):
        with (
            mock.patch.object(readiness, "_api", side_effect=responses) as api,
            mock.patch.object(readiness, "add_accepted_label") as add_label,
        ):
            result = labeler.label_accepted_issue(REPO, 7, {"maintainer"}, apply=apply)
        return result, api, add_label

    def test_maintainer_issue_gets_label_with_evidence(self):
        result, api, add_label = self.run_label([issue()])
        self.assertEqual(
            result,
            {"evidence": {"basis": "maintainer"}, "add_labels": ["state:accepted"]},
        )
        api.assert_called_once_with(f"repos/{REPO}/issues/7")
        add_label.assert_called_once_with(REPO, issue(), {"basis": "maintainer"})

    def test_write_collaborator_issue_records_permission(self):
        result, _, add_label = self.run_label(
            [issue("writer"), {"permission": "write"}]
        )
        evidence = {"basis": "repository_permission", "permission": "write"}
        self.assertEqual(result["evidence"], evidence)
        add_label.assert_called_once_with(REPO, issue("writer"), evidence)

    def test_contributor_issue_is_not_labeled(self):
        for response in (
            {"permission": "read"},
            subprocess.CalledProcessError(1, "gh", stderr="(HTTP 404)"),
        ):
            with self.subTest(response=response):
                result, _, add_label = self.run_label([issue("someone"), response])
                self.assertEqual(result, {"evidence": None, "add_labels": []})
                add_label.assert_not_called()

    def test_permission_lookup_errors_propagate(self):
        error = subprocess.CalledProcessError(1, "gh", stderr="(HTTP 500)")
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_label([issue("someone"), error])

    def test_existing_label_preview_and_skips_do_not_write(self):
        cases = (
            ([issue(labels=["state:accepted"])], True),
            ([issue()], False),
            ([issue(state="closed")], True),
            ([issue(pull_request={})], True),
        )
        for responses, apply in cases:
            with self.subTest(responses=responses, apply=apply):
                _, _, add_label = self.run_label(responses, apply=apply)
                add_label.assert_not_called()

    def test_main_reads_maintainers_and_reports_failures(self):
        with tempfile.TemporaryDirectory() as directory:
            roster = Path(directory) / "MAINTAINERS.md"
            roster.write_text(MAINTAINERS, encoding="utf-8")
            output = io.StringIO()
            with (
                mock.patch.object(
                    labeler, "label_accepted_issue", return_value={"add_labels": []}
                ) as label,
                contextlib.redirect_stdout(output),
            ):
                code = labeler.main(
                    ["--maintainers", str(roster), "--repo", REPO, "--issue", "7"]
                )
            self.assertEqual(code, 0)
            label.assert_called_once_with(REPO, 7, {"maintainer"}, apply=False)
            self.assertEqual(json.loads(output.getvalue()), {"add_labels": []})
            errors = io.StringIO()
            with (
                mock.patch.object(
                    labeler, "label_accepted_issue", side_effect=ValueError("boom")
                ),
                contextlib.redirect_stdout(errors),
                contextlib.redirect_stderr(errors),
            ):
                code = labeler.main(
                    [
                        "--maintainers",
                        str(roster),
                        "--repo",
                        REPO,
                        "--issue",
                        "7",
                        "--apply",
                    ]
                )
            self.assertEqual(code, 1)
            self.assertIn("boom", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
