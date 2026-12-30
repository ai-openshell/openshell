# SPDX-License-Identifier: Apache-2.0
import unittest
from unittest.mock import patch

import run

REPO = "org/Widget"
ITEM = {
    "html_url": "https://github.com/org/Widget/issues/8",
    "number": 8,
    "state": "open",
    "title": "test",
    "body": "a" * 350,
    "labels": [],
    "assignees": [],
    "comments": 0,
    "user": {"login": "dev"},
}
PROFILE = {
    "login": "dev",
    "name": None,
    "company": "Private affiliation",
    "is_pr": False,
    "author_association": "MEMBER",
    "counts_excluding_this_item": None,
}


class TestRun(unittest.TestCase):
    def setUp(self):
        worker = patch.object(run, "worker")
        self.call = worker.start().return_value.__enter__.return_value
        self.addCleanup(worker.stop)
        self.events = []

    def execute(self):
        run.triage(
            None,
            {
                "reader": "reader",
                "inference": "model",
                "repository_id": 9,
                "sources": [],
            },
            REPO,
            8,
            self.events.append,
        )

    def test_report_limit(self):
        self.assertEqual(run.fit_report("a" * 3000), "a" * 3000)
        result = run.fit_report("a" * 3001)
        self.assertEqual(len(result), 3000)
        self.assertTrue(result.endswith("[Report truncated]"))

    def test_report(self):
        self.call.side_effect = [
            ITEM,
            PROFILE,
            {"full_name": REPO, "id": 9, "default_branch": "main"},
            {"sha": "a" * 40},
            [[]],
            [],
            "Technical findings",
        ]
        self.execute()
        start, context, report = self.events
        self.assertEqual(len(start["issue_triage_requested"]["body_excerpt"]), 300)
        self.assertIn("unavailable", context["issue_contributor_context"]["markdown"])
        self.assertEqual(
            report["issue_triage_report"]["markdown"], "Technical findings"
        )
        self.assertEqual(len({e["id"] for e in self.events}), 3)
        self.assertEqual({e["ordering_key"] for e in self.events}, {"issue:Widget#8"})
        tid = start["issue_triage_requested"]["triage_id"]
        self.assertEqual(context["issue_contributor_context"]["triage_id"], tid)
        self.assertEqual(report["issue_triage_report"]["triage_id"], tid)
        self.assertEqual(self.call.call_args_list[1].args[0][-1], REPO)
        self.assertNotIn("Private affiliation", str(self.call.call_args.args[1]))

    def test_invalid_item(self):
        for changes in (
            {"state": "closed"},
            {"number": 1},
            {"html_url": "https://github.com/other/Widget/issues/8"},
            {"pull_request": {}},
        ):
            self.call.return_value = ITEM | changes
            with self.assertRaises(ValueError):
                self.execute()
        self.assertEqual(self.events, [])

    def test_terminal_failure(self):
        self.call.side_effect = [ITEM, PROFILE, RuntimeError("private error")]
        with self.assertRaises(RuntimeError):
            self.execute()
        self.assertEqual(len(self.events), 3)
        self.assertIn("issue_triage_failed", self.events[-1])
        self.assertNotIn("private error", str(self.events))

    def test_mismatched_profile(self):
        with self.assertRaises(ValueError):
            run.contributor(ITEM, PROFILE | {"login": "another"})
