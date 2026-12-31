# SPDX-License-Identifier: Apache-2.0
import unittest
from unittest.mock import patch

import run

REPO = "org/Widget"
META = {"full_name": REPO, "id": 9, "default_branch": "main"}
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
            META,
            ITEM,
            PROFILE,
            {"sha": "a" * 40},
            0,
            [[]],
            [
                {"id": 9, "number": 1},
                {"id": 10, "number": 2},
                {"id": 11, "number": 3},
            ],
            RuntimeError("gh exited with status 1"),
            {"id": 99, "number": 2, "title": "other repository"},
            {"id": 11, "number": 3, "title": "verified"},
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
        self.assertEqual(self.call.call_args_list[2].args[0][-2:], [REPO, "9"])
        self.assertEqual(
            self.call.call_args_list[1].args[0][2], "repositories/9/issues/8"
        )
        self.assertEqual(
            self.call.call_args.args[1]["evidence"]["related"],
            [{"id": 11, "number": 3, "title": "verified"}],
        )
        self.assertEqual(
            self.call.call_args_list[-2].args[0][2], "repositories/9/issues/3"
        )
        self.assertNotIn("Private affiliation", str(self.call.call_args.args[1]))

    def test_replaced_repository(self):
        self.call.return_value = META | {"id": 10}
        with self.assertRaises(ValueError):
            self.execute()
        self.call.assert_called_once_with(["gh", "api", "repositories/9"])
        self.assertFalse(self.events)

    def test_latest_comments(self):
        pages = {
            "1": [{"body": str(i)} for i in range(20)],
            "2": [{"body": "correction"}],
        }
        results = iter(
            [
                META,
                ITEM | {"comments": 20},
                PROFILE,
                {"sha": "a" * 40},
                21,
                [[]],
                [],
                "report",
            ]
        )

        def respond(cmd, _data=None):
            if "/comments?" in cmd[2]:
                return pages[cmd[2].split("page=")[-1]]
            return next(results)

        self.call.side_effect = respond
        self.execute()
        evidence = self.call.call_args.args[1]["evidence"]
        self.assertEqual(evidence["comments"], pages["1"][1:] + pages["2"])
        self.assertTrue(evidence["older_comments_omitted"])

    def test_invalid_item(self):
        for changes in (
            {"state": "closed"},
            {"number": 1},
            {"html_url": "https://github.com/other/Widget/issues/8"},
            {"pull_request": {}},
        ):
            self.call.side_effect = [META, ITEM | changes]
            with self.assertRaises(ValueError):
                self.execute()
        self.assertEqual(self.events, [])

    def test_terminal_failure(self):
        self.call.side_effect = [META, ITEM, PROFILE, RuntimeError("private error")]
        with self.assertRaises(RuntimeError):
            self.execute()
        self.assertEqual(len(self.events), 3)
        self.assertIn("issue_triage_failed", self.events[-1])
        self.assertNotIn("private error", str(self.events))

    def test_mismatched_profile(self):
        with self.assertRaises(ValueError):
            run.contributor(ITEM, PROFILE | {"login": "another"})

    def test_profile_injection(self):
        text = run.contributor(
            ITEM,
            PROFILE | {"name": "[click](https://evil)", "company": "@here\n<@U123>"},
        )
        self.assertNotIn("https://evil", text)
        self.assertNotIn("@here", text)
        self.assertNotIn("<@", text)
        self.assertIn("[@dev](https://github.com/dev)", text)

    def test_unsafe_sources(self):
        for path in ("../secret", "/etc/passwd", "directory"):
            self.call.side_effect = [{"sha": "a" * 40}, []]
            with self.assertRaises(ValueError):
                run.inspect_source(
                    None, {"sources": [path]}, self.call, "repositories/9", "topic/#1"
                )
            self.assertIn(
                "topic%2F%231",
                self.call.call_args_list[-1 if path != "directory" else -2].args[0][2],
            )
