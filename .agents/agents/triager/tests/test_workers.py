# SPDX-License-Identifier: Apache-2.0
import io
import json
import runpy
import subprocess
import unittest
from unittest.mock import patch

import run


class WorkerTests(unittest.TestCase):
    def test_timeout_is_evidence(self):
        task = {"files": {"test.sh": "exit 0"}, "test": "test.sh"}
        with (
            patch("sys.stdin", io.StringIO(json.dumps(task))),
            patch("sys.stdout", new_callable=io.StringIO) as out,
            patch("pathlib.Path.mkdir"),
            patch("pathlib.Path.write_text"),
            patch(
                "subprocess.run",
                side_effect=subprocess.TimeoutExpired("bash", 75, output=b"started"),
            ),
        ):
            runpy.run_path(str(run.HERE / "check.py"))
        result = json.loads(out.getvalue())
        self.assertTrue(result["timed_out"])
        self.assertIsNone(result["exit_code"])
        self.assertEqual(result["output"], "started")

    def test_assessment_budget_and_errors(self):
        task = {
            "prompt": "assess",
            "evidence": {
                "body": "界" * 50000,
                "comments": [],
                "sources": {"a": "x" * 120000},
            },
        }
        for response in (b'{"error":"unavailable"}', b"not json"):
            with (
                patch("sys.stdin", io.StringIO(json.dumps(task))),
                patch(
                    "subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, stdout=response),
                ) as send,
                self.assertRaises(SystemExit) as error,
            ):
                runpy.run_path(str(run.HERE / "assess.py"))
            self.assertEqual(error.exception.code, 106)
            body = send.call_args.kwargs["input"]
            self.assertLessEqual(len(body), 120000)
            self.assertTrue(
                json.loads(json.loads(body)["messages"][1]["content"])[
                    "evidence_truncated"
                ]
            )
        task["prompt"] = "x" * 120001
        with (
            patch("sys.stdin", io.StringIO(json.dumps(task))),
            patch("subprocess.run") as send,
            self.assertRaises(SystemExit) as error,
        ):
            runpy.run_path(str(run.HERE / "assess.py"))
        self.assertEqual(error.exception.code, 109)
        send.assert_not_called()
