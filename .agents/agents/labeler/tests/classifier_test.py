# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real subprocess boundary with a small local CLI fixture."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from classifier import AgentConfig, ClassifierError, classify, session_request


class ClassifierTests(unittest.TestCase):
    def request(self):
        return session_request(AgentConfig(), "trusted", {"body": "untrusted"})

    def execute(self, source, **options):
        with tempfile.TemporaryDirectory() as directory:
            cli = Path(directory) / "claude"
            cli.write_text("#!/usr/bin/env python3\n" + source)
            cli.chmod(0o755)
            with patch.dict(
                os.environ,
                {
                    "PATH": directory + ":" + os.environ["PATH"],
                    "ANTHROPIC_API_KEY": "fixture",
                    "GH_TOKEN": "must-not-leak",
                },
            ):
                return classify(self.request(), **options)

    def test_tool_free_request_and_budget(self):
        request = self.request()
        args = request["command"]
        for flag in ("--tools", "--setting-sources"):
            self.assertEqual(args[args.index(flag) + 1], "")
        self.assertIn("--strict-mcp-config", args)
        self.assertNotIn("--bare", args)
        self.assertEqual(args[args.index("--max-budget-usd") + 1], "0.50")
        self.assertEqual(json.loads(request["input"]), {"body": "untrusted"})
        self.assertNotIn(
            json.dumps({"body": "untrusted"}), args[args.index("--system-prompt") + 1]
        )

    def test_success_stdin_and_environment(self):
        result = self.execute("""import json, os, sys
assert "GH_TOKEN" not in os.environ
assert "GITHUB_TOKEN" not in os.environ
assert json.load(sys.stdin) == {"body": "untrusted"}
print(json.dumps({"is_error": False, "subtype": "success", "session_id": "test", "structured_output": {"expand_evidence": ["body"]}}))
""")
        self.assertEqual(result["proposal"], {"expand_evidence": ["body"]})

    def test_failed_or_incomplete_output(self):
        for source in (
            "raise SystemExit(1)",
            'print("bad JSON")',
            'print("{}")',
            'print(\'{"is_error":true,"subtype":"success"}\')',
            'print(\'{"is_error":false,"subtype":"error_max_budget_usd"}\')',
        ):
            with self.subTest(source=source), self.assertRaises(ClassifierError):
                self.execute(source)

    def test_timeout(self):
        with self.assertRaisesRegex(ClassifierError, "deadline"):
            self.execute("import time; time.sleep(30)", timeout=0.1)

    def test_oauth_and_no_credentials(self):
        with (
            patch.dict(os.environ, {"CLAUDE_CODE_OAUTH_TOKEN": "fixture"}, clear=True),
            patch("classifier.subprocess.Popen", side_effect=OSError("invoked")),
            self.assertRaisesRegex(OSError, "invoked"),
        ):
            classify(self.request())
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ClassifierError):
            classify(self.request())

    def test_config_and_timeout_validation(self):
        with self.assertRaises(ValueError):
            AgentConfig(model="sonnet")
        with self.assertRaises(ValueError):
            classify(self.request(), timeout=float("nan"))
