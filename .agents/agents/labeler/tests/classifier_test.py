# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real subprocess boundary with a small local CLI fixture."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from classifier import AgentConfig, ClassifierError, classification_request, classify
from classifier_adapters import claude_code


class ClassifierTests(unittest.TestCase):
    def request(self):
        return classification_request(
            AgentConfig("claude-code", "claude-sonnet-4-5-20250929"),
            "trusted",
            {"body": "untrusted"},
        )

    def execute(self, source, **options):
        with tempfile.TemporaryDirectory() as directory:
            cli = Path(directory) / "claude"
            cli.write_text("#!/usr/bin/env python3\n" + source)
            cli.chmod(0o755)
            with patch.dict(
                os.environ,
                {
                    "PATH": directory + ":" + os.environ["PATH"],
                    "CLAUDE_CODE_OAUTH_TOKEN": "fixture",
                    "NODE_EXTRA_CA_CERTS": "/fixture/node.pem",
                    "SSL_CERT_FILE": "/fixture/ssl.pem",
                    "GH_TOKEN": "must-not-leak",
                    "GITHUB_TOKEN": "must-not-leak",
                },
                clear=True,
            ):
                return classify(self.request(), **options)

    def test_tool_free_request_and_budget(self):
        request = self.request()
        transport = claude_code.prepare(request)
        args = transport["command"]
        for flag in ("--tools", "--setting-sources"):
            self.assertEqual(args[args.index(flag) + 1], "")
        self.assertIn("--strict-mcp-config", args)
        self.assertEqual(args[args.index("--max-budget-usd") + 1], "0.50")
        self.assertNotIn(
            json.dumps({"body": "untrusted"}), args[args.index("--system-prompt") + 1]
        )

    def test_success_stdin_and_environment(self):
        result = self.execute("""import json, os, sys
assert os.environ["CLAUDE_CODE_OAUTH_TOKEN"] == "fixture"
assert "--bare" not in sys.argv
assert os.environ["NODE_EXTRA_CA_CERTS"] == "/fixture/node.pem"
assert os.environ["SSL_CERT_FILE"] == "/fixture/ssl.pem"
assert "GH_TOKEN" not in os.environ
assert "GITHUB_TOKEN" not in os.environ
assert json.load(sys.stdin) == {"body": "untrusted"}
print(json.dumps({"is_error": False, "subtype": "success", "session_id": "test", "structured_output": {"expand_evidence": ["body"]}}))
""")
        self.assertEqual(result["proposal"], {"expand_evidence": ["body"]})

    def test_failed_or_incomplete_output(self):
        for source, reason in (
            ("raise SystemExit(1)", "exited with status"),
            ('print("bad JSON")', "invalid JSON"),
            (
                'print(\'{"is_error":true,"subtype":"error_max_budget_usd"}\')',
                "did not complete",
            ),
            (
                'print(\'{"is_error":false,"subtype":"success"}\')',
                "no structured proposal",
            ),
        ):
            with (
                self.subTest(source=source),
                self.assertRaisesRegex(ClassifierError, reason),
            ):
                self.execute(source)

    def test_timeout(self):
        with self.assertRaisesRegex(ClassifierError, "deadline"):
            self.execute("import time; time.sleep(30)", timeout=0.1)

    def test_missing_credentials_block_classification(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ClassifierError):
            classify(self.request())

    def test_unpinned_model_rejected(self):
        with self.assertRaises(ValueError):
            AgentConfig("claude-code", model="sonnet")


class AdapterBoundaryTests(unittest.TestCase):
    def test_runtime_config_overrides_checkout_without_yaml_dependency(self):
        from classifier import load_config

        with (
            patch.dict(
                os.environ,
                {
                    "OPENSHELL_AGENT_CLASSIFIER_CONFIG": json.dumps(
                        {"harness": "claude-code", "model": "claude-sonnet-4-20250514"}
                    )
                },
            ),
            patch(
                "classifier.subprocess.run",
                side_effect=AssertionError("must not read checkout"),
            ),
        ):
            self.assertEqual(load_config().model, "claude-sonnet-4-20250514")

    def test_adapter_requires_cost_limit(self):
        with (
            patch.object(
                claude_code, "CAPABILITIES", claude_code.CAPABILITIES - {"cost_limit"}
            ),
            self.assertRaisesRegex(ValueError, "cost_limit"),
        ):
            AgentConfig("claude-code", "claude-sonnet-4-5-20250929")

    def test_unknown_harness_fails_without_fallback(self):
        with self.assertRaisesRegex(ValueError, "Unsupported classifier harness"):
            AgentConfig("unknown", "model")
