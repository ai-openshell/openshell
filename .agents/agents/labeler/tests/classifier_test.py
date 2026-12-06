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
from classifier_adapters.claude_code import prepare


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
                    "ANTHROPIC_API_KEY": "fixture",
                    "GH_TOKEN": "must-not-leak",
                },
            ):
                return classify(self.request(), **options)

    def test_tool_free_request_and_budget(self):
        request = self.request()
        transport = prepare(request)
        args = transport["command"]
        for flag in ("--tools", "--setting-sources"):
            self.assertEqual(args[args.index(flag) + 1], "")
        self.assertIn("--strict-mcp-config", args)
        self.assertNotIn("--bare", args)
        self.assertEqual(args[args.index("--max-budget-usd") + 1], "0.50")
        self.assertEqual(request["evidence"], {"body": "untrusted"})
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
            patch(
                "classifier_adapters.claude_code.subprocess.Popen",
                side_effect=OSError("invoked"),
            ),
            self.assertRaisesRegex(OSError, "invoked"),
        ):
            classify(self.request())
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ClassifierError):
            classify(self.request())

    def test_config_and_timeout_validation(self):
        with self.assertRaises(ValueError):
            AgentConfig("claude-code", model="sonnet")
        with self.assertRaises(ValueError):
            classify(self.request(), timeout=float("nan"))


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

    def test_another_adapter_gets_neutral_request(self):
        from types import SimpleNamespace
        from unittest.mock import Mock

        from classifier import ADAPTERS, REQUIRED_CAPABILITIES

        backend = SimpleNamespace(
            CAPABILITIES=REQUIRED_CAPABILITIES,
            validate_config=Mock(),
            classify=Mock(return_value={"proposal": {"expand_evidence": ["body"]}}),
        )
        with (
            patch.dict(ADAPTERS, {"fixture": "fixture"}),
            patch("classifier.import_module", return_value=backend),
        ):
            config = AgentConfig("fixture", "another-model")
            request = classification_request(config, "trusted", {"body": "evidence"})
            self.assertNotIn("command", request)
            self.assertEqual(
                classify(request, timeout=12)["proposal"], {"expand_evidence": ["body"]}
            )
            backend.classify.assert_called_once_with(request, timeout=12)
            backend.CAPABILITIES = REQUIRED_CAPABILITIES - {"cost_limit"}
            with self.assertRaisesRegex(ValueError, "cost_limit"):
                AgentConfig("fixture", "another-model")

    def test_unknown_harness_fails_without_fallback(self):
        with self.assertRaisesRegex(ValueError, "Unsupported classifier harness"):
            AgentConfig("unknown", "model")
