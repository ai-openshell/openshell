# SPDX-License-Identifier: Apache-2.0
"""Regression cases for launcher validation, quoting and profile resolution."""

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import launcher


class LauncherTests(unittest.TestCase):
    def test_gateway_secret_only_reaches_registration_and_login(self):
        action = (
            Path(__file__).resolve().parents[2]
            / ".github/actions/setup-labeler-gateway/action.yml"
        )
        inputs = {
            "version": "v1",
            "checksum": "a" * 64,
            "client-id": "service",
            "client-secret": "fixture",
            "issuer": "https://issuer.example",
        }
        values = {"${{ inputs." + key + " }}": value for key, value in inputs.items()}
        stubs = """
            set -eo pipefail
            mktemp() { echo /fixture; }
            uv() { echo '1 checksum'; }
            gh() { [[ -z ${OPENSHELL_OIDC_CLIENT_SECRET+x} ]]; }
            sha256sum() { read -r line && gh; }
            tar() { gh; }
            sudo() { gh; }
            openshell() {
                [[ "$1" == gateway && "${OPENSHELL_OIDC_CLIENT_SECRET:-}" == fixture ]] || exit 1
                echo "$2"
            }
        """
        calls = []
        for step in launcher.yaml_load(action)["runs"]["steps"]:
            if "run" not in step:
                continue
            env = {k: values[v] for k, v in step.get("env", {}).items()}
            output = subprocess.check_output(
                ["/bin/bash", "-c", stubs + step["run"]],
                env={**env, "PATH": "/nonexistent"},
                text=True,
            )
            calls.extend(output.splitlines())
        self.assertEqual(calls, ["add", "login"])

    def test_timeout_preserves_partial_output(self):
        terminal = Path(self.enterContext(tempfile.TemporaryDirectory())) / "terminal"
        timeout = subprocess.TimeoutExpired("sandbox", 600, output=b"partial")
        with (
            patch.object(launcher.subprocess, "run", side_effect=timeout),
            patch("sys.stdout") as out,
        ):
            self.assertEqual(launcher.wait_foreground(["sandbox"], terminal), 124)
            out.buffer.write.assert_called_once_with(b"partial")
            self.assertFalse(terminal.exists())

    def test_labeler_terminal_status(self):
        for reason, status, code in (
            ("held", "blocked", 2),
            ("partial", "terminal_failure", 1),
            ("error", "terminal_failure", 1),
        ):
            command = [
                sys.executable,
                launcher.__file__,
                "wait-foreground",
                str(
                    Path(self.enterContext(tempfile.TemporaryDirectory())) / "terminal"
                ),
                "printf",
                "%s\n",
                json.dumps({"status": reason}),
                "OPENSHELL_AGENT_RESULT "
                + json.dumps({"status": status, "reason": reason}),
            ]
            result = subprocess.run(
                command, capture_output=True, text=True, check=False
            )
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(
                json.loads(result.stdout.splitlines()[0])["status"], reason
            )

    def test_repository_option_matches_the_entire_pattern(self):
        spec = {"pattern": "ai-openshell/[a-z0-9-]+"}
        launcher.validate_option("repo", spec, "ai-openshell/sdk-go")
        for value in ("other/sdk-go", "ai-openshell/sdk-go/extra"):
            with self.assertRaises(ValueError):
                launcher.validate_option("repo", spec, value)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def manifest(self, extra=None):
        path = self.directory / "agent.yaml"
        path.write_text(
            json.dumps(
                {
                    "id": "fixture",
                    "harness": {"default": "test", "supported": {"test": {}}},
                    "prompt_template": "prompt.md",
                    **(extra or {}),
                }
            )
        )
        return path

    def test_shell_values_preserve_literals_without_execution(self):
        marker = self.directory / "executed"
        value = f"quote' $(touch {marker}) `touch {marker}`\nsecond line"
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            launcher.emit("VALUE", value)
        script = self.directory / "config.sh"
        script.write_text(output.getvalue())
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; printf "%s" "$VALUE"', "bash", str(script)],
            check=True,
            text=True,
            capture_output=True,
        )
        self.assertEqual(result.stdout, value)
        self.assertFalse(marker.exists())

    def test_option_types_and_provider_selection(self):
        path = self.manifest(
            {
                "runtime": {
                    "options": {
                        "enabled": {"values": [True, False], "default": False},
                        "count": {"min_integer": 0, "default": 1},
                    }
                },
                "providers": [
                    {
                        "id": "chosen",
                        "name": "chosen",
                        "profile": "test",
                        "harness": None,
                        "option": {"enabled": True},
                    }
                ],
            }
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            launcher.manifest_config(path, "", "enabled=true", "count=2")
        self.assertIn("PROVIDER_COUNT=1", output.getvalue())
        with self.assertRaises(ValueError), contextlib.redirect_stdout(io.StringIO()):
            launcher.manifest_config(path, "", "count=-1")

    def test_duplicate_profile_ids_fail_and_search_order_is_preserved(self):
        first = self.directory / "first"
        second = self.directory / "second"
        first.mkdir()
        second.mkdir()
        for directory in (first, second):
            (directory / "profile.yaml").write_text("id: shared\n")
        path = self.manifest({"profile_paths": ["first", "second"]})
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            launcher.profile_file(path, self.directory, self.directory, "shared")
        self.assertEqual(output.getvalue().strip(), str(first / "profile.yaml"))
        self.assertIn("shadowed", errors.getvalue())
        (first / "duplicate.yml").write_text("id: shared\n")
        with self.assertRaisesRegex(ValueError, "duplicate provider profile"):
            launcher.profile_file(path, self.directory, self.directory, "shared")

    def test_prompt_keeps_runtime_placeholders_and_rejects_collisions(self):
        template, destination = (
            self.directory / "prompt.md",
            self.directory / "rendered.md",
        )
        template.write_text("{{PAYLOAD_VERSION}} {{USER_PROMPT}} {{REVIEWER}}")
        manifest = self.manifest(
            {"subagents": [{"id": "reviewer", "expose_as": "REVIEWER"}]}
        )
        launcher.render_prompt(template, destination, manifest, "/payload")
        self.assertIn("{{USER_PROMPT}}", destination.read_text())
        self.assertIn(
            "bash /payload/runtime/subagent.sh reviewer < task.md",
            destination.read_text(),
        )
        manifest = self.manifest(
            {"subagents": [{"id": "reviewer", "expose_as": "USER_PROMPT"}]}
        )
        with self.assertRaisesRegex(ValueError, "already defined"):
            launcher.render_prompt(template, destination, manifest, "/payload")
