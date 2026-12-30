# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Offline orchestration through the actual reconciliation helper."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import run as runner
from classifier import AgentConfig, ClassifierError
from evidence_test import REPO
from reconciliation_test import LiveAPI


class RunnerTests(unittest.TestCase):
    def test_conflicting_write_modes(self):
        with (
            patch("sys.stderr", new_callable=io.StringIO),
            self.assertRaises(SystemExit) as err,
        ):
            runner.main(
                [
                    "3",
                    "--output",
                    str(self.directory),
                    "--trusted-actor",
                    "maintainer",
                    "--apply",
                    "--dry-run",
                ],
                api=self.api,
            )
        self.assertEqual(err.exception.code, 2)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name) / "run"
        self.api = LiveAPI()
        self.requests = []
        self.proposals = []

    def classify(self, request, **_options):
        self.requests.append(request)
        evidence = request["evidence"]
        result = {
            key: evidence["manifest"][key]
            for key in ("schema_version", "repository", "number", "kind", "snapshot_id")
        }
        result.update(
            area="area:platform",
            topics=[],
            ambiguity=None,
            reasons=[
                {
                    "labels": ["area:platform"]
                    + (
                        ["area:old"]
                        if "area:old"
                        in evidence["packets"][0].get("existing_labels", [])
                        else []
                    ),
                    "evidence": ["body", "labels"],
                    "reason": "CLI behavior changes the platform component.",
                }
            ],
        )
        proposal = self.proposals.pop(0) if self.proposals else result
        if callable(proposal):
            proposal = proposal(result)
        return {"proposal": proposal, "session_id": "fixture"}

    def run_item(self, **options):
        defaults = {
            "api": self.api,
            "dry_run": False,
            "trusted_actors": {"maintainer"},
            "executor": "maintainer",
            "config": AgentConfig("claude-code", "claude-sonnet-4-5-20250929"),
            "classifier": self.classify,
        }
        return runner.run(REPO, 3, self.directory, **(defaults | options))

    def test_verified_checkpoint_skips_reclassification(self):
        report = self.run_item()
        self.assertEqual(report["status"], "applied", report)
        self.assertTrue(report["checkpoint_verified"])
        self.directory = Path(self.temp.name) / "again"
        report = self.run_item()
        self.assertEqual(report["status"], "unchanged", report)
        self.assertEqual(len(self.requests), 1)

    def test_dry_run_prints_exact_phased_commands_without_writes(self):
        report = self.run_item(dry_run=True)
        self.assertEqual(report["status"], "preview", report)
        self.assertEqual(self.api.writes, [])
        self.assertTrue(report["commands"])
        import shlex

        for command, request in zip(
            report["commands"], report["mutation_requests"], strict=True
        ):
            tokens = shlex.split(command)
            self.assertEqual(json.loads(tokens[2]), request["data"])
            self.assertEqual(tokens[4:6], ["gh", "api"])

    def test_unaccepted_skips_classifier(self):
        self.api.labels.remove("state:accepted")
        self.api.item["user"] = {"login": "outsider"}
        report = self.run_item()
        self.assertEqual(report["status"], "skipped", report)
        self.assertFalse(self.requests)

    def test_expansion_then_application(self):
        self.proposals = [{"expand_evidence": ["comments"]}]
        report = self.run_item()
        self.assertEqual(report["status"], "applied", report)
        self.assertEqual(len(self.requests), 2)
        self.assertEqual(len(self.requests[1]["evidence"]["packets"]), 2)

    def test_repeated_expansion_and_round_limit(self):
        self.proposals = [{"expand_evidence": ["comments"]}] * 3
        report = self.run_item()
        self.assertEqual(report["status"], "error", report)
        self.assertFalse(self.api.writes)
        self.directory = Path(self.temp.name) / "limit"
        self.assertEqual(self.run_item(max_rounds=1)["status"], "held")

    def test_stale_evidence_blocks_apply(self):
        def change(result):
            self.api.item["body"] = "changed during classification"
            return result

        self.proposals = [change]
        self.assertEqual(self.run_item()["status"], "stale")
        self.assertFalse(self.api.writes)

    def test_partial_write_is_not_retried(self):
        self.api.fail_write = True
        report = self.run_item()
        self.assertEqual(report["status"], "partial", report)
        self.assertFalse(report["checkpoint_verified"])
        self.assertEqual(len(self.requests), 1)

    def test_invalid_proposal_blocks_writes(self):
        self.proposals = [lambda result: result | {"area": "invented"}]
        self.assertEqual(self.run_item()["status"], "held")
        self.assertFalse(self.api.writes)

    def test_nonfinite_timeout_rejected_before_classification(self):
        self.assertEqual(self.run_item(timeout=float("nan"))["status"], "error")
        self.assertFalse(self.requests)

    def test_deadline_spans_rounds(self):
        self.proposals = [{"expand_evidence": ["comments"]}]
        ticks = iter([0, 1, 181])
        report = self.run_item(clock=lambda: next(ticks))
        self.assertEqual(report["status"], "error")
        self.assertEqual(len(self.requests), 1)

    def test_untrusted_executor_cannot_write(self):
        report = self.run_item(trusted_actors={"someone-else"})
        self.assertEqual(report["status"], "held", report)
        self.assertFalse(self.api.writes)

    def test_force_reclassifies_unchanged(self):
        self.run_item()
        self.directory = Path(self.temp.name) / "force"
        report = self.run_item(force=True)
        self.assertIn(report["status"], {"applied", "no-op"}, report)
        self.assertEqual(len(self.requests), 2)

    def test_acceptance_revoked_during_classification_blocks_writes(self):
        def revoke(result):
            self.api.labels.remove("state:accepted")
            return result

        self.proposals = [revoke]
        self.assertIn(self.run_item()["status"], {"stale", "held", "skipped"})
        self.assertFalse(self.api.writes)

    def test_failed_round_retains_session_reference(self):
        def fail(*_args, **_options):
            raise ClassifierError("failed")

        report = self.run_item(classifier=fail)
        self.assertEqual(report["status"], "error")
        self.assertFalse(self.api.writes)
        self.assertEqual(report["executions"][0]["status"], "failed")
        self.assertTrue(report["executions"][0]["session_id"])

    def test_report_storage_failure_preserves_partial_outcome(self):
        original = runner.write

        def fail(path, value):
            if Path(path).name == "applied.json":
                raise OSError("storage unavailable")
            original(path, value)

        with patch.object(runner, "write", side_effect=fail):
            report = self.run_item()
        self.assertEqual(report["status"], "partial", report)
        self.assertTrue(self.api.writes)

    def test_cli_emits_runtime_result(self):
        with (
            patch.object(runner, "run", return_value={"status": "unchanged"}) as invoke,
            patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            code = runner.main(
                [
                    "3",
                    "--repo",
                    REPO,
                    "--output",
                    str(self.directory),
                    "--trusted-actor",
                    "maintainer",
                ],
                api=self.api,
            )
        self.assertTrue(invoke.call_args.kwargs["dry_run"])
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(
                output.getvalue()
                .splitlines()[-1]
                .removeprefix("OPENSHELL_AGENT_RESULT ")
            )["status"],
            "complete",
        )
