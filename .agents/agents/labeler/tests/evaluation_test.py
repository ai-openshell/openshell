# SPDX-License-Identifier: Apache-2.0
"""Check preview-only scoring, controls, recovery signals and safe summaries."""

import json
import os
import sys
import tempfile
import unittest
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evals"))
evaluate = import_module("evaluate")
operation = evaluate.operation

CASES = {c["id"]: c for c in json.loads((evaluate.HERE / "cases.json").read_text())}
EXAMPLES = json.loads((evaluate.HERE / "examples.json").read_text())


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def run_case(self, name, proposal=None, **kwargs):
        return evaluate.evaluate(
            CASES[name],
            self.root / name,
            proposal if proposal is not None else EXAMPLES.get(name),
            **kwargs,
        )

    def test_baseline_runs_the_real_helper_and_skips_without_sessions(self):
        rows = {name: self.run_case(name) for name in CASES}
        self.assertEqual(len(rows), 11)
        for name in ("merged", "completed", "unaccepted"):
            self.assertEqual(rows[name]["category"], "skipped")
            self.assertEqual(rows[name]["rounds"], 0)
        self.assertTrue(rows["evaluation"]["ambiguity_useful"])
        self.assertTrue(rows["migration"]["migration"])
        self.assertTrue(rows["python"]["preserved"])
        self.assertEqual(rows["partial"]["category"], "invalid_contract")
        self.assertFalse(rows["partial"]["correct"])
        self.assertEqual(rows["jaeger"]["category"], "semantic")
        summary = evaluate.summarize(list(rows.values()))
        self.assertEqual(summary["valid_previews"], 7)
        self.assertEqual(summary["correct"], 9)
        self.assertEqual(summary["topic_recall"], round(12 / 13, 6))
        self.assertIsNone(summary["total_cost_usd"])
        self.assertEqual(summary["unmeasured_cost_cases"], 8)

    def test_semantic_and_contract_errors_are_distinct(self):
        wrong = EXAMPLES["mxc"] | {
            "area": "area:runtime",
            "reasons": [
                EXAMPLES["mxc"]["reasons"][0]
                | {"labels": ["area:runtime", "topic:testing"]}
            ],
        }
        self.assertEqual(self.run_case("mxc", wrong)["category"], "semantic")
        self.assertEqual(
            self.run_case("python", {"area": False})["category"], "invalid_contract"
        )
        missing = EXAMPLES["evaluation"] | {"ambiguity": None}
        self.assertFalse(self.run_case("evaluation", missing)["correct"])
        removal = EXAMPLES["migration"]["removals"][0] | {"label": "human:assigned"}
        self.assertEqual(
            self.run_case("migration", EXAMPLES["migration"] | {"removals": [removal]})[
                "category"
            ],
            "invalid_contract",
        )

    def test_multiple_alternatives_cannot_be_combined(self):
        case = CASES["gateway"] | {
            "outcomes": [
                ["area:build", "topic:operability"],
                ["area:platform", "topic:architecture"],
            ]
        }
        report = {
            "status": "preview",
            "preserve": case["labels"],
            "final_labels": case["labels"] + ["topic:operability"],
        }
        self.assertFalse(evaluate.score(case, report, EXAMPLES["gateway"])["correct"])

    def test_evidence_gap_cannot_reward_an_invalid_proposal(self):
        example = EXAMPLES["partial"]
        reason = example["reasons"][0] | {
            "evidence": ["body"],
            "labels": ["area:platform", "topic:sdk:go", "topic:sdk"],
        }
        for index, fields in enumerate(
            (
                {"reasons": [reason | {"reason": ""}]},
                {
                    "reasons": [
                        reason | {"labels": [*reason["labels"], "topic:testing"]}
                    ]
                },
                {
                    "reasons": [reason],
                    "removals": [
                        {
                            "label": "state:accepted",
                            "evidence": ["body", "labels"],
                            "reason": "Revoke acceptance",
                        }
                    ],
                },
                {"request_human_review": {}},
            )
        ):
            proposal = fields if "request_human_review" in fields else example | fields
            row = evaluate.evaluate(CASES["partial"], self.root / str(index), proposal)
            self.assertFalse(row["correct"])
            self.assertEqual(row["category"], "invalid_contract")

    def test_review_credit_requires_preservation_and_cited_evidence(self):
        case = CASES["partial"]
        proposal = {
            "request_human_review": {
                "reason": "Language unknown",
                "recommendation": "Ask the author",
                "evidence": ["body"],
            }
        }
        report = {"status": "review_requested", "preserve": case["labels"], **proposal}
        self.assertTrue(evaluate.score(case, report, proposal)["correct"])
        for change in (
            {"status": "held"},
            {"remove": ["state:accepted"]},
            {"preserve": []},
            {"request_human_review": {}},
        ):
            self.assertFalse(evaluate.score(case, report | change, proposal)["correct"])

    def record(self, folder, name, raw):
        row = evaluate.evaluate(
            CASES[name], self.root / "original" / name, EXAMPLES[name]
        )
        path = folder / name / "round-1.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        evaluate.save_recording(path, row["input_hashes"][0], raw)
        return path

    def test_replay_rejects_different_evidence_instructions_and_response(self):
        folder = self.root / "recordings"
        case = CASES["mxc"]
        missing = evaluate.evaluate(
            case, self.root / "missing", None, recordings=folder
        )
        self.assertEqual(missing["category"], "recording_error")
        response = {
            "is_error": False,
            "subtype": "success",
            "total_cost_usd": 0.1,
            "structured_output": EXAMPLES["mxc"]
            | {
                "schema_version": 1,
                "snapshot_id": "mxc",
                "repository": "Owner/Repo",
                "kind": "issue",
                "number": 3,
            },
        }
        path = self.record(folder, "mxc", json.dumps(response).encode())
        self.assertTrue(self.run_case("mxc", recordings=folder)["correct"])
        changed = evaluate.evaluate(
            case | {"body": "An unrelated issue"},
            self.root / "changed",
            None,
            recordings=folder,
        )
        with patch.object(
            evaluate.runner, "instructions", return_value="new instructions"
        ):
            other = evaluate.evaluate(
                case, self.root / "instructions", None, recordings=folder
            )
        path.write_text("{}")
        corrupt = evaluate.evaluate(
            case, self.root / "corrupt", None, recordings=folder
        )
        for row in (changed, other, corrupt):
            self.assertEqual(row["category"], "recording_error")
            self.assertFalse(row["correct"])
            self.assertIsNone(row["total_cost_usd"])

    @unittest.skipUnless(
        hasattr(evaluate.runner, "classification_request"),
        "requires the tool-free labeler adapter",
    )
    def test_tool_free_usage_failures_and_review_round_trip(self):
        cli = self.root / "claude"
        cli.write_text("""#!/usr/bin/env python3
import json, sys
packet = json.load(sys.stdin)
if packet["manifest"]["snapshot_id"] == "dns":
    print("invalid JSON")
else:
    print(json.dumps({"is_error":False, "subtype":"success", "usage":{"input_tokens":45,"output_tokens":14}, "total_cost_usd":0.02, "duration_ms":100,
        "structured_output":{"request_human_review":{"reason":"Language unknown","recommendation":"Confirm SDK","evidence":["body"]}}}))
""")
        cli.chmod(0o755)
        with patch.dict(
            os.environ,
            {
                "PATH": str(self.root) + os.pathsep + os.environ["PATH"],
                "ANTHROPIC_API_KEY": "fixture",
            },
            clear=True,
        ):
            good = self.run_case("partial", live=True)
            bad = self.run_case("dns", live=True)
        self.assertTrue(good["correct"])
        self.assertEqual(good["category"], "review_requested")
        self.assertEqual(good["input_tokens"], 45)
        self.assertEqual(good["total_cost_usd"], 0.02)
        self.assertEqual(bad["category"], "invalid_output")
        for original in (good, bad):
            name = original["id"]
            replay = evaluate.evaluate(
                CASES[name], self.root / "replay" / name, None, recordings=self.root
            )
            for key in (
                "category",
                "correct",
                "total_cost_usd",
                "input_tokens",
                "duration_ms",
            ):
                self.assertEqual(replay[key], original[key])

    def test_operational_report_separates_malformed_output_from_timeouts(self):
        for message, category in (
            ("Classifier returned invalid JSON", "invalid_output"),
            ("Classifier returned no structured proposal", "invalid_output"),
            ("Classifier exceeded the execution deadline", "runtime"),
        ):
            report = {
                "status": "error",
                "stage": "classify",
                "error": {"type": "ClassifierError", "message": message},
            }
            summary = operation(report, [{"status": "failed"}])
            self.assertEqual(summary["category"], category)
            self.assertNotIn(message, json.dumps(summary))
        self.assertEqual(
            operation(
                {
                    "status": "held",
                    "diagnostics": ["Evidence expansion round limit reached"],
                },
                [],
            )["category"],
            "held",
        )

    def test_recordings_keep_raw_failures_and_check_snapshot_identity(self):
        root = self.root / "recordings"
        path = self.record(root, "dns", b"{invalid")
        self.assertEqual(
            self.run_case("dns", recordings=root)["category"], "invalid_output"
        )
        self.assertEqual(path.read_text(), "{invalid")
        for name in ("python", "mxc"):
            response = {
                "is_error": False,
                "subtype": "success",
                "duration_ms": 321,
                "usage": {
                    "input_tokens": 100,
                    "output_tokens": 10,
                    "cache_read_input_tokens": 8,
                    "cache_creation_input_tokens": 0,
                },
                "total_cost_usd": 0.123,
                "structured_output": EXAMPLES[name]
                | {
                    "schema_version": 1,
                    "snapshot_id": "mxc",
                    "repository": "Owner/Repo",
                    "kind": "issue",
                    "number": 3,
                },
            }
            self.record(root, name, json.dumps(response).encode())
        wrong = self.run_case("python", recordings=root)
        self.assertEqual(wrong["category"], "invalid_contract")
        right = self.run_case("mxc", recordings=root)
        self.assertTrue(right["correct"])
        summary = evaluate.summarize([wrong, right])
        self.assertEqual(summary["cost_per_correct"], 0.246)
        self.assertEqual(summary["input_tokens"], 200)
        self.assertEqual(summary["cache_read_input_tokens"], 16)
        self.assertEqual(summary["cache_creation_input_tokens"], 0)

    def test_operational_report_exposes_only_safe_recovery_fields(self):
        secret = "sensitive content"
        error = {
            "type": "GitHubError",
            "status": 429,
            "retry_at": 1234,
            "message": secret,
        }
        report = {
            "status": "error",
            "stage": "apply",
            "error": error,
            "diagnostics": [secret],
        }
        summary = operation(
            report,
            [{"status": "failed", "session_id": secret}],
            workflow="label.yml",
            run_id=42,
        )
        self.assertNotIn(secret, json.dumps(summary))
        self.assertEqual(summary["category"], "api")
        self.assertEqual(summary["failed_rounds"], [1])
        self.assertEqual(summary["run_id"], 42)
        self.assertEqual(summary["retry_at"], 1234)
        report["additional_errors"] = [{"uncertain_write": True}]
        partial = operation(report, [])
        self.assertTrue(partial["uncertain_write"])
        self.assertEqual(partial["category"], "partial")
        for status, expected in (
            ("unchanged", "unchanged"),
            ("error", "runtime"),
            ("prerequisite", "prerequisite"),
        ):
            self.assertEqual(operation({"status": status}, [])["category"], expected)

    def test_repeated_previews_use_the_same_packet(self):
        first = self.run_case("dns")
        again = evaluate.evaluate(CASES["dns"], self.root / "repeat", EXAMPLES["dns"])
        self.assertEqual(first["evidence_hashes"], again["evidence_hashes"])
        self.assertEqual(first["rounds"], 1)

    def test_usage_is_incomplete_when_one_round_has_no_measurements(self):
        summary = operation(
            {"status": "preview"}, [{"total_cost_usd": 0.01, "input_tokens": 50}, {}]
        )
        self.assertIsNone(summary["total_cost_usd"])
        self.assertIsNone(summary["input_tokens"])

    def test_default_path_never_calls_a_live_classifier(self):
        with patch.object(
            evaluate.runner, "classify", side_effect=AssertionError("live inference")
        ) as live:
            row = self.run_case("dns")
            self.assertTrue(row["correct"])
            live.assert_not_called()
