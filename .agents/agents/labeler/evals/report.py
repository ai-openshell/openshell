# SPDX-License-Identifier: Apache-2.0
"""Summarize labeler artifacts without reproducing prompts, responses or errors."""

import argparse
import json
import math
import re
from pathlib import Path

MEASUREMENTS = (
    "input_tokens",
    "output_tokens",
    "cache_creation_input_tokens",
    "cache_read_input_tokens",
    "total_cost_usd",
    "duration_ms",
)
ACTIONS = {
    "prerequisite": "Check the roster, evidence and label definitions before retrying.",
    "api": "Inspect the provider response and rate limit in the private artifact.",
    "runtime": "Check the failed execution stage and runner logs.",
    "recording_error": "Check the original input and response hashes before replay.",
    "invalid_output": "Inspect the saved classifier response and result contract.",
    "review_requested": "Check the human review record before classifying again.",
    "interrupted": "Check the last started session before creating another.",
    "invalid_contract": "Check output fields, snapshot identity and required reasons.",
    "held": "Review the evidence and validation diagnostics.",
    "stale": "Prepare fresh evidence and compare the new preview.",
    "partial": "Read back GitHub state and reconcile before another apply.",
    "semantic": "Compare the proposed labels with the reviewed alternatives.",
}


def number(value):
    return (
        value
        if type(value) in (int, float) and 0 <= value <= 2**53 and math.isfinite(value)
        else None
    )


def measurements(rounds):
    """Missing measurements must not masquerade as zero cost."""
    totals = {}
    for key in MEASUREMENTS:
        values = []
        for entry in rounds:
            usage = entry.get("usage")
            fallback = usage.get(key) if isinstance(usage, dict) else None
            values.append(number(entry.get(key, fallback)))
        totals[key] = sum(values) if values and None not in values else None
    return totals


def operation(report, rounds, *, workflow=None, run_id=None):
    errors = [report.get("error") or {}, *report.get("additional_errors", [])]
    status = report.get("status")
    stage = report.get("stage")
    uncertain = any(e.get("uncertain_write") is True for e in errors)
    if uncertain and stage == "classify":
        category = "interrupted"
    elif status == "partial" or uncertain:
        category = "partial"
    elif status == "prerequisite" or report.get("missing_prerequisites"):
        category = "prerequisite"
    elif any(e.get("type") == "GitHubError" or number(e.get("status")) for e in errors):
        category = "api"
    elif any(e.get("type") == "RecordingError" for e in errors):
        category = "recording_error"
    elif any(
        e.get("type") == "InvalidOutput"
        or (
            e.get("type") == "ClassifierError"
            and any(
                marker in str(e.get("message", ""))
                for marker in (
                    "Classifier returned invalid JSON",
                    "Classifier returned no structured proposal",
                    "Classifier proposal is not a JSON object",
                    "Classifier proposal must be a nonempty JSON object",
                    "Classifier completed without a proposal",
                )
            )
        )
        for e in errors
    ):
        category = "invalid_output"
    elif status == "held" and any(
        isinstance(message, str)
        and message.startswith(
            (
                "Unsupported result",
                "Unsupported schema",
                "Result ",
                "Exactly one primary",
                "Topics must",
                "Invalid desired topic",
                "Substantive evidence",
                "Each reason must",
                "Reason references",
                "Reasons must",
                "Ambiguity must",
                "Ambiguity requires",
                "Invalid ambiguity",
                "Removals must",
                "Malformed removal",
                "Removal requires",
                "Invalid human review",
                "Review requires",
                "Review statements require",
            )
        )
        for message in report.get("diagnostics", [])
    ):
        category = "invalid_contract"
    elif status == "error" or any(
        r.get("status") in {"failed", "started"} for r in rounds
    ):
        category = "runtime"
    elif status in {
        "skipped",
        "unchanged",
        "applied",
        "no-op",
        "preview",
        "stale",
        "held",
        "review_requested",
        "ready",
        "invalid_output",
    }:
        category = status
    else:
        category = "runtime"
    return {
        "workflow": workflow,
        "run_id": run_id,
        "stage": stage
        if stage in {"prepare", "classify", "expand", "apply", "preview"}
        else None,
        "category": category,
        "action": ACTIONS.get(category),
        "http_status": next(
            (e["status"] for e in errors if number(e.get("status"))), None
        ),
        "retry_at": max((number(e.get("retry_at")) or 0 for e in errors), default=0)
        or None,
        "uncertain_write": uncertain,
        "rounds": len(rounds),
        "failed_rounds": [
            index
            for index, r in enumerate(rounds, 1)
            if r.get("status") in {"failed", "started"}
        ],
        **measurements(rounds),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "report", type=Path, help="Saved runner report, preview.json or applied.json"
    )
    parser.add_argument("--workflow", required=True)
    parser.add_argument("--run-id", type=int, required=True)
    args = parser.parse_args()
    if (
        not re.fullmatch(r"[A-Za-z0-9_-]{1,100}\.ya?ml", args.workflow)
        or args.run_id <= 0
    ):
        parser.error("Expected workflow filename and positive run ID")
    try:
        text = args.report.read_text()
        if "OPENSHELL_AGENT_RESULT " in text:
            # A runner can print preview commands before its single JSON report.
            lines = text.splitlines()
            if lines[-1].startswith("OPENSHELL_AGENT_RESULT "):
                text = lines[-2]
        report = json.loads(text)
        path = args.report.with_name("executions.json")
        rounds = (
            json.loads(path.read_text())
            if path.exists()
            else report.get("executions", [])
        )
        summary = operation(report, rounds, workflow=args.workflow, run_id=args.run_id)
    except (ValueError, TypeError, AttributeError, OSError, OverflowError, IndexError):
        parser.error(
            "Cannot read labeler artifacts. Check the report and executions.json."
        )
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
