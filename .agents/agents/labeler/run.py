#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///

# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Classify and reconcile one issue/PR through the shared helper."""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from contextlib import suppress
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "bin"))

import reconciliation as helper
from classifier import (
    DEFAULT_BUDGET_CENTS,
    DEFAULT_TIMEOUT_SECONDS,
    classification_request,
    classify,
    load_config,
)
from events import item_number
from evidence import expand_evidence
from github import GitHubClient
from policy import format_report

AGENT_DIR = Path(__file__).resolve().parent
MAX_INPUT_BYTES = 2 * 1024 * 1024


def read(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write(path, value):
    path = Path(path)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def instructions():
    """Only checkout-controlled files supply classifier instructions."""
    paths = [
        "skills/label-issue/SKILL.md",
        "skills/label-issue/references/result-contract.md",
        "bin/policy.py",
        "prompts/classify.md",
    ]
    return "\n\n".join(
        f"## {path}\n{(AGENT_DIR / path).read_text(encoding='utf-8')}" for path in paths
    )


def evidence_payload(snapshot, packets):
    payload = {
        "packets": packets,
        "manifest": {
            key: snapshot[key]
            for key in (
                "schema_version",
                "repository",
                "number",
                "kind",
                "snapshot_id",
                "taxonomy",
                "malformed_classification_labels",
            )
        },
        # Include navigation omitted by the helper's bounded packet paging.
        # Content is supplied exclusively by delivered packets.
        "evidence_index": {
            identity: {key: value for key, value in entry.items() if key != "content"}
            for identity, entry in snapshot["evidence_index"].items()
        },
    }
    if len(json.dumps(payload, ensure_ascii=False).encode()) > MAX_INPUT_BYTES:
        raise ValueError("Evidence exceeds runner input budget; inspect locally")
    return payload


def mutation_commands(report):
    """Render exact phased gh requests, including their stdin payloads."""
    import shlex

    return [
        "printf '%s' "
        + shlex.quote(json.dumps(request["data"]))
        + " | "
        + shlex.join(
            [
                "gh",
                "api",
                "--include",
                "--method",
                request["method"],
                "-H",
                "Accept: application/vnd.github+json",
                request["path"],
                "--input",
                "-",
            ]
        )
        for request in report.get("mutation_requests", [])
    ]


def run(
    repository,
    number,
    directory,
    *,
    api,
    trusted_actors,
    executor=None,
    force=False,
    dry_run=True,
    config=None,
    timeout=DEFAULT_TIMEOUT_SECONDS,
    max_rounds=4,
    classifier=classify,
    clock=time.monotonic,
):
    """Delegate all eligibility, semantic validation, writes and checkpoints."""
    directory = Path(directory).absolute()
    executions = []
    stage = "prepare"
    report = helper._report({"repository": repository, "number": number}, "error")
    try:
        if not math.isfinite(timeout) or timeout <= 0 or not 1 <= max_rounds <= 8:
            raise ValueError("Positive finite timeout and 1..8 rounds are required")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if any(directory.iterdir()):
            raise ValueError("Use a new empty output directory for preparation")
        write(directory / "executions.json", executions)
        report = helper.prepare(
            repository,
            number,
            directory,
            api=api,
            trusted_actors=trusted_actors,
            force=force,
        )
        if report["status"] != "ready" or report.get("classifier_required") is not True:
            return {key: value for key, value in report.items() if key != "snapshot"}
        snapshot = report["snapshot"]
        report = helper._report(snapshot, "error")
        packets = [read(snapshot["packet_path"])]
        stage = "classify"
        if config is None:
            config = load_config()
        if config.budget_cents < max_rounds:
            raise ValueError("Budget cents must cover at least one cent per round")
        # Bound the sum of all independent session ceilings by the invocation budget.
        session_config = replace(config, budget_cents=config.budget_cents // max_rounds)
        trusted_instructions = instructions()
        deadline = clock() + timeout
        seen_expansions = set()
        for round_number in range(max_rounds):
            request = classification_request(
                session_config,
                trusted_instructions,
                evidence_payload(snapshot, packets),
            )
            remaining = deadline - clock()
            if remaining <= 0:
                raise ValueError("Runner exceeded the classification deadline")
            executions.append(
                {
                    "round": round_number + 1,
                    "status": "started",
                    "session_id": request["session_id"],
                }
            )
            write(directory / "executions.json", executions)
            completion = classifier(request, timeout=remaining)
            executions[-1].update(
                status="completed", session_id=completion.get("session_id")
            )
            write(directory / "executions.json", executions)
            proposal = completion["proposal"]
            write(directory / f"proposal-{round_number + 1}.json", proposal)
            if "expand_evidence" not in proposal:
                write(directory / "result.json", proposal)
                stage = "preview" if dry_run else "apply"
                if dry_run:
                    report = helper.preview(
                        snapshot, proposal, api=api, executor=executor
                    )
                    report["commands"] = mutation_commands(report)
                else:
                    report = helper.apply(
                        snapshot,
                        proposal,
                        authorize_current=True,
                        api=api,
                        trusted_actors=trusted_actors,
                        executor=executor,
                    )
                write(
                    directory / ("preview.json" if dry_run else "applied.json"), report
                )
                return report | {
                    "executions": executions,
                    "artifact_directory": str(directory),
                }
            ids = proposal["expand_evidence"]
            if (
                set(proposal) != {"expand_evidence"}
                or not isinstance(ids, list)
                or not 1 <= len(ids) <= 16
                or any(
                    not isinstance(identity, str) or not identity for identity in ids
                )
            ):
                raise ValueError("Invalid evidence expansion request")
            if round_number + 1 == max_rounds:
                report.update(
                    status="held",
                    diagnostics=["Evidence expansion round limit reached"],
                )
                return report | {
                    "executions": executions,
                    "artifact_directory": str(directory),
                }
            if set(ids) <= seen_expansions:
                raise ValueError("Repeated evidence expansion without progress")
            stage = "expand"
            expand_evidence(snapshot, ids, api=api)
            packet = read(snapshot["packet_path"])
            delivered = packet.get("evidence_index", {}) | packet.get(
                "expanded_evidence", {}
            )
            if any("content" not in delivered.get(identity, {}) for identity in ids):
                report.update(
                    status="prerequisite",
                    missing_prerequisites=[
                        "Requested evidence was deferred by packet bounds; inspect locally or request smaller text slices"
                    ],
                )
                return report | {
                    "executions": executions,
                    "artifact_directory": str(directory),
                }
            packets.append(packet)
            seen_expansions.update(ids)
            stage = "classify"
    except Exception as exc:
        # Preserve the shared report shape and actionable transport fields.
        if executions and executions[-1]["status"] == "started":
            executions[-1]["status"] = "failed"
            # The durable started record still identifies the session on failure.
            with suppress(OSError):
                write(directory / "executions.json", executions)
        report.pop("snapshot", None)
        report["status"] = (
            "partial"
            if stage == "apply" and report["status"] in {"applied", "partial", "no-op"}
            else "error"
        )
        helper._failure(report, exc, api)
        report.update(
            stage=stage, executions=executions, artifact_directory=str(directory)
        )
        return report
    raise RuntimeError("Unreachable classification loop")


def main(argv=None, *, api=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "item", help="One issue/PR number or same-repository GitHub URL"
    )
    parser.add_argument("--repo", default="ai-openshell/openshell")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trusted-actor", action="append", required=True)
    parser.add_argument("--executor")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Human override of unchanged detection only",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", dest="dry_run", action="store_true", default=True)
    mode.add_argument(
        "--apply",
        dest="dry_run",
        action="store_false",
        help="Authorize a fresh classification and its writes in this run",
    )
    parser.add_argument("--model", help="Override the manifest classifier model")
    parser.add_argument(
        "--budget-cents",
        type=int,
        default=DEFAULT_BUDGET_CENTS,
        help="Total ceiling in US cents across all rounds (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="Classification deadline in seconds (default: %(default)s)",
    )
    parser.add_argument("--max-rounds", type=int, default=4)
    parser.add_argument("--human", action="store_true")
    args = parser.parse_args(argv)
    api = api if api is not None else GitHubClient()
    try:
        number = item_number(args.item, args.repo)
        config = load_config()
        config = replace(
            config, model=args.model or config.model, budget_cents=args.budget_cents
        )
        report = run(
            args.repo,
            number,
            args.output,
            api=api,
            trusted_actors=set(args.trusted_actor),
            executor=args.executor,
            force=args.force,
            dry_run=args.dry_run,
            config=config,
            timeout=args.timeout,
            max_rounds=args.max_rounds,
        )
    except (ValueError, OSError) as exc:
        report = helper._failure(helper._report({}, "error"), exc, api)
    for command in report.get("commands", []):
        print(command)
    print(json.dumps(report, ensure_ascii=False))
    runtime_status = (
        "complete"
        if report["status"]
        in {"ready", "preview", "applied", "no-op", "unchanged", "skipped"}
        else "blocked"
        if report["status"] in {"held", "prerequisite", "stale", "review_requested"}
        else "terminal_failure"
    )
    print(
        "OPENSHELL_AGENT_RESULT "
        + json.dumps({"status": runtime_status, "reason": report["status"]})
    )
    if args.human:
        print(format_report(report), file=sys.stderr)
    status = report["status"]
    return (
        0
        if status in {"ready", "preview", "applied", "no-op", "unchanged", "skipped"}
        else 2
        if status in {"held", "prerequisite", "stale", "review_requested"}
        else 1
    )


if __name__ == "__main__":
    raise SystemExit(main())
