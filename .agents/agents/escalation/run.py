#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Deliver verified Deimo requests from a trusted, single-writer factory job."""

import argparse
import html
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "labeler" / "bin"))
import human_review as review
import reconciliation
from github import GitHubClient, GitHubError

HERE = Path(__file__).resolve().parent
REPOSITORY = "ai-openshell/openshell"


def summarize(request):
    """Keep the summarizer isolated from GitHub and Pub/Sub credentials."""
    prompt = (HERE / "skills/summarize-review/SKILL.md").read_text()
    env = {k: os.environ[k] for k in ("PATH", "ANTHROPIC_API_KEY") if k in os.environ}
    with tempfile.TemporaryDirectory() as home:
        result = subprocess.run(
            [
                "claude",
                "-p",
                "--tools",
                "",
                "--strict-mcp-config",
                "--mcp-config",
                '{"mcpServers":{}}',
                "--no-session-persistence",
                "--disable-slash-commands",
                "--setting-sources",
                "",
                "--max-budget-usd",
                "0.25",
                "--model",
                "claude-sonnet-4-5-20250929",
                "--system-prompt",
                prompt,
            ],
            input=json.dumps(request),
            cwd=home,
            env=env | {"HOME": home},
            timeout=60,
            check=True,
            capture_output=True,
            text=True,
        )
    text = " ".join(result.stdout.split())
    if not text:
        raise ValueError("Empty escalation summary")
    return text[:800]


def checked_request(snapshot, report):
    request = report["request_human_review"]
    if (
        not isinstance(request, dict)
        or set(request) != {"reason", "recommendation", "evidence"}
        or not isinstance(request["evidence"], list)
        or not 1 <= len(request["evidence"]) <= 16
        or not all(
            isinstance(s, str) and s.strip() and len(s) <= 1000
            for s in (
                request["reason"],
                request["recommendation"],
                *request["evidence"],
            )
        )
    ):
        raise ValueError("Invalid review details")
    for ref in request["evidence"]:
        if ref not in snapshot["evidence_index"]:
            raise ValueError("Review evidence is unavailable")
    return request


def comment(api, path, record, text):
    # JSON in the marker cannot terminate an HTML comment or create a mention.
    raw = (
        json.dumps(record, sort_keys=True, ensure_ascii=True)
        .replace("-", "\\u002d")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("@", "\\u0040")
    )
    body = (
        f"**Human review requested**\n\n<pre>{html.escape(text).replace('@', '&#64;')}</pre>\n\n"
        f"<details><summary>Deimo review {record['id']}</summary>\n\n"
        f"Record a decision with <code>/deimo accept {record['id']}</code> or "
        f"<code>/deimo decline {record['id']}</code>.\n\n"
        f"{review.MARKER}{raw} -->\n</details>"
    )
    result = api(path + "/comments", method="POST", data={"body": body})
    if (
        result["user"]["login"].lower() != review.ACTOR
        or result["user"]["type"] != "Bot"
    ):
        raise ValueError("Expected the dedicated Deimo installation")


def track(db, number, key):
    """Commit discovery before any remote write or fallible summarization."""
    with db:
        db.execute(
            "INSERT OR IGNORE INTO reviews (id, number, stage) VALUES (?, ?, 'pending')",
            (key, number),
        )


def initialize(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, number INTEGER, summary TEXT, sent TEXT, stage TEXT)"
    )


def signal(api, snapshot, path, report, db):
    """Retry missing writes by reading the existing record and label history first."""
    records = review.records(snapshot)
    current = review.current_request(snapshot, records)
    key = report.get("review_id", report.get("pending_review"))
    if current:
        if current["id"] != key:
            raise ValueError("Stale review assignment")
        track(db, snapshot["number"], key)
        if review.ATTENTION in snapshot["existing_labels"] or review.decision(
            snapshot, current
        ):
            return
        if any(r["id"] == key and r["kind"] == "follow_up" for r in records):
            return
        # A lost response after the first post is different from intentional removal.
        events = api(path + "/events?per_page=100", pages=True)
        if any(
            e["event"] == "unlabeled"
            and e.get("label", {}).get("name") == review.ATTENTION
            and e["created_at"] >= current["created"]
            for e in events
        ):
            comment(
                api,
                path,
                {"kind": "follow_up", "id": key, "item": snapshot["item_id"]},
                "The attention label was removed, but the concern remains unresolved. Classification is paused.",
            )
            return
    else:
        if (
            report.get("status") != "review_requested"
            or report.get("review_id") != key
            or review.pending(snapshot)
        ):
            raise ValueError("Stale or unverified review request")
        if sorted(report["preserve"]) != sorted(snapshot["existing_labels"]):
            raise ValueError("Labels changed since review")
        request = checked_request(snapshot, report)
        if key != review.fingerprint(snapshot, request):
            raise ValueError("Stale review assignment")
        track(db, snapshot["number"], key)
        record = {
            "kind": "request",
            "id": key,
            "item": snapshot["item_id"],
            "request": request,
        }
        comment(
            api,
            path,
            record,
            request["reason"]
            + "\nEvidence: "
            + ", ".join(request["evidence"])
            + "\nRecommendation: "
            + request["recommendation"],
        )
    api(path + "/labels", method="POST", data={"labels": [review.ATTENTION]})


def process(api, repo, number, *, report=None, db=None):
    path = f"repos/{repo}/issues/{number}"
    with (
        reconciliation._item_lock(repo, number),
        reconciliation._fresh({"repository": repo, "number": number}, api) as snapshot,
    ):
        if report is not None:
            if (
                report.get("repository") != repo
                or report.get("number") != number
                or report.get("status") not in {"held", "review_requested"}
                or not snapshot["eligibility"]["accepted"]
                or snapshot["eligibility"]["lifecycle"] != "eligible"
            ):
                raise ValueError("Not an eligible review assignment")
            if report["status"] == "held" and not report.get("pending_review"):
                raise ValueError("Missing prior review")
            if db is not None:
                if review.ATTENTION not in snapshot["taxonomy"]["definitions"]:
                    raise ValueError(
                        "Provision attention:triage before enabling escalation"
                    )
                initialize(db)
                signal(api, snapshot, path, report, db)
        return snapshot


def envelope(snapshot, key, stage, summary, now):
    repo = snapshot["repository"].split("/")[1]
    return {
        "schemaVersion": 1,
        "orderingKey": f"review:{key}",
        "id": f"review:{key}:{stage}",
        "sentAt": now.isoformat(),
        "issueHumanReview": {
            "issue": {"repo": repo, "number": snapshot["number"]},
            "reviewId": key,
            "stage": stage,
            "summary": summary,
            "pullRequest": snapshot["kind"] == "pull_request",
        },
    }


def reconcile(api, repo, db, publish, *, infer=summarize, now=None, delay=86400):
    now = now or datetime.now(UTC)
    initialize(db)
    items = api(
        f"repos/{repo}/issues?state=all&labels=attention%3Atriage&per_page=100",
        pages=True,
    )
    numbers = {item["number"] for item in items}
    numbers.update(
        row[0]
        for row in db.execute("SELECT number FROM reviews WHERE stage != 'resolved'")
    )
    errors = []
    for number in sorted(numbers):
        try:
            deliver(api, repo, number, db, publish, infer, now, delay)
        except (ValueError, GitHubError, OSError, subprocess.SubprocessError) as exc:
            errors.append((number, type(exc).__name__))
    if errors:
        # Do not print command lines containing the event or provider responses.
        raise RuntimeError(f"Review delivery failed for {errors}")


def deliver(api, repo, number, db, publish, infer, now, delay):
    snap = process(api, repo, number)
    history = review.records(snap)
    current = review.current_request(snap, history)
    if snap["item_material"]["state"] != "open" or not review.pending(snap):
        current = None
    if current:
        track(db, number, current["id"])
    for identity, summary, sent, stage in db.execute(
        "SELECT id,summary,sent,stage FROM reviews WHERE number=? AND stage!='resolved'",
        (number,),
    ).fetchall():
        if not current or identity != current["id"]:
            if stage == "pending":
                # A request resolved before first delivery needs no card. Keep
                # the row if its GitHub write is still in flight or uncertain.
                if any(r["kind"] == "request" and r["id"] == identity for r in history):
                    with db:
                        db.execute(
                            "DELETE FROM reviews WHERE id=? AND stage='pending'",
                            (identity,),
                        )
                continue
            event = "resolved"
        elif stage in {"pending", "new"}:
            if stage == "pending":
                summary = infer(current["request"])
                with db:
                    db.execute(
                        "UPDATE reviews SET summary=?, stage='new' WHERE id=?",
                        (summary, identity),
                    )
            event = "requested"
        elif (
            stage == "requested"
            and (now - datetime.fromisoformat(sent)).total_seconds() >= delay
        ):
            event = "reminder"
        else:
            continue
        publish(envelope(snap, identity, event, summary, now))
        with db:
            db.execute(
                "UPDATE reviews SET stage=?, sent=? WHERE id=?",
                (event, now.isoformat(), identity),
            )


def read_report(text, *, require_marker=False):
    """An early hold is printed by the runner without creating applied.json."""
    lines = text.rstrip().splitlines()
    marker = "OPENSHELL_AGENT_RESULT "
    if len(lines) >= 2 and lines[-1].startswith(marker):
        outcome = json.loads(lines[-1].removeprefix(marker))
        report = json.loads(lines[-2])
        if outcome.get("status") != "blocked" or outcome.get("reason") != report.get(
            "status"
        ):
            raise ValueError("Runner outcome does not match a blocked review")
        return report
    if require_marker:
        raise ValueError("Missing terminal labeler result")
    return json.loads(text)


def assigned_item(assignment, report):
    """The trusted host supplies the assignment separately from sandbox output."""
    args = json.loads(assignment)
    if (
        not isinstance(args, list)
        or not args
        or not all(isinstance(a, str) for a in args)
    ):
        raise ValueError("Invalid labeler assignment")
    if "--apply" not in args or "--dry-run" in args:
        return None
    if not re.fullmatch(r"[1-9][0-9]*", args[0]):
        raise ValueError("Review delivery needs a canonical item number")
    if report.get("status") == "review_requested" or (
        report.get("status") == "held"
        and review.ID.fullmatch(str(report.get("pending_review")))
    ):
        return int(args[0])
    return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=REPOSITORY, choices=[REPOSITORY])
    parser.add_argument("--apply", action="store_true")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--report", type=Path)
    mode.add_argument("--reconcile", type=Path, metavar="DATABASE")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--item", type=int)
    source.add_argument("--assignment", help="Original factory assignment JSON")
    parser.add_argument("--database", type=Path)
    parser.add_argument("--topic")
    parser.add_argument("--delay-seconds", type=int, default=86400)
    args = parser.parse_args(argv)
    api = GitHubClient()
    if args.report:
        report = read_report(
            args.report.read_text(), require_marker=args.assignment is not None
        )
        if args.assignment is not None:
            args.item = assigned_item(args.assignment, report)
            if args.item is None:
                return
        if not args.item or args.item < 1:
            parser.error("Provide the assigned --item")
        if not args.apply:
            process(api, args.repo, args.item, report=report)
            return
        if not os.environ.get("GH_TOKEN") or not args.database:
            parser.error("Set the Deimo installation token and provide --database")
        with closing(sqlite3.connect(args.database)) as db:
            process(api, args.repo, args.item, report=report, db=db)
    elif args.apply:
        if not args.topic or args.topic.startswith("-") or args.delay_seconds < 1:
            parser.error("Provide a Pub/Sub topic and a positive reminder interval")

        def send(event):
            subprocess.run(
                [
                    "gcloud",
                    "pubsub",
                    "topics",
                    "publish",
                    args.topic,
                    "--ordering-key=" + event["orderingKey"],
                    "--message=" + json.dumps(event),
                ],
                capture_output=True,
                check=True,
                timeout=45,
            )

        with closing(sqlite3.connect(args.reconcile)) as db:
            reconcile(api, args.repo, db, send, delay=args.delay_seconds)
    else:
        print("Preview only. No writes, inference or notifications.")


if __name__ == "__main__":
    main()
