# SPDX-License-Identifier: Apache-2.0
"""Exercise the escalation job with the same GitHub fixtures as the labeler."""

import importlib.util
import json
import os
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

import human_review as review
import reconciliation
from evidence_test import REPO
from reconciliation_test import LiveAPI

spec = importlib.util.spec_from_file_location(
    "escalation", Path(__file__).resolve().parents[2] / "escalation/run.py"
)
assert spec is not None and spec.loader is not None
job = importlib.util.module_from_spec(spec)
spec.loader.exec_module(job)


class ReviewAPI(LiveAPI):
    def __init__(self, pull=False):
        super().__init__()
        self.definitions.append({"name": review.ATTENTION, "node_id": "ATT", "id": 555})
        if pull:
            self.item["pull_request"] = {"url": "pull"}
            self.pull["changed_files"] = 0
        self.removed = False

    def add_comment(self, login, body, kind="User"):
        comments = self.collections["comments"]
        comments.append(
            {
                "id": len(comments) + 1,
                "body": body,
                "created_at": "2026-11-01T00:00:00Z",
                "user": {"type": kind, "login": login},
            }
        )
        return comments[-1]

    def __call__(self, path, **kwargs):
        if path.endswith("/comments") and kwargs.get("method") == "POST":
            self.writes.append("comment")
            return self.add_comment(review.ACTOR, kwargs["data"]["body"], "Bot")
        if path.endswith("/labels") and kwargs.get("method") == "POST":
            self.writes.append("label")
            self.labels.extend(kwargs["data"]["labels"])
            return self.labels
        if path.endswith("/events?per_page=100"):
            return (
                [
                    {
                        "event": "unlabeled",
                        "label": {"name": review.ATTENTION},
                        "created_at": "2026-11-02T00:00:00Z",
                    }
                ]
                if self.removed
                else []
            )
        if "/issues?state=all" in path:
            return [self.item] if review.ATTENTION in self.labels else []
        return super().__call__(path, **kwargs)


def request(api):
    snapshot = job.process(api, REPO, 3)
    return {
        "repository": REPO,
        "number": 3,
        "status": "review_requested",
        "preserve": snapshot["existing_labels"],
        "review_id": review.fingerprint(snapshot),
        "request_human_review": {
            "reason": "Conflicting scope <!-- @someone -->",
            "recommendation": "Confirm scope",
            "evidence": ["body"],
        },
    }


def prepare(api):
    with tempfile.TemporaryDirectory() as root:
        return reconciliation.prepare(
            REPO, 3, Path(root), api=api, trusted_actors={"maintainer"}, force=True
        )


class EscalationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)

    def test_read_early_hold_from_runner_output(self):
        report = {"status": "held", "pending_review": "a" * 32}
        raw = json.dumps(report)
        self.assertEqual(job.read_report(raw), report)
        output = raw + '\nOPENSHELL_AGENT_RESULT {"status":"blocked","reason":"held"}\n'
        self.assertEqual(job.read_report(output), report)
        with self.assertRaises(ValueError):
            job.read_report(output.replace('"blocked"', '"complete"'))

    def test_factory_handoff_checks_assignment_preview_and_replay(self):
        api = ReviewAPI()
        report = request(api)
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(job, "REPOSITORY", REPO),
            patch.object(job, "GitHubClient", return_value=api),
            patch.dict(os.environ, GH_TOKEN="fixture"),
        ):
            path = Path(directory) / "output"
            database = Path(directory) / "reviews.sqlite"

            def handoff(item, mode):
                job.main(
                    [
                        "--assignment",
                        json.dumps([item, mode]),
                        "--report",
                        str(path),
                        "--database",
                        str(database),
                        "--apply",
                    ]
                )

            path.write_text(json.dumps(report))
            with self.assertRaisesRegex(ValueError, "Missing terminal"):
                handoff("3", "--apply")
            path.write_text(
                json.dumps(report)
                + '\nOPENSHELL_AGENT_RESULT {"status":"blocked","reason":"review_requested"}\n'
            )
            handoff("3", "--dry-run")
            self.assertFalse(database.exists())
            self.assertEqual(api.writes, [])
            with self.assertRaises(ValueError):
                handoff("03", "--apply")
            handoff("3", "--apply")
            handoff("3", "--apply")
            self.assertEqual(api.writes, ["comment", "label"])
            self.assertTrue(database.exists())
            api.labels.remove(review.ATTENTION)
            api.removed = True
            held = prepare(api)
            path.write_text(
                json.dumps(held)
                + '\nOPENSHELL_AGENT_RESULT {"status":"blocked","reason":"held"}\n'
            )
            handoff("3", "--apply")
            handoff("3", "--apply")
            self.assertEqual(api.writes, ["comment", "label", "comment"])

    def test_resolution_before_delivery_needs_no_card(self):
        api = ReviewAPI()
        report = request(api)
        job.process(api, REPO, 3, report=report, db=self.db)
        api.labels.remove(review.ATTENTION)
        api.add_comment("maintainer", "/deimo accept " + report["review_id"])
        job.reconcile(api, REPO, self.db, self.fail, infer=self.fail)
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM reviews").fetchone(), (0,)
        )

    def test_only_trusted_apply_can_dispatch_a_validated_request(self):
        api = ReviewAPI()
        snapshot = prepare(api)["snapshot"]
        validated = request(api)
        del validated["review_id"]
        with patch.object(
            reconciliation, "_plan", side_effect=lambda *_: dict(validated)
        ):
            self.assertNotIn("review_id", reconciliation.preview(snapshot, {}, api=api))
            for actor in ("other", "maintainer"):
                report = reconciliation.apply(
                    snapshot, {}, api=api, executor=actor, trusted_actors={"maintainer"}
                )
                self.assertEqual("review_id" in report, actor == "maintainer")
        self.assertEqual(api.writes, [])
        job.process(api, REPO, 3, report=report, db=self.db)
        held = reconciliation.apply(
            snapshot, {}, api=api, trusted_actors={"maintainer"}
        )
        self.assertEqual(held["pending_review"], report["review_id"])
        self.assertEqual(api.writes, ["comment", "label"])

    def test_removal_and_timed_reminder_share_one_notification(self):
        api = ReviewAPI()
        report = request(api)
        job.process(api, REPO, 3, report=report, db=self.db)
        db = self.db
        events = []
        now = datetime.now(UTC)

        def sweep(days):
            job.reconcile(
                api,
                REPO,
                db,
                events.append,
                infer=lambda _: "Conflict",
                now=now + timedelta(days=days),
            )

        sweep(0)
        api.labels.remove(review.ATTENTION)
        api.removed = True
        job.process(api, REPO, 3, report=prepare(api), db=self.db)
        sweep(0)
        self.assertEqual(len(events), 1)
        sweep(2)
        self.assertEqual(
            [e["issueHumanReview"]["stage"] for e in events], ["requested", "reminder"]
        )
        api.item["body"] = "Clarified scope"
        self.assertEqual(prepare(api)["status"], "ready")
        sweep(3)
        self.assertEqual(events[-1]["issueHumanReview"]["stage"], "resolved")

    def test_request_and_resolution(self):
        for pull in (False, True):
            with self.subTest(pull=pull):
                api = ReviewAPI(pull)
                report = request(api)
                job.process(api, REPO, 3, report=report)
                self.assertEqual(api.writes, [])
                for _ in range(2):
                    job.process(api, REPO, 3, report=report, db=self.db)
                self.assertEqual(api.writes, ["comment", "label"])
                self.assertNotIn("@someone", api.collections["comments"][0]["body"])
                self.assertEqual(prepare(api)["status"], "held")
                api.labels.remove(review.ATTENTION)
                api.removed = True
                for _ in range(2):
                    held = prepare(api)
                    self.assertEqual(held["pending_review"], report["review_id"])
                    job.process(api, REPO, 3, report=held, db=self.db)
                self.assertEqual(api.writes, ["comment", "label", "comment"])
                self.assertEqual(api.labels, ["state:accepted", "area:old"])
                decision = "/deimo accept " + report["review_id"]
                api.add_comment("reader", decision)
                self.assertEqual(prepare(api)["status"], "held")
                api.add_comment("maintainer", decision)
                api.labels.remove("state:accepted")
                api.labels.append("state:accepted")
                self.assertEqual(prepare(api)["status"], "ready")

    def test_recover_missed_notification_and_replay(self):
        api = ReviewAPI()
        report = request(api)
        job.process(api, REPO, 3, report=report, db=self.db)
        db = self.db
        infer = Mock(return_value="Please confirm scope")
        publish = Mock(side_effect=[TimeoutError(), None, None, None])
        now = datetime.now(UTC)

        def sweep(seconds):
            job.reconcile(
                api,
                REPO,
                db,
                publish,
                infer=infer,
                now=now + timedelta(seconds=seconds),
                delay=60,
            )

        with self.assertRaisesRegex(RuntimeError, "TimeoutError"):
            sweep(0)
        for delta in [1, 2, 60, 61, 62, 3600]:
            sweep(delta)
        api.item["state"] = "closed"
        sweep(3601)
        sweep(3602)
        infer.assert_called_once()
        events = [call.args[0] for call in publish.call_args_list]
        self.assertEqual(events[0]["id"], events[1]["id"])
        self.assertEqual(
            [e["issueHumanReview"]["stage"] for e in events],
            ["requested", "requested", "reminder", "resolved"],
        )

    def test_only_cited_discussion_changes_allow_reassessment(self):
        for pull in (True, False):
            with self.subTest(pull=pull):
                api = ReviewAPI(pull)
                cited = api.add_comment("maintainer", "Scope is disputed")
                report = request(api)
                details = report["request_human_review"]
                details["evidence"] = ["comment:1"]
                report["review_id"] = review.fingerprint(
                    job.process(api, REPO, 3), details
                )
                job.process(api, REPO, 3, report=report, db=self.db)
                api.labels.remove(review.ATTENTION)
                api.add_comment("maintainer", "Thanks for the update!")
                self.assertEqual(prepare(api)["pending_review"], report["review_id"])
                cited["body"] = "The scope has changed"
                self.assertEqual(prepare(api)["status"], "ready")

    def test_revert_does_not_reapply_a_previously_removed_signal(self):
        api = ReviewAPI()
        first = request(api)
        job.process(api, REPO, 3, report=first, db=self.db)
        api.labels.remove(review.ATTENTION)
        original = api.item["body"]
        api.item["body"] = "A different concern"
        job.process(api, REPO, 3, report=request(api), db=self.db)
        api.labels.remove(review.ATTENTION)
        api.removed = True
        api.item["body"] = original
        for _ in range(2):
            held = prepare(api)
            self.assertEqual(held["pending_review"], first["review_id"])
            job.process(api, REPO, 3, report=held, db=self.db)
        self.assertEqual(
            api.writes, ["comment", "label", "comment", "label", "comment"]
        )

    def test_latest_decision_wins_even_if_comments_have_same_timestamp(self):
        api = ReviewAPI()
        report = request(api)
        key = report["review_id"]
        api.add_comment("maintainer", f"/deimo accept {key}")
        job.process(api, REPO, 3, report=report, db=self.db)
        api.labels.remove(review.ATTENTION)
        self.assertEqual(prepare(api)["status"], "held")
        api.add_comment("maintainer", f"/deimo decline {key}")
        self.assertEqual(prepare(api)["status"], "held")
        api.add_comment("maintainer", f"/deimo accept {key}")
        self.assertEqual(prepare(api)["status"], "ready")
        api.add_comment("maintainer", f"/deimo decline {key}")
        self.assertEqual(prepare(api)["status"], "held")

    def test_delivery_after_removal_before_first_sweep_and_failed_inference(self):
        api = ReviewAPI()
        report = request(api)
        events = []
        infer = Mock(side_effect=[TimeoutError(), "Conflict"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reviews.sqlite"
            db = sqlite3.connect(path)
            job.process(api, REPO, 3, report=report, db=db)
            db.close()
            api.labels.remove(review.ATTENTION)
            api.removed = True
            db = sqlite3.connect(path)
            self.addCleanup(db.close)
            start = datetime.now(UTC)

            def sweep(seconds):
                job.reconcile(
                    api,
                    REPO,
                    db,
                    events.append,
                    infer=infer,
                    now=start + timedelta(seconds=seconds),
                    delay=60,
                )

            with self.assertRaisesRegex(RuntimeError, "TimeoutError"):
                sweep(0)
            sweep(1)
            job.process(api, REPO, 3, report=prepare(api), db=db)
            sweep(60)
            self.assertEqual(len(events), 1)
            sweep(61)
            sweep(1000)
            self.assertEqual(
                [e["issueHumanReview"]["stage"] for e in events],
                ["requested", "reminder"],
            )

    def test_forgery_stale_and_partial(self):
        api = ReviewAPI()
        report = request(api)
        job.process(api, REPO, 3, report=report, db=self.db)
        api.labels.remove(review.ATTENTION)
        job.process(api, REPO, 3, report=prepare(api), db=self.db)
        self.assertEqual(api.writes, ["comment", "label", "label"])
        api.labels.remove(review.ATTENTION)
        api.collections["comments"][0]["user"] = {"login": "reader", "type": "User"}
        self.assertEqual(prepare(api)["status"], "ready")
        api.item["body"] = "different"
        with self.assertRaises(ValueError):
            job.process(api, REPO, 3, report=report, db=self.db)
        api.labels.append(review.ATTENTION)
        self.assertEqual(prepare(api)["status"], "held")
