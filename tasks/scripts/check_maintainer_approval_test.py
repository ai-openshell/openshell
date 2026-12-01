# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for tasks/scripts/check_maintainer_approval.py.

Run via `mise run test:maintainer-approval`, which provides pytest through
`uv run --with pytest`. pytest puts this file's directory on sys.path, so the
sibling script imports directly.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import check_maintainer_approval as gate
import pytest
import yaml

TABLE = """# Maintainers

| Name | GitHub ID | Company/Organization |
| --- | --- | --- |
| Derek Carr | [@derekwaynecarr](https://github.com/derekwaynecarr) | Red Hat |
| Evan Lezar | [@elezar](https://github.com/elezar) | NVIDIA |
| Piotr Mlocek | [@pimlock](https://github.com/pimlock) | NVIDIA |
"""
HEAD_SHA = "a" * 40


def review(login: str, state: str) -> dict:
    return {"user": {"login": login}, "state": state}


def run(tmp_path, table: str, reviews: list[dict]) -> int:
    maintainers = tmp_path / "MAINTAINERS.md"
    maintainers.write_text(table, encoding="utf-8")
    reviews_file = tmp_path / "reviews.json"
    reviews_file.write_text(json.dumps(reviews), encoding="utf-8")
    return gate.main(
        ["--maintainers", str(maintainers), "--reviews", str(reviews_file)]
    )


def test_parse_maintainers_extracts_linked_logins() -> None:
    assert gate.parse_maintainers(TABLE) == {"derekwaynecarr", "elezar", "pimlock"}


def test_parse_maintainers_ignores_unlinked_mentions() -> None:
    # A prose mention must not silently grant approval rights.
    prose = TABLE + "\nThanks to [@drive-by](mailto:nobody@example.com) too.\n"
    assert "drive-by" not in gate.parse_maintainers(prose)


def test_comment_after_approval_does_not_revoke_it() -> None:
    reviews = [review("elezar", "APPROVED"), review("elezar", "COMMENTED")]
    assert gate.parse_reviews_to_approvers(reviews) == {"elezar"}


def test_dismissed_review_revokes_approval() -> None:
    reviews = [review("elezar", "APPROVED"), review("elezar", "DISMISSED")]
    assert gate.parse_reviews_to_approvers(reviews) == set()


def test_changes_requested_after_approval_revokes_it() -> None:
    reviews = [review("elezar", "APPROVED"), review("elezar", "CHANGES_REQUESTED")]
    assert gate.parse_reviews_to_approvers(reviews) == set()


def test_out_of_order_reviews_still_respect_the_latest_position() -> None:
    # Ordering comes from the review id, not the order the caller happened
    # to assemble the pages in.
    reviews = [
        {"id": 2, "user": {"login": "elezar"}, "state": "DISMISSED"},
        {"id": 1, "user": {"login": "elezar"}, "state": "APPROVED"},
    ]
    assert gate.parse_reviews_to_approvers(reviews) == set()


def test_exits_zero_when_a_maintainer_approved(tmp_path) -> None:
    assert run(tmp_path, TABLE, [review("pimlock", "APPROVED")]) == 0


def test_matches_logins_case_insensitively(tmp_path) -> None:
    assert run(tmp_path, TABLE, [review("PiMlOcK", "APPROVED")]) == 0


def test_exits_nonzero_with_no_reviews(tmp_path) -> None:
    # The exit code is the check result, so this is the gate's actual contract.
    assert run(tmp_path, TABLE, []) != 0


def test_exits_nonzero_on_non_maintainer_approval(tmp_path) -> None:
    assert run(tmp_path, TABLE, [review("outsider", "APPROVED")]) != 0


def test_fails_closed_on_unparseable_list(tmp_path) -> None:
    assert run(tmp_path, "# Maintainers\n", [review("pimlock", "APPROVED")]) != 0


def gator_review(
    state="APPROVED", review_id=1, commit_id=HEAD_SHA, bot_id=gate.GATOR_BOT_ID
):
    return {
        "id": review_id,
        "user": {"login": "gator-review-bot[bot]", "id": bot_id},
        "state": state,
        "commit_id": commit_id,
    }


@pytest.fixture
def pr_metadata(monkeypatch):
    monkeypatch.setenv("OPENSHELL_PR_HEAD_SHA", HEAD_SHA)
    monkeypatch.setenv("OPENSHELL_PR_AUTHOR", "PiMlOcK")


@pytest.mark.usefixtures("pr_metadata")
def test_current_head_app_approval_counts_for_maintainer_author(tmp_path) -> None:
    assert run(tmp_path, TABLE, [gator_review()]) == 0


@pytest.mark.usefixtures("pr_metadata")
def test_app_approval_does_not_count_for_contributor(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("OPENSHELL_PR_AUTHOR", "outsider")
    assert run(tmp_path, TABLE, [gator_review()]) != 0
    assert run(tmp_path, TABLE, [gator_review(), review("pimlock", "APPROVED")]) == 0


@pytest.mark.parametrize("missing", ["OPENSHELL_PR_AUTHOR", "OPENSHELL_PR_HEAD_SHA"])
@pytest.mark.usefixtures("pr_metadata")
def test_workflow_without_pr_metadata_keeps_human_approval(
    tmp_path, monkeypatch, missing
) -> None:
    monkeypatch.delenv(missing)
    assert run(tmp_path, TABLE, [gator_review()]) != 0
    assert run(tmp_path, TABLE, [review("pimlock", "APPROVED")]) == 0


@pytest.mark.parametrize(
    "commit_id,bot_id",
    [("b" * 40, gate.GATOR_BOT_ID), (None, gate.GATOR_BOT_ID), (HEAD_SHA, 123)],
)
@pytest.mark.usefixtures("pr_metadata")
def test_app_approval_requires_current_head_and_verified_identity(
    tmp_path, commit_id, bot_id
) -> None:
    assert run(tmp_path, TABLE, [gator_review(commit_id=commit_id, bot_id=bot_id)]) != 0


@pytest.mark.parametrize("state", ["DISMISSED", "CHANGES_REQUESTED"])
@pytest.mark.usefixtures("pr_metadata")
def test_later_decisive_app_review_supersedes_approval(tmp_path, state) -> None:
    reviews = [gator_review(state, review_id=2), gator_review()]
    assert run(tmp_path, TABLE, reviews) != 0


@pytest.mark.usefixtures("pr_metadata")
def test_app_comment_does_not_revoke_approval(tmp_path) -> None:
    reviews = [gator_review(), gator_review("COMMENTED", review_id=2)]
    assert run(tmp_path, TABLE, reviews) == 0


@pytest.mark.parametrize("event_head", [HEAD_SHA, "b" * 40])
def test_workflow_checks_the_live_pr_and_event_head(tmp_path, event_head) -> None:
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load(
        (root / ".github/workflows/maintainer-approval.yml").read_text()
    )
    step = workflow["jobs"]["maintainer-approval"]["steps"][-1]
    (tmp_path / "MAINTAINERS.md").write_text(TABLE)
    (tmp_path / "reviews-api.json").write_text(json.dumps([[gator_review()]]))
    (tmp_path / "pr.json").write_text(
        json.dumps({"user": {"login": "pimlock"}, "head": {"sha": HEAD_SHA}})
    )
    (tmp_path / "tasks").symlink_to(root / "tasks", target_is_directory=True)
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        '  "api --paginate --slurp repos/ai-openshell/openshell/pulls/42/reviews") cat reviews-api.json ;;\n'
        '  "api repos/ai-openshell/openshell/pulls/42") cat pr.json ;;\n'
        "  *) exit 1 ;;\n"
        "esac\n"
    )
    gh.chmod(0o755)
    result = subprocess.run(
        ["bash", "-c", step["run"]],
        cwd=tmp_path,
        env=os.environ
        | {
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "GH_REPO": "ai-openshell/openshell",
            "PR_NUMBER": "42",
            "EVENT_HEAD_SHA": event_head,
        },
        capture_output=True,
        text=True,
    )
    if event_head == HEAD_SHA:
        assert result.returncode == 0, result.stderr
        assert "Approved by Gator" in result.stdout
    else:
        assert result.returncode != 0
        assert "PR head changed" in result.stdout
