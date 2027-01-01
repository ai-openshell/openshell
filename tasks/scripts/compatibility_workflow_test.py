# SPDX-License-Identifier: Apache-2.0

"""Guard the branch compatibility review's fork and checkout boundaries."""

import subprocess
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def test_fork_review_only_reports_the_skip(tmp_path: Path) -> None:
    jobs = yaml.safe_load((WORKFLOWS / "branch-checks.yml").read_text())["jobs"]
    notice = jobs["compatibility-review-skipped"]
    assert " ".join(notice["if"].split()) == (
        "github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name != github.repository"
    )
    assert notice["permissions"] == {}
    assert "secrets" not in notice
    (step,) = notice["steps"]
    summary = tmp_path / "summary"
    result = subprocess.run(
        ["bash", "-euc", step["run"]],
        env={"GITHUB_STEP_SUMMARY": str(summary)},
        capture_output=True,
        text=True,
        check=True,
    )
    reason = summary.read_text().strip()
    assert f"::notice::{reason}" in result.stdout
    assert all(word in reason.lower() for word in ("skipped", "fork", "secrets"))


def test_branch_review_and_comments_exclude_forks() -> None:
    jobs = yaml.safe_load((WORKFLOWS / "branch-checks.yml").read_text())["jobs"]
    same_repo = "github.event.pull_request.head.repo.full_name == github.repository"
    review = jobs["compatibility-review"]
    assert review["uses"] == "./.github/workflows/codex-compatibility.yml"
    assert " ".join(review["if"].split()) == (
        "github.event_name == 'merge_group' || github.event_name == 'workflow_dispatch' || "
        f"(github.event_name == 'pull_request' && {same_repo})"
    )
    comment = jobs["compatibility-comment"]
    assert comment["needs"] == "compatibility-review"
    assert " ".join(comment["if"].split()) == (
        "${{ !cancelled() && github.event_name == 'pull_request' "
        f"&& {same_repo} "
        "&& needs.compatibility-review.outputs.has_findings == 'true' "
        "&& needs.compatibility-review.outputs.report_artifact != '' }}"
    )


def test_review_checks_out_base_tooling() -> None:
    jobs = yaml.safe_load((WORKFLOWS / "codex-compatibility.yml").read_text())["jobs"]
    checkout = jobs["review"]["steps"][0]
    assert " ".join(checkout["with"]["ref"].split()) == (
        "${{ github.event.merge_group.base_sha || github.event.pull_request.base.sha || github.workflow_sha }}"
    )
    assert checkout["with"]["persist-credentials"] is False
