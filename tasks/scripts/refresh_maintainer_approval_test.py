# SPDX-License-Identifier: Apache-2.0

from refresh_maintainer_approval import refresh_action


def test_refresh_only_an_approved_head():
    assert refresh_action(False, None) == "wait"
    assert refresh_action(True, None) == "review"
    assert (
        refresh_action(True, {"status": "completed", "conclusion": "failure"})
        == "rerun"
    )
    assert refresh_action(True, {"status": "in_progress"}) == "wait"
    assert (
        refresh_action(True, {"status": "completed", "conclusion": "success"}) == "wait"
    )


def test_selects_this_pr_from_runs_sharing_a_head(tmp_path, monkeypatch):
    import refresh_maintainer_approval as refresh

    head = "a" * 40
    for key, value in {
        "HEAD_SHA": head,
        "PR_NUMBER": "12",
        "GITHUB_REPOSITORY": "example/repo",
        "GITHUB_OUTPUT": str(tmp_path / "output"),
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "MAINTAINERS.md").write_text(
        "| A | [@purp](https://github.com/purp) | X |\n"
    )
    reviews = [{"user": {"login": "purp", "id": 1}, "state": "APPROVED"}]
    runs = [
        {
            "id": number,
            "run_number": number,
            "pull_requests": [],
            "display_title": f"Maintainer Approval for PR #{number}",
            "status": "completed",
            "conclusion": "failure",
        }
        for number in (12, 13)
    ]

    def api(path, *_args):
        if path.endswith("/pulls/12"):
            return {"state": "open", "head": {"sha": head}}
        if path.endswith("/reviews"):
            return [reviews]
        assert f"event=pull_request_review&head_sha={head}" in path
        return [{"workflow_runs": runs}]

    monkeypatch.setattr(refresh, "api", api)
    refresh.main()
    assert (tmp_path / "output").read_text() == "action=rerun\nrun_id=12\n"
    runs.pop(0)
    (tmp_path / "output").write_text("")
    refresh.main()
    assert (tmp_path / "output").read_text() == "action=review\n"
    reviews.append({"id": 2, "user": reviews[0]["user"], "state": "DISMISSED"})
    (tmp_path / "output").write_text("")
    refresh.main()
    assert (tmp_path / "output").read_text() == ""
