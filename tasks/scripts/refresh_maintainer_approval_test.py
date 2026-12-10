# SPDX-License-Identifier: Apache-2.0

import pytest
import refresh_maintainer_approval as refresh


@pytest.mark.parametrize(
    ("status", "latest", "expected"),
    [
        ("ahead", {"head_sha": "old"}, False),
        ("diverged", {}, False),
        ("behind", {"head_sha": "old"}, True),
        ("diverged", {"head_sha": "old"}, True),
        ("diverged", {"head_sha": "new"}, False),
    ],
)
def test_force_push_refresh(monkeypatch, status, latest, expected):
    event = {
        "before": "old",
        "after": "new",
        "repository": {"full_name": "test/repo"},
        "pull_request": {
            "number": 3,
            "node_id": "PR_3",
            "created_at": "2026-12-01",
            "head": {"ref": "branch", "repo": {"id": 1}},
        },
    }

    def api(path):
        if path == "repos/test/repo/compare/old...new?per_page=1":
            return {"status": status}
        assert status in {"behind", "diverged"}
        assert path.endswith("maintainer-approval.yml/runs?branch=branch&per_page=1")
        return {"workflow_runs": [latest] if latest else []}

    monkeypatch.setattr(refresh, "api", api)
    assert refresh.needs_refresh(event) is expected
