# SPDX-License-Identifier: Apache-2.0

import pytest
import refresh_maintainer_approval as refresh


@pytest.mark.parametrize(
    ("force", "latest", "expected"),
    [
        (False, {"head_sha": "old"}, False),
        (True, {}, False),
        (True, {"head_sha": "old"}, True),
        (True, {"head_sha": "new"}, False),
    ],
)
def test_force_push_refresh(monkeypatch, force, latest, expected):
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

    def api(path, *args):
        if path == "graphql":
            nodes = (
                [{"beforeCommit": {"oid": "old"}, "afterCommit": {"oid": "new"}}]
                if force
                else []
            )
            return {
                "data": {
                    "node": {"headRefOid": "new", "timelineItems": {"nodes": nodes}}
                }
            }
        assert force and path.endswith("maintainer-approval.yml/runs")
        assert "branch=branch" in args and "per_page=1" in args
        return latest

    monkeypatch.setattr(refresh, "api", api)
    assert refresh.needs_refresh(event) is expected
