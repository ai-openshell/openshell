# SPDX-License-Identifier: Apache-2.0

import pytest
import refresh_maintainer_approval as refresh


@pytest.mark.parametrize(
    ("force", "runs", "expected"),
    [
        (False, ["old"], False),
        (True, [], False),
        (True, ["old"], True),
        (True, ["old", "new"], False),
        (True, ["new"], False),
    ],
)
def test_force_push_refresh(monkeypatch, force, runs, expected):
    event = {
        "before": "old",
        "after": "new",
        "repository": {"full_name": "test/repo"},
        "pull_request": {
            "number": 3,
            "created_at": "2026-12-01",
            "head": {"ref": "branch", "repo": {"id": 1}},
        },
    }

    def api(path, *_args):
        if path == "graphql":
            nodes = (
                [{"beforeCommit": {"oid": "old"}, "afterCommit": {"oid": "new"}}]
                if force
                else []
            )
            return {
                "data": {
                    "repository": {
                        "pullRequest": {
                            "headRefOid": "new",
                            "timelineItems": {"nodes": nodes},
                        }
                    }
                }
            }
        assert force and path.endswith("maintainer-approval.yml/runs")
        return [
            {
                "workflow_runs": [
                    {
                        "head_repository": {"id": 1},
                        "pull_requests": [{"number": 3}],
                        "head_sha": sha,
                    }
                    for sha in runs
                ]
            }
        ]

    monkeypatch.setattr(refresh, "api", api)
    assert refresh.needs_refresh(event) is expected
