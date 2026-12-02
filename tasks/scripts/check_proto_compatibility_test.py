# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_proto_compatibility as compat


def _with_tags(monkeypatch: pytest.MonkeyPatch, tags: list[str]) -> None:
    monkeypatch.setattr(compat, "git", lambda *_args: "\n".join(tags))


@pytest.mark.parametrize(
    ("tags", "kind", "baseline"),
    [
        (["v0.1.0", "v0.1.1"], compat.NONE, ""),
        # A pre-release already promoted to stable no longer defines a train.
        (["v0.1.0", "v0.1.1-pre.1", "v0.1.1"], compat.NONE, ""),
        (["v0.1.0", "v0.1.1-pre.1"], compat.PATCH, "v0.1.0"),
        (["v0.1.0", "v0.2.0-pre.3"], compat.MINOR, "v0.1.0"),
        (["v0.9.4", "v1.0.0-pre.1"], compat.MAJOR, "v0.9.4"),
        (["v1.0.2", "v1.1.0-pre.1"], compat.MINOR, "v1.0.2"),
    ],
)
def test_branch_train_classification(
    monkeypatch: pytest.MonkeyPatch, tags: list[str], kind: str, baseline: str
) -> None:
    _with_tags(monkeypatch, tags)

    policy = compat.train_policy("HEAD", None)

    assert policy.kind == kind
    assert policy.baseline == baseline


@pytest.mark.parametrize(
    ("release", "kind"),
    [
        ("v0.1.1", compat.PATCH),
        ("v0.1.1-pre.2", compat.PATCH),
        ("v0.2.0", compat.MINOR),
        ("v0.2.0-pre.1", compat.MINOR),
    ],
)
def test_tag_qualification_classification(
    monkeypatch: pytest.MonkeyPatch, release: str, kind: str
) -> None:
    _with_tags(monkeypatch, ["v0.1.0", release])

    policy = compat.train_policy(release, release)

    assert policy.kind == kind
    assert policy.baseline == "v0.1.0"
    assert kind in policy.description


@pytest.mark.parametrize(
    ("kind", "major", "additions", "breaks"),
    [
        (compat.NONE, 0, True, False),
        (compat.PATCH, 0, False, False),
        (compat.MINOR, 0, True, True),
        # Within 1.x and later majors, minor trains are additive-only.
        (compat.MINOR, 1, True, False),
        (compat.MAJOR, 1, True, True),
        (compat.PATCH, 1, False, False),
    ],
)
def test_policy_permissions(
    kind: str, major: int, additions: bool, breaks: bool
) -> None:
    policy = compat.TrainPolicy("v0.1.0", kind, kind, major)

    assert policy.allows_additions is additions
    assert policy.allows_breaks is breaks


def test_tag_must_be_newer_than_stable(monkeypatch: pytest.MonkeyPatch) -> None:
    _with_tags(monkeypatch, ["v0.2.0", "v0.1.9"])

    with pytest.raises(ValueError, match="must be newer"):
        compat.train_policy("v0.1.9", "v0.1.9")


def _image(*, field_numbers=(1,), values=(0, 1), methods=("Get",)) -> dict:
    return {
        "file": [
            {
                "name": "demo.proto",
                "package": "demo.v1",
                "messageType": [
                    {
                        "name": "Outer",
                        "field": [
                            {"name": f"f{number}", "number": number}
                            for number in field_numbers
                        ],
                        "nestedType": [{"name": "Inner"}],
                    }
                ],
                "enumType": [
                    {
                        "name": "Mode",
                        "value": [
                            # protojson omits a zero number.
                            {"name": f"MODE_{value}"}
                            | ({"number": value} if value else {})
                            for value in values
                        ],
                    }
                ],
                "service": [
                    {"name": "Demo", "method": [{"name": name} for name in methods]}
                ],
            }
        ]
    }


def test_definitions_cover_wire_relevant_declarations() -> None:
    assert compat.definitions(_image()) == {
        "message demo.v1.Outer",
        "message demo.v1.Outer.Inner",
        "field demo.v1.Outer#1",
        "enum demo.v1.Mode",
        "enum value demo.v1.Mode=0",
        "enum value demo.v1.Mode=1",
        "service demo.v1.Demo",
        "rpc demo.v1.Demo/Get",
    }


def test_added_definitions_report_only_additions() -> None:
    before = _image()
    after = _image(field_numbers=(1, 2), values=(0, 1, 2), methods=("Get", "Watch"))

    assert compat.added_definitions(before, after) == [
        "enum value demo.v1.Mode=2",
        "field demo.v1.Outer#2",
        "rpc demo.v1.Demo/Watch",
    ]
    # Removals are breaking changes, which `buf breaking` reports.
    assert compat.added_definitions(after, before) == []


def test_renames_are_not_additions() -> None:
    before = _image()
    after = _image()
    after["file"][0]["messageType"][0]["field"][0]["name"] = "renamed"

    assert compat.added_definitions(before, after) == []


PROTO = """syntax = "proto3";
package demo.v1;
message Request {
  string name = 1;
%s}
"""


def _commit(repo: Path, extra_field: str) -> str:
    (repo / "proto" / "demo.proto").write_text(PROTO % extra_field)
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(
        ["git", "commit", "-q", "--no-verify", "-m", "snapshot"], cwd=repo, check=True
    )
    return subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.mark.skipif(shutil.which("buf") is None, reason="buf is not installed")
@pytest.mark.parametrize(
    ("kind", "expected"), [(compat.PATCH, 1), (compat.MINOR, 0), (compat.NONE, 0)]
)
def test_additive_change_fails_only_on_patch_trains(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
    expected: int,
) -> None:
    repo = tmp_path / "repo"
    (repo / "proto").mkdir(parents=True)
    (repo / "buf.yaml").write_text(
        "version: v2\nmodules:\n  - path: proto\nbreaking:\n  use:\n    - FILE\n"
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    for key, value in (("user.name", "test"), ("user.email", "test@example.com")):
        subprocess.run(["git", "config", key, value], cwd=repo, check=True)
    before = _commit(repo, "")
    after = _commit(repo, "  string note = 2;\n")
    monkeypatch.chdir(repo)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    result = compat.compare(after, before, compat.TrainPolicy("v0.1.0", kind, kind))

    assert result == expected
    output = capsys.readouterr().out
    assert ("added field demo.v1.Request#2" in output) is (kind == compat.PATCH)


@pytest.mark.skipif(shutil.which("buf") is None, reason="buf is not installed")
@pytest.mark.parametrize(
    ("kind", "major", "expected"),
    [(compat.MINOR, 0, 0), (compat.MINOR, 1, 100), (compat.MAJOR, 1, 0)],
)
def test_breaking_change_fails_on_a_1x_minor_train(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    major: int,
    expected: int,
) -> None:
    repo = tmp_path / "repo"
    (repo / "proto").mkdir(parents=True)
    (repo / "buf.yaml").write_text(
        "version: v2\nmodules:\n  - path: proto\nbreaking:\n  use:\n    - FILE\n"
    )
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    for key, value in (("user.name", "test"), ("user.email", "test@example.com")):
        subprocess.run(["git", "config", key, value], cwd=repo, check=True)
    before = _commit(repo, "  string note = 2;\n")
    # Removing a field is a breaking change.
    after = _commit(repo, "")
    monkeypatch.chdir(repo)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    policy = compat.TrainPolicy(f"v{major}.0.0", kind, kind, major)

    assert compat.compare(after, before, policy) == expected
