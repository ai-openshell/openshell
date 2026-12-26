# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lock_packages

DOCKER = (
    "https://download.docker.com/linux/ubuntu/dists/noble/pool/stable/amd64/"
    "docker-ce_29.10.1-1%7eubuntu.24.04%7enoble_amd64.deb"
)
PIGZ = (
    "https://snapshot.ubuntu.com/ubuntu/20260826T000000Z/"
    "pool/universe/p/pigz/pigz_2.8-1_amd64.deb"
)


def test_parse_apt_uris() -> None:
    digest = "ab" * 32
    output = f"'{DOCKER}' docker-ce_5%3a29.10.1-1_amd64.deb 123 SHA256:{digest}\n"
    assert lock_packages.parse_apt_uris(output) == [
        {
            "name": "docker-ce_29.10.1-1~ubuntu.24.04~noble_amd64.deb",
            "url": DOCKER,
            "sha256": digest,
        }
    ]


def test_parse_apt_uris_rejects_other_digests() -> None:
    with pytest.raises(SystemExit, match="unexpected"):
        lock_packages.parse_apt_uris(f"'{PIGZ}' pigz_2.8-1_amd64.deb 1 MD5Sum:00")


def test_packages_outside_the_snapshot_need_exact_versions() -> None:
    packages = [
        {"name": "docker-ce_29.10.1-1_amd64.deb", "url": DOCKER},
        {"name": "pigz_2.8-1_amd64.deb", "url": PIGZ},
    ]
    lock_packages.check_exact_versions(packages, ["docker-ce=5:29.10.1-1", "pigz"])
    for request in ("docker-ce", "docker-ce=5:29*"):
        with pytest.raises(SystemExit, match="exact version of docker-ce"):
            lock_packages.check_exact_versions(packages, [request, "pigz"])


def test_koji_url_uses_the_source_package() -> None:
    assert lock_packages.koji_url(
        "git-core-2.53.0-1.fc44.aarch64.rpm", "git-2.53.0-1.fc44.src.rpm"
    ) == (
        "https://kojipkgs.fedoraproject.org/packages/git/2.53.0/1.fc44/"
        "aarch64/git-core-2.53.0-1.fc44.aarch64.rpm"
    )
    assert "/perl-Git/2.0/1/noarch/" in lock_packages.koji_url(
        "perl-Git-2.0-1.noarch.rpm", "perl-Git-2.0-1.src.rpm"
    )


def test_failed_layer_leaves_the_lock_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def lock_layer(name: str, _layer: dict) -> dict:
        if name == "second":
            sys.exit("cannot resolve")
        return {}

    requests, lock = tmp_path / "requests.json", tmp_path / "lock.json"
    requests.write_text(json.dumps({"first": {}, "second": {}}))
    lock.write_text("before")
    monkeypatch.setattr(lock_packages, "lock_layer", lock_layer)
    monkeypatch.setattr(sys, "argv", ["lock_packages.py", str(requests), str(lock)])
    with pytest.raises(SystemExit, match="cannot resolve"):
        lock_packages.main()
    assert lock.read_text() == "before"
