# SPDX-FileCopyrightText: Copyright (c) 2025-2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check protobuf compatibility under the current, tag-defined release train."""

import argparse
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

from release import _parse_prerelease_tag, _parse_semver_tag


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout.strip()


NONE = "none"
PATCH = "patch"
MINOR = "minor"
MAJOR = "major"


@dataclass(frozen=True)
class TrainPolicy:
    """Protobuf change policy for the active release train.

    - ``none``: no pre-release train is active. Additive changes may merge so a
      ``feat:`` change can start the next minor train; breaking changes are
      forbidden.
    - ``patch``: a patch train or patch tag. ``proto/`` is frozen: neither
      breaking nor additive descriptor changes are allowed.
    - ``minor``: a minor train or tag. Additive changes are allowed. Breaking
      changes are reported as warnings during ``0.x`` and fail within ``1.x``
      and later majors.
    - ``major``: a major train or tag, including ``1.0.0``. Breaking changes
      are reported as warnings.
    """

    baseline: str
    description: str
    kind: str
    major: int = 0

    @property
    def allows_breaks(self) -> bool:
        return self.kind == MAJOR or (self.kind == MINOR and self.major == 0)

    @property
    def allows_additions(self) -> bool:
        return self.kind != PATCH


def train_kind(version: tuple[int, int, int], previous: tuple[int, int, int]) -> str:
    """Classify a release newer than the latest stable release."""
    if version[0] > previous[0]:
        return MAJOR
    return MINOR if version[:2] > previous[:2] else PATCH


def train_policy(ref: str, release: str | None) -> TrainPolicy:
    tags = git("tag", "--merged", ref, "--list", "v*").splitlines()
    stable = sorted(
        (version, tag)
        for tag in tags
        if tag != release and (version := _parse_semver_tag(tag))
    )
    if release is None:
        prereleases = sorted(
            (version, tag) for tag in tags if (version := _parse_prerelease_tag(tag))
        )
        if not prereleases or (stable and prereleases[-1][0][:3] <= stable[-1][0]):
            return TrainPolicy("", NONE, NONE)
        release = prereleases[-1][1]

    if not stable:
        raise ValueError("No previous stable release baseline is available.")
    previous, baseline = stable[-1]
    prerelease = _parse_prerelease_tag(release)
    version = prerelease[:3] if prerelease else _parse_semver_tag(release)
    if version is None or not release.startswith("v"):
        raise ValueError(f"Invalid release tag: {release}")
    if version <= previous:
        raise ValueError(f"Release {release} must be newer than stable {baseline}.")
    train = "v" + ".".join(map(str, version))
    kind = train_kind(version, previous)
    return TrainPolicy(
        baseline, f"{train} {kind} (latest stable: {baseline})", kind, version[0]
    )


def definitions(image: dict) -> set[str]:
    """Wire-relevant definitions in a ``buf build`` JSON image.

    Fields and enum values are keyed by number, so a rename is not an
    addition. Removals are left to ``buf breaking``.
    """
    found: set[str] = set()

    def add_enum(prefix: str, enum: dict) -> None:
        name = f"{prefix}.{enum['name']}" if prefix else enum["name"]
        found.add(f"enum {name}")
        for value in enum.get("value", []):
            found.add(f"enum value {name}={value.get('number', 0)}")

    def add_message(prefix: str, message: dict) -> None:
        name = f"{prefix}.{message['name']}" if prefix else message["name"]
        found.add(f"message {name}")
        for field in message.get("field", []):
            found.add(f"field {name}#{field['number']}")
        for extension in message.get("extension", []):
            found.add(f"extension {extension['extendee']}#{extension['number']}")
        for nested in message.get("nestedType", []):
            add_message(name, nested)
        for enum in message.get("enumType", []):
            add_enum(name, enum)

    for file in image.get("file", []):
        package = file.get("package", "")
        for message in file.get("messageType", []):
            add_message(package, message)
        for enum in file.get("enumType", []):
            add_enum(package, enum)
        for extension in file.get("extension", []):
            found.add(f"extension {extension['extendee']}#{extension['number']}")
        for service in file.get("service", []):
            service_name = (
                f"{package}.{service['name']}" if package else service["name"]
            )
            found.add(f"service {service_name}")
            for method in service.get("method", []):
                found.add(f"rpc {service_name}/{method['name']}")
    return found


def added_definitions(before: dict, after: dict) -> list[str]:
    return sorted(definitions(after) - definitions(before))


def export_proto(ref: str, destination: Path) -> None:
    archive = subprocess.check_output(
        ["git", "archive", ref, "--", "buf.yaml", "proto"]
    )
    with tarfile.open(fileobj=io.BytesIO(archive)) as snapshot:
        snapshot.extractall(destination, filter="data")


def build_image(snapshot: Path, error_format: str) -> dict:
    """Build ``proto/`` into a JSON descriptor image without source info."""
    output = snapshot / "image.json"
    subprocess.run(
        [
            "buf",
            "build",
            "proto",
            "--exclude-imports",
            "--exclude-source-info",
            "--error-format",
            error_format,
            "-o",
            str(output),
        ],
        cwd=snapshot,
        check=True,
    )
    return json.loads(output.read_text())


def compare(candidate: str, baseline: str, policy: TrainPolicy) -> int:
    with tempfile.TemporaryDirectory(prefix="openshell-proto-") as directory:
        root = Path(directory)
        export_proto(baseline, root / "before")
        export_proto(candidate, root / "after")
        error_format = (
            "github-actions" if os.environ.get("GITHUB_ACTIONS") == "true" else "text"
        )
        # Buf also returns 100 for compiler diagnostics. Validate both snapshots
        # before treating that status from `breaking` as an allowed API change.
        images = {
            snapshot: build_image(root / snapshot, error_format)
            for snapshot in ("before", "after")
        }
        frozen = 0
        if not policy.allows_additions:
            additions = added_definitions(images["before"], images["after"])
            prefix = "::error ::" if error_format == "github-actions" else ""
            for addition in additions:
                print(f"{prefix}Patch train freezes proto/: added {addition}")
            if additions:
                print(
                    "Additive protobuf changes belong in a minor train; merge them "
                    "after this patch release or start the next minor train."
                )
                frozen = 1
        result = subprocess.run(
            [
                "buf",
                "breaking",
                "proto",
                "--against",
                str(root / "before" / "proto"),
                "--config",
                "buf.yaml",
                "--error-format",
                error_format,
            ],
            cwd=root / "after",
            capture_output=True,
            text=True,
            check=False,
        )
        diagnostics = result.stdout + result.stderr
        if result.returncode == 100 and policy.allows_breaks:
            print(diagnostics.replace("::error ", "::warning "), end="")
            print(
                "Breaking changes allowed by the version increment; review migration guidance."
            )
            return frozen
        print(diagnostics, end="")
        return result.returncode or frozen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ref", help="Target branch/commit, or release tag to qualify")
    args = parser.parse_args()
    ref = git(
        "rev-parse", "--symbolic-full-name", "--verify", "--end-of-options", args.ref
    )
    candidate = git(
        "rev-parse", "--verify", "--end-of-options", f"{args.ref}^{{commit}}"
    )
    release = ref.removeprefix("refs/tags/") if ref.startswith("refs/tags/") else None
    policy = train_policy(candidate, release)
    baseline = f"refs/tags/{policy.baseline}" if release else candidate
    if not release:
        # merge-tree writes only Git objects, leaving HEAD and the worktree
        # intact. Target-only additions are therefore not mistaken for deletions.
        candidate = git("merge-tree", "--write-tree", baseline, "HEAD").splitlines()[0]
    print(
        f"Train: {policy.description}; "
        f"additive changes {'allowed' if policy.allows_additions else 'forbidden'}; "
        f"breaking changes {'allowed' if policy.allows_breaks else 'forbidden'}"
    )
    print(f"Comparing {candidate} against {baseline}", flush=True)
    return compare(candidate, baseline, policy)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as error:
        print(error.stderr or error.stdout or str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, tarfile.TarError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
