# SPDX-License-Identifier: Apache-2.0

"""Select existing pre-commit task groups from staged Git paths."""

import argparse
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath

FULL = {"pre-commit:full"}
RUST = {"rust:format", "rust:format:check", "rust:lockfiles:check", "rust:lint"}
PYTHON = {"python:format", "python:format:check", "python:lint"}
MARKDOWN = {"markdown:format", "markdown:lint"}
HELM = {"helm:lint", "helm:docs:check"}


def tasks_for_path(path: str) -> set[str]:
    """Keep the path-to-check mapping here; unrecognized inputs run everything."""
    if path in {
        "tasks/scripts/check_cargo_lockfile_alignment.py",
        "tasks/scripts/pre_commit.py",
        "scripts/update_license_headers.py",
    } or path.startswith("scripts/lint-mermaid/"):
        return FULL

    name = PurePosixPath(path)
    tasks: set[str] = set()
    if name.suffix in {".md", ".mdx"}:
        tasks.update(MARKDOWN)
    if name.suffix == ".rs" or name.name in {"Cargo.toml", "Cargo.lock"}:
        tasks.update(RUST | {"license:check"})
    if name.suffix == ".py":
        tasks.update(PYTHON | {"license:check"})
    if path.startswith("deploy/helm/"):
        tasks.update(HELM | {"license:check"})
    if name.suffix == ".proto":
        tasks.update(RUST | PYTHON | {"proto:lint", "license:check"})
    return tasks or FULL


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="Run all checks")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print selected tasks without running them",
    )
    args = parser.parse_args()

    try:
        root = Path(
            os.fsdecode(
                subprocess.check_output(["git", "rev-parse", "--show-toplevel"])
            ).strip()
        )
        if args.full:
            tasks = FULL
        else:
            # No explicit HEAD: Git also supports an initial, unborn branch.
            # Disable rename detection so both old and new paths select checks.
            staged = subprocess.check_output(
                ["git", "diff", "--cached", "--name-only", "--no-renames", "-z"],
                cwd=root,
            )
            tasks: set[str] = set()
            for raw_path in staged.split(b"\0"):
                if raw_path:
                    tasks.update(tasks_for_path(os.fsdecode(raw_path)))
            if "pre-commit:full" in tasks:
                tasks = FULL

        if not tasks:
            print("No staged changes; no pre-commit checks selected.")
            return 0
        print("Pre-commit tasks: " + " ".join(sorted(tasks)), flush=True)
        if args.dry_run:
            return 0

        command = ["mise", "run"]
        for task in sorted(tasks):
            if len(command) > 2:
                command.append(":::")
            command.append(task)
        return subprocess.run(command, cwd=root, check=False).returncode
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"pre-commit: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
