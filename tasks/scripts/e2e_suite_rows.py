#!/usr/bin/env python3
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "PyYAML==6.0.2",
# ]
# ///

"""Print the rows .github/workflows/e2e-suites.yml runs, as a JSON array.

The rows come from the matrix files given as arguments,
tests/suites/ci-matrix.yaml by default; see that file for the format.
"""

import json
import sys
import tomllib
from pathlib import Path

import yaml

SUITES = Path(__file__).resolve().parents[2] / "tests" / "suites"
INSTALLER_KEYS = {"gateway", "external_driver", "upgrade_source", "upgrade_package"}
SUITE_KEYS = {"family", "package", "disruption", "test_threads"}

# Workspace directories, and the Cargo package name of every other crate.
workspaces, packages = set(), {}
for manifest in SUITES.rglob("Cargo.toml"):
    path = manifest.parent.relative_to(SUITES)
    if "target" not in path.parts:
        cargo = tomllib.loads(manifest.read_text())
        if "workspace" in cargo:
            workspaces.add(path.as_posix())
        else:
            packages[path.as_posix()] = cargo["package"]["name"]


def check_keys(entry, allowed, what):
    if extra := sorted(set(entry) - allowed):
        sys.exit(f"{what} cannot set {', '.join(extra)}")
    return entry


def resolve(suite, defined, where):
    """A suite under `suites` is named after its family, package and
    disruption. Any other is a workspace (all of it) or a crate directory in
    one (its package), and is named as written."""
    if suite in defined:
        parts = (defined[suite].get(k) for k in ("family", "package", "disruption"))
        return defined[suite] | {"suite": "/".join(p for p in parts if p)}
    family = max(
        (w for w in workspaces if suite == w or suite.startswith(w + "/")),
        key=len,
        default=None,
    )
    if family is None:
        sys.exit(f"{where}: {suite} is not a workspace under tests/suites")
    if suite == family:
        return {"family": family, "suite": suite}
    if suite not in packages:
        sys.exit(f"{where}: {suite} is not a package under tests/suites")
    return {"family": family, "package": packages[suite], "suite": suite}


def expand(path):
    matrix = check_keys(
        yaml.safe_load(path.read_text()),
        {"installers", "suites", "environments"},
        f"{path}: the matrix",
    )
    installers = matrix.get("installers") or {}
    defined = matrix.get("suites") or {}
    for name, installer in installers.items():
        check_keys(installer, INSTALLER_KEYS, f"{path}: installer {name}")
        if "gateway" not in installer:
            sys.exit(f"{path}: installer {name} needs a gateway")
    for name, suite in defined.items():
        check_keys(suite, SUITE_KEYS, f"{path}: suite {name}")
        if suite.get("family") not in workspaces:
            sys.exit(f"{path}: suite {name}: {suite.get('family')} is not a workspace")
    if not matrix.get("environments"):
        sys.exit(f"{path}: no environments")
    for env, by_installer in matrix["environments"].items():
        for installer, suites in by_installer.items():
            where = f"{path}: {env} {installer}"
            if suites != sorted(set(suites)):
                sys.exit(f"{where}: sort the suites and list each once")
            if installer not in installers:
                sys.exit(f"{where}: {installer} is not under installers")
            for suite in suites:
                row = {"environment": env, "installer": installer}
                row |= {"package": "", "disruption": ""}
                row |= resolve(suite, defined, where) | installers[installer]
                # The workflow adds the bundle's target architecture.
                row["artifact"] = f"{row['suite']}-{env}-{installer}".replace("/", "-")
                row["bundle_family"] = row["family"].replace("/", "-")
                yield row


files = [Path(a) for a in sys.argv[1:]] or [SUITES / "ci-matrix.yaml"]
print(json.dumps([row for path in files for row in expand(path)]))
