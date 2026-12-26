#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail when chart sources grow new server keys or read .Values.server outside the adapter."""

import pathlib
import re
import sys

import yaml

chart = pathlib.Path(__file__).resolve().parent / "openshell"
errors = []

values = yaml.safe_load((chart / "values.yaml").read_text())
if "server" in values:
    errors.append("values.yaml must not define a top-level server key")

adapter = chart / "templates" / "_values.tpl"
for path in sorted((chart / "templates").rglob("*")):
    if path.suffix not in {".yaml", ".tpl", ".txt"} or path == adapter:
        continue
    text = path.read_text()
    if re.search(r'\.Values\.server\b|index \.Values "server"', text):
        errors.append(
            f"{path.relative_to(chart)} reads .Values.server; helpers must use canonical paths"
        )

mapping = yaml.safe_load((chart / "files" / "legacy-server-mapping.yaml").read_text())
mapped = set()
for section in ("resource", "runtime", "selection", "ignored"):
    mapped.update(mapping[section])

aliases = yaml.safe_load((chart / "files" / "value-aliases.yaml").read_text())
runtime = yaml.safe_load((chart / "files" / "runtime-aliases.yaml").read_text())
alias_keys = {k for k in aliases if str(k).startswith("server.")}
runtime_keys = set(runtime)


def covered(key: str) -> bool:
    if key in mapped:
        return True
    return any(leaf.startswith(key + ".") for leaf in mapped)


for key in sorted(alias_keys | runtime_keys):
    if not covered(key):
        errors.append(f"alias {key} is missing from files/legacy-server-mapping.yaml")

required_special = {
    "server.ocsfLog.enabled",
    "server.ocsfLog.schemaVersion",
    "server.credentialDrivers.kubernetesSecrets.enabled",
    "server.credentialDrivers.vault.enabled",
}
missing_special = required_special - mapped
if missing_special:
    errors.append(
        "mapping is missing selection/ignored leaves: " + ", ".join(sorted(missing_special))
    )

if errors:
    print("new server key/read guard failed:", file=sys.stderr)
    for error in errors:
        print(f"  {error}", file=sys.stderr)
    sys.exit(1)
print("no new server keys or helper reads")
