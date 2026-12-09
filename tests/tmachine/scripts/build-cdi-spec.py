#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Render CDI scenario fixtures, spec YAML, and expectations JSON for build-layer.py."""

import argparse
import json
from pathlib import Path

import yaml

FIXTURE_ROOT = "/var/lib/openshell-test-inputs/cdi"
FIXTURE_FILES_ROOT = "/usr/local/share/openshell-test-inputs/cdi"
SCENARIO_DIR = f"{FIXTURE_FILES_ROOT}/scenarios"
SPEC_PATH = "/etc/cdi/openshell-tmachine-scenarios.yaml"
DEVICE_KIND = "tmachine.example/cdi-scenario"

UID_MAP = {"root": 0, "tmachine": 1000}


def render_vars(obj):
    if isinstance(obj, str):
        return (
            obj.replace("{{ cdi_fixture_files_root }}", FIXTURE_FILES_ROOT)
            .replace("{{ cdi_scenario_dir }}", SCENARIO_DIR)
            .replace("{{ cdi_fixture_root }}", FIXTURE_ROOT)
            .replace("{{ cdi_device_kind }}", DEVICE_KIND)
        )
    if isinstance(obj, list):
        return [render_vars(x) for x in obj]
    if isinstance(obj, dict):
        return {k: render_vars(v) for k, v in obj.items()}
    return obj


def resolve_id(val) -> int:
    if val is None:
        return 0
    if isinstance(val, int):
        return val
    if val in UID_MAP:
        return UID_MAP[val]
    return int(val)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenarios-yaml", required=True)
    ap.add_argument("--driver", required=True)
    ap.add_argument("--output-spec", required=True)
    args = ap.parse_args()

    raw = yaml.safe_load(Path(args.scenarios_yaml).read_text())
    data = render_vars(raw)

    common_fixtures = data.get("cdi_scenario_common_fixtures", [])
    scenarios = data.get("cdi_scenarios", [])
    spec_edits = data.get("cdi_scenario_spec_edits", {})
    common_checks = data.get("cdi_scenario_common_checks", [])

    dirs = [
        {"path": FIXTURE_ROOT.lstrip("/"), "mode": "0755"},
        {"path": FIXTURE_FILES_ROOT.lstrip("/"), "mode": "0755"},
        {"path": SCENARIO_DIR.lstrip("/"), "mode": "0755"},
        {"path": "etc/cdi", "mode": "0755"},
        {"path": "etc/openshell-test", "mode": "0755"},
        {"path": "etc/openshell-test/gateway-overrides.d", "mode": "0755"},
        {"path": "etc/openshell-test/env.d", "mode": "0755"},
        {"path": "etc/systemd/system/multi-user.target.wants", "mode": "0755"},
        {"path": "etc/systemd/system/tmachine-ready.target.requires", "mode": "0755"},
    ]
    files = []
    fifos = []

    all_fixtures = list(common_fixtures)
    for case in scenarios:
        all_fixtures.extend(case.get("fixtures", []))

    for fx in all_fixtures:
        rel = f"{SCENARIO_DIR.lstrip('/')}/{fx['path']}"
        uid = resolve_id(fx.get("owner"))
        gid = resolve_id(fx.get("group"))
        mode = str(fx.get("mode", "0644"))
        ftype = fx["type"]
        if ftype == "dir":
            entry = {"path": rel, "mode": mode, "uid": uid, "gid": gid}
            if fx["path"] == "socket":
                entry["xattrs"] = {
                    "security.selinux": "system_u:object_r:container_file_t:s0\x00"
                }
            dirs.append(entry)
        elif ftype == "file":
            files.append(
                {
                    "path": rel,
                    "content": fx["content"],
                    "mode": mode,
                    "uid": uid,
                    "gid": gid,
                }
            )
        elif ftype == "fifo":
            fifos.append({"path": rel, "mode": mode, "uid": uid, "gid": gid})
        else:
            raise ValueError(f"unsupported CDI fixture type: {ftype}")

    cdi_spec_doc = {
        "cdiVersion": "0.8.0",
        "kind": DEVICE_KIND,
        "containerEdits": spec_edits,
        "devices": [
            {"name": case["name"], "containerEdits": case["edits"]}
            for case in scenarios
        ],
    }
    cdi_spec_yaml = (
        "# SPDX-License-Identifier: Apache-2.0\n"
        "# Generated from fixtures/cdi-scenarios.yaml.\n"
        + yaml.safe_dump(cdi_spec_doc, sort_keys=False)
    )
    files.append({"path": SPEC_PATH.lstrip("/"), "content": cdi_spec_yaml, "mode": "0644"})

    scenarios_json = json.dumps(
        {
            "kind": DEVICE_KIND,
            "common_checks": common_checks,
            "scenarios": {case["name"]: case["expect"] for case in scenarios},
        },
        indent=2,
    ) + "\n"
    files.append(
        {
            "path": f"{FIXTURE_ROOT.lstrip('/')}/scenarios.json",
            "content": scenarios_json,
            "mode": "0644",
        }
    )

    # Host device node + SELinux socket directory label preparation unit
    device_unit = f"""[Unit]
Description=OpenShell tmachine CDI host device node fixture
After=local-fs.target
Before=openshell-cdi-echo.service tmachine-ready.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/rm -f /dev/tmachine-cdi-null
ExecStart=/usr/bin/mknod --mode=0666 /dev/tmachine-cdi-null c 1 3
ExecStart=-/usr/bin/chcon --type=null_device_t /dev/tmachine-cdi-null
ExecStart=-/usr/bin/chcon --type=container_file_t {SCENARIO_DIR}/socket

[Install]
WantedBy=multi-user.target
"""
    files.append(
        {
            "path": "etc/systemd/system/openshell-cdi-device.service",
            "content": device_unit,
            "mode": "0644",
        }
    )

    echo_unit = f"""[Unit]
Description=OpenShell tmachine CDI Unix socket fixture
After=local-fs.target openshell-cdi-device.service
Wants=openshell-cdi-device.service

[Service]
SELinuxContext=system_u:system_r:container_t:s0
ExecStartPre=/bin/rm -f {SCENARIO_DIR}/socket/echo.sock
ExecStart=/usr/bin/systemd-socket-activate --inetd --listen={SCENARIO_DIR}/socket/echo.sock --accept /bin/cat
ExecStartPost=/bin/sh -c 'until [ -S "$1" ]; do sleep 0.1; done; chmod 0666 "$1"' sh {SCENARIO_DIR}/socket/echo.sock
Restart=always

[Install]
WantedBy=multi-user.target
"""
    files.append(
        {
            "path": "etc/systemd/system/openshell-cdi-echo.service",
            "content": echo_unit,
            "mode": "0644",
        }
    )

    ready_unit = f"""[Unit]
Description=Wait for OpenShell tmachine CDI fixtures
After=openshell-cdi-device.service openshell-cdi-echo.service
Wants=openshell-cdi-device.service openshell-cdi-echo.service
Before=tmachine-ready.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'for _ in $(seq 1 150); do [ -c /dev/tmachine-cdi-null ] && [ -S {SCENARIO_DIR}/socket/echo.sock ] && exit 0; sleep 0.1; done; exit 1'

[Install]
WantedBy=tmachine-ready.target
"""
    files.append(
        {
            "path": "etc/systemd/system/tmachine-ready-cdi.service",
            "content": ready_unit,
            "mode": "0644",
        }
    )

    # Gateway override + test env
    files.append(
        {
            "path": "etc/openshell-test/gateway-overrides.d/cdi.toml",
            "content": f"[openshell]\nversion = 2\n\n[openshell.drivers.{args.driver}]\nallow_driver_config = true\n",
            "mode": "0644",
        }
    )
    files.append(
        {
            "path": "etc/openshell-test/env.d/cdi.env",
            "content": f"OPENSHELL_TEST_CDI_SCENARIOS={FIXTURE_ROOT}/scenarios.json\n",
            "mode": "0600",
            "uid": 1000,
            "gid": 1000,
        }
    )

    symlinks = [
        {
            "path": "etc/systemd/system/multi-user.target.wants/openshell-cdi-device.service",
            "target": "/etc/systemd/system/openshell-cdi-device.service",
        },
        {
            "path": "etc/systemd/system/multi-user.target.wants/openshell-cdi-echo.service",
            "target": "/etc/systemd/system/openshell-cdi-echo.service",
        },
        {
            "path": "etc/systemd/system/tmachine-ready.target.requires/tmachine-ready-cdi.service",
            "target": "/etc/systemd/system/tmachine-ready-cdi.service",
        },
    ]

    spec = {"dirs": dirs, "files": files, "fifos": fifos, "symlinks": symlinks}
    Path(args.output_spec).write_text(json.dumps(spec))


if __name__ == "__main__":
    main()
