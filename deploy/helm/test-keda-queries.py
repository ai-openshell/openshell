# SPDX-License-Identifier: Apache-2.0
import argparse
import json
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PREFIX = "openshell_server_supervisor_pool_"


def pool_series(slots=6, members=2, safe=1, snapshot=120, instance="gateway-a"):
    observations = {
        "allocated_slots": slots,
        "members": members,
        "max_instances_per_member": 4,
        "max_members_per_gateway": 2,
        "downscale_safe": safe,
        "snapshot_timestamp_seconds": snapshot,
    }
    labels = (
        'namespace="openshell",openshell_release="openshell",'
        f'job="openshell",instance={json.dumps(instance)}'
    )
    return [
        {"series": f"{PREFIX}{name}{{{labels}}}", "values": f"{value}+0x8"}
        for name, value in observations.items()
    ]


def deployment_series(
    gateways=2, supervisors=2, gateway_available=None, supervisor_available=None
):
    observations = []
    for name, replicas, available in [
        ("openshell", gateways, gateway_available),
        ("openshell-supervisor", supervisors, supervisor_available),
    ]:
        for metric, value in [
            ("spec_replicas", replicas),
            ("status_replicas_available", replicas if available is None else available),
        ]:
            observations.append(
                {
                    "series": f'kube_deployment_{metric}{{namespace="openshell",deployment="{name}"}}',
                    "values": f"{value}+0x8",
                }
            )
    return observations


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rendered = subprocess.run(
        [
            "helm",
            "template",
            "openshell",
            "deploy/helm/openshell",
            "--namespace",
            "openshell",
            "--kube-version",
            "1.34.0",
            "--values",
            "deploy/helm/openshell/ci/values-keda.yaml",
            "--set",
            "agentSandbox.preflight.enabled=false",
            "--show-only",
            "templates/scaledobjects.yaml",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    expressions = {}
    for document in yaml.safe_load_all(rendered.stdout):
        if not document:
            continue
        trigger = next(
            item
            for item in document["spec"]["triggers"]
            if item["type"] == "prometheus"
        )
        component = document["metadata"]["labels"]["app.kubernetes.io/component"]
        metadata = trigger["metadata"]
        expressions[component] = (
            f"ceil(({metadata['query']}) / {metadata['threshold']})"
        )

    cases = [
        ("exactly 75 percent", pool_series(), deployment_series(), (2, 2)),
        (
            "sandbox allocation exceeds 75 percent",
            pool_series(slots=7),
            deployment_series(),
            (2, 3),
        ),
        (
            "supervisor allocation exceeds 75 percent",
            pool_series(slots=10, members=4),
            deployment_series(),
            (3, 4),
        ),
        (
            "duplicate gateway observations",
            pool_series() + pool_series(instance="gateway-b"),
            deployment_series(),
            (2, 2),
        ),
        (
            "use the larger fresh observation",
            pool_series() + pool_series(slots=7, instance="gateway-b"),
            deployment_series(),
            (2, 3),
        ),
        (
            "ignore stale higher allocation",
            pool_series() + pool_series(slots=100, snapshot=1, instance="gateway-b"),
            deployment_series(),
            (2, 2),
        ),
        (
            "handoff prevents downscale",
            pool_series(slots=1, safe=0),
            deployment_series(gateways=4, supervisors=6),
            (4, 6),
        ),
        (
            "unready supervisor prevents downscale",
            pool_series(slots=1),
            deployment_series(gateways=4, supervisors=6, supervisor_available=5),
            (2, 6),
        ),
        (
            "unready gateway prevents downscale",
            pool_series(slots=1),
            deployment_series(gateways=4, gateway_available=3),
            (4, 1),
        ),
        (
            "observed zero is valid",
            pool_series(slots=0, members=0),
            deployment_series(),
            (0, 0),
        ),
        ("missing snapshot is not zero", [], deployment_series(), (None, None)),
        (
            "stale snapshot is not zero",
            pool_series(snapshot=1),
            deployment_series(),
            (None, None),
        ),
        (
            "uninitialized snapshot is not zero",
            pool_series(snapshot=0),
            deployment_series(),
            (None, None),
        ),
        (
            "missing deployment observations are not zero",
            pool_series(),
            [],
            (None, None),
        ),
        (
            "stale deployment observations are not zero",
            pool_series(),
            [
                dict(item, values=item["values"].split("+")[0])
                for item in deployment_series()
            ],
            (None, None),
        ),
        (
            "any unready deployment observation prevents downscale",
            pool_series(slots=1),
            deployment_series(
                gateways=4, supervisors=6, gateway_available=3, supervisor_available=5
            )
            + [
                dict(
                    item,
                    series=item["series"].replace("}", ',instance="other-exporter"}'),
                )
                for item in deployment_series(gateways=4, supervisors=6)
            ],
            (4, 6),
        ),
    ]
    tests = []
    for name, pool, deployments, expected in cases:
        tests.append(
            {
                "name": name,
                "interval": "15s",
                "input_series": pool + deployments,
                "promql_expr_test": [
                    {
                        "expr": expressions[component],
                        "eval_time": "2m",
                        "exp_samples": []
                        if result is None
                        else [{"labels": "{}", "value": result}],
                    }
                    for component, result in zip(
                        ("gateway", "supervisor"), expected, strict=True
                    )
                ],
            }
        )
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "queries.yaml").write_text(
        yaml.safe_dump({"evaluation_interval": "15s", "tests": tests})
    )
    print(f"Generated {len(tests) * 2} PromQL checks from the rendered ScaledObjects")


if __name__ == "__main__":
    main()
