# SPDX-License-Identifier: Apache-2.0
"""Capture image identity, restarts, and kubelet resource counters for a run."""

import json
import time
from concurrent.futures import ThreadPoolExecutor

import campaign

NAMESPACES = {
    campaign.NAMESPACE,
    campaign.LOAD_NAMESPACE,
    campaign.SETTINGS["edge_namespace"],
}
METRICS = (
    "container_cpu_usage_seconds_total{",
    "container_cpu_cfs_periods_total{",
    "container_cpu_cfs_throttled_periods_total{",
    "container_cpu_cfs_throttled_seconds_total{",
    "container_memory_working_set_bytes{",
    "container_network_receive_bytes_total{",
    "container_network_transmit_bytes_total{",
)


def capture(output, phase):
    directory = output / phase
    directory.mkdir(exist_ok=True)
    pods = json.loads(campaign.kube("get", "pods", "-A", "-o", "json").stdout)["items"]
    selected = [pod for pod in pods if pod["metadata"]["namespace"] in NAMESPACES]
    nodes_info = json.loads(campaign.kube("get", "nodes", "-o", "json").stdout)["items"]
    (directory / "nodes.json").write_text(
        json.dumps(
            [
                {
                    "name": node["metadata"]["name"],
                    "allocatable": node["status"]["allocatable"],
                    "pool": node["metadata"]["labels"].get(
                        "cloud.google.com/gke-nodepool"
                    ),
                }
                for node in nodes_info
            ],
            indent=2,
        )
    )
    (directory / "pods.json").write_text(
        json.dumps(
            {
                "at": time.time(),
                "pods": [
                    {
                        "namespace": pod["metadata"]["namespace"],
                        "name": pod["metadata"]["name"],
                        "uid": pod["metadata"]["uid"],
                        "node": pod["spec"].get("nodeName"),
                        "containers": pod["status"].get("containerStatuses", []),
                        "resources": {
                            c["name"]: c.get("resources", {})
                            for c in pod["spec"]["containers"]
                        },
                    }
                    for pod in selected
                ],
            },
            indent=2,
        )
    )

    def counters(node):
        result = campaign.kube(
            "get",
            "--raw",
            f"/api/v1/nodes/{node}/proxy/metrics/cadvisor",
            check=False,
            timeout=20,
        )
        if result.returncode:
            (directory / f"{node}.error").write_text(result.stderr)
            return
        lines = [
            line
            for line in result.stdout.splitlines()
            if line.startswith(METRICS)
            and (
                any(f'namespace="{ns}"' in line for ns in NAMESPACES)
                or 'id="/"' in line
            )
        ]
        (directory / f"{node}.prom").write_text("\n".join(lines) + "\n")

    nodes = sorted(
        {pod["spec"]["nodeName"] for pod in selected if pod["spec"].get("nodeName")}
    )
    with ThreadPoolExecutor(max_workers=4) as workers:
        list(workers.map(counters, nodes))
