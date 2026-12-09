# SPDX-License-Identifier: Apache-2.0
"""Capture image identity, restarts, and kubelet resource counters for a run."""

import json
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager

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


LOGGING_PREFIXES = (
    "openshell_server_",
    "openshell_supervisor_app_listener_",
    "openshell_supervisor_log_",
    "openshell_supervisor_sandboxes_managed",
    "openshell_log_forward_",
    "openshell_ocsf_log_",
)


def logging_targets(pods):
    targets = {}
    for pod in pods:
        if pod["metadata"].get("deletionTimestamp"):
            continue
        for container in pod["spec"]["containers"]:
            if container["name"] not in ("supervisor", "openshell-gateway"):
                continue
            ports = [
                p["containerPort"]
                for p in container.get("ports", [])
                if p["name"] == "metrics"
            ]
            if not ports:
                raise RuntimeError(
                    f"Metrics port not enabled for {pod['metadata']['name']}"
                )
            targets[pod["metadata"]["name"]] = ports[0]
    return dict(sorted(targets.items()))


def logging_metric_lines(body):
    return [
        line
        for line in body.splitlines()
        if line.startswith(LOGGING_PREFIXES)
        or any(line.startswith("# TYPE " + prefix) for prefix in LOGGING_PREFIXES)
    ]


@contextmanager
def logging_endpoints():
    """Port-forward metrics without changing the supervisor ingress policy."""
    pods = json.loads(
        campaign.kube(
            "-n",
            campaign.NAMESPACE,
            "get",
            "pods",
            "-l",
            "app.kubernetes.io/instance=openshell",
            "-o",
            "json",
        ).stdout
    )["items"]
    selected = logging_targets(pods)
    if not selected:
        raise RuntimeError("No gateway/supervisor metrics targets found")
    with ExitStack() as stack:
        endpoints = {}
        for index, (name, remote_port) in enumerate(selected.items()):
            # Keep this range separate from API and boundary-counter forwards.
            port = 29140 + index
            log = stack.enter_context(
                (campaign.PRIVATE / f"metrics-{port}.log").open("w")
            )
            process = subprocess.Popen(
                [
                    *campaign.KUBE,
                    "-n",
                    campaign.NAMESPACE,
                    "port-forward",
                    f"pod/{name}",
                    f"{port}:{remote_port}",
                ],
                cwd="/tmp",
                stdout=log,
                stderr=log,
            )

            def stop(process=process):
                process.terminate()
                process.wait(timeout=10)

            stack.callback(stop)
            time.sleep(2)
            if process.poll() is not None:
                raise RuntimeError(f"Metrics port-forward failed for {name}")
            endpoints[name] = f"http://127.0.0.1:{port}/metrics"
        yield endpoints


def continuous_sample(endpoints):
    """Collect process-container RSS/working set and logging metrics, without exec."""
    pods = json.loads(
        campaign.kube("-n", campaign.NAMESPACE, "get", "pods", "-o", "json").stdout
    )["items"]
    selected = [
        p
        for p in pods
        if not p["metadata"].get("deletionTimestamp")
        and (
            p["metadata"].get("labels", {}).get("app.kubernetes.io/instance")
            == "openshell"
            or p["metadata"]["name"].split("--", 1)[-1].startswith(campaign.PREFIX)
        )
    ]
    nodes = sorted(
        {p["spec"]["nodeName"] for p in selected if p["spec"].get("nodeName")}
    )
    prefixes = (*METRICS, "container_memory_rss{", "container_memory_cache{")

    def collect(node):
        response = campaign.kube(
            "get", "--raw", f"/api/v1/nodes/{node}/proxy/metrics/cadvisor", timeout=20
        )
        return {
            "node": node,
            "metrics": [
                line
                for line in response.stdout.splitlines()
                if line.startswith(prefixes)
                and f'namespace="{campaign.NAMESPACE}"' in line
                and any(f'pod="{p["metadata"]["name"]}"' in line for p in selected)
            ],
        }

    with ThreadPoolExecutor(max_workers=4) as pool:
        counters = list(pool.map(collect, nodes))
    all_metrics = [line for node in counters for line in node["metrics"]]
    if not selected:
        raise RuntimeError("No gateway/supervisor Pods found for telemetry")
    for pod in selected:
        name = pod["metadata"]["name"]
        if not any(
            line.startswith("container_memory_rss{") and f'pod="{name}"' in line
            for line in all_metrics
        ):
            raise RuntimeError(f"Missing RSS measurement for {name}")
    logging = {}
    for pod in selected:
        if not any(
            container["name"] in ("supervisor", "openshell-gateway")
            for container in pod["spec"]["containers"]
        ):
            continue
        name = pod["metadata"]["name"]
        with urllib.request.urlopen(endpoints[name], timeout=5) as response:
            body = response.read(4 * 1024 * 1024 + 1)
        if len(body) > 4 * 1024 * 1024:
            raise RuntimeError("Oversized supervisor metrics response")
        logging[name] = logging_metric_lines(body.decode())
    return {
        "at": time.time(),
        "nodes": counters,
        "logging": logging,
        "pods": [
            {
                "name": p["metadata"]["name"],
                "uid": p["metadata"]["uid"],
                "node": p["spec"].get("nodeName"),
                "containers": [
                    {
                        "name": s["name"],
                        "imageID": s.get("imageID"),
                        "restarts": s.get("restartCount", 0),
                        "resources": next(
                            c.get("resources", {})
                            for c in p["spec"]["containers"]
                            if c["name"] == s["name"]
                        ),
                        "last_state": s.get("lastState"),
                    }
                    for s in p["status"].get("containerStatuses", [])
                ],
            }
            for p in selected
        ],
    }


def main():
    import argparse
    from pathlib import Path

    parser = argparse.ArgumentParser(
        description="Collect logging scale-test time series"
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=1200)
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--stop-file", type=Path)
    args = parser.parse_args()
    if min(args.seconds, args.interval) <= 0:
        parser.error("Durations must be positive")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + args.seconds
    failures = 0
    with logging_endpoints() as endpoints, args.output.open("x") as output:
        while time.monotonic() < deadline and not (
            args.stop_file and args.stop_file.exists()
        ):
            start = time.monotonic()
            try:
                row = continuous_sample(endpoints)
            except Exception as error:
                row = {"at": time.time(), "error": str(error)}
                failures += 1
            row["collection_seconds"] = time.monotonic() - start
            output.write(json.dumps(row) + "\n")
            output.flush()
            time.sleep(
                max(
                    0,
                    min(
                        args.interval - row["collection_seconds"],
                        deadline - time.monotonic(),
                    ),
                )
            )
    if failures:
        raise SystemExit(f"{failures} telemetry samples failed; measurement incomplete")


if __name__ == "__main__":
    main()
