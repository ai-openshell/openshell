# SPDX-License-Identifier: Apache-2.0
"""Summarize operation latency and resource-counter deltas for one load run."""

import argparse
import csv
import datetime
import json
import re
from collections import defaultdict
from pathlib import Path

from qualification import failure_counts


def counters(directory):
    values = {}
    for path in directory.glob("*.prom"):
        for line in path.read_text().splitlines():
            metric, rest = line.split("{", 1)
            labels, sample = rest.split("}", 1)
            labels = dict(re.findall(r'(\w+)="([^"\\]*)"', labels))
            if labels.get("id") == "/":
                values[("_node", path.stem, "node", metric)] = float(sample.split()[0])
                continue
            container = labels.get("container", "")
            if metric.startswith("container_network"):
                if labels.get("interface") != "eth0":
                    continue
                container = "network"
            elif container in ("", "POD"):
                continue
            key = (labels["namespace"], labels["pod"], container, metric)
            values[key] = max(values.get(key, 0), float(sample.split()[0]))
    return values


def sampled_resources(directory, parameters):
    """Keep active-window metrics-server samples independent of late counters."""
    history = csv.DictReader((directory / "locust/run_stats_history.csv").open())
    target = parameters["sandboxes"] * parameters["clients"]
    full = [int(r["Timestamp"]) for r in history if int(r["User Count"]) == target]
    if not full:
        return {}
    start, end = min(full) + 60, max(full)
    samples = defaultdict(list)
    for line in (directory / "resources.jsonl").read_text().splitlines():
        sample = json.loads(line)
        if not start <= sample["at"] <= end:
            continue
        for row in sample["top"].splitlines():
            pod, cpu, memory = row.split()
            cores = float(cpu[:-1]) / 1000 if cpu.endswith("m") else float(cpu)
            size = re.fullmatch(r"([0-9.]+)(Ki|Mi|Gi)?", memory)
            if size is None:
                continue
            mib = (
                float(size[1])
                * {None: 1 / 1048576, "Ki": 1 / 1024, "Mi": 1, "Gi": 1024}[size[2]]
            )
            samples[f"{sample['namespace']}/{pod}"].append((cores, mib))
    return {
        "scope": "Metrics-server samples at full population, excluding its first 60 seconds for sampling lag; sparse peaks are not instantaneous maxima.",
        "pods": {
            pod: {
                "samples": len(values),
                "average_cpu_cores": sum(v[0] for v in values) / len(values),
                "peak_sampled_cpu_cores": max(v[0] for v in values),
                "peak_sampled_memory_mib": max(v[1] for v in values),
            }
            for pod, values in samples.items()
        },
    }


def summarize(directory):
    parameters = json.loads((directory / "parameters.json").read_text())
    operations = []
    for row in csv.DictReader((directory / "locust/run_stats.csv").open()):
        if row["Name"] == "Aggregated":
            continue
        operations.append(
            {
                "operation": row["Name"],
                "protocol": row["Type"],
                "requests": int(row["Request Count"]),
                "failures": int(row["Failure Count"]),
                "requests_per_second": float(row["Requests/s"]),
                "p50_ms": float(row["50%"]),
                "p95_ms": float(row["95%"]),
                "p99_ms": float(row["99%"]),
                "average_response_bytes": float(row["Average Content Size"]),
            }
        )
    before = counters(directory / "before")
    after = counters(directory / "after")
    initial = json.loads((directory / "before/pods.json").read_text())
    final = json.loads((directory / "after/pods.json").read_text())
    elapsed = final["at"] - initial["at"]
    starts = {}
    for pod in final["pods"]:
        for container in pod["containers"]:
            started = container.get("state", {}).get("running", {}).get("startedAt")
            if started:
                starts[(pod["namespace"], pod["name"], container["name"])] = (
                    datetime.datetime.fromisoformat(
                        started.replace("Z", "+00:00")
                    ).timestamp()
                )
    containers = {}
    for key, value in after.items():
        namespace, pod, container, metric = key
        started = starts.get((namespace, pod, container), 0)
        if key not in before and started < initial["at"]:
            continue
        item = containers.setdefault(f"{namespace}/{pod}/{container}", {})
        if metric == "container_memory_working_set_bytes":
            item["memory_end_mib"] = value / 1048576
        else:
            item[metric.removeprefix("container_")] = value - before.get(key, 0)
    for name, item in containers.items():
        if "cpu_usage_seconds_total" in item:
            started = starts.get(tuple(name.split("/")), initial["at"])
            item["average_cpu_cores"] = item["cpu_usage_seconds_total"] / max(
                1, final["at"] - max(initial["at"], started)
            )
        periods = item.get("cpu_cfs_periods_total", 0)
        if periods > 0:
            item["throttled_period_percent"] = (
                100 * item.get("cpu_cfs_throttled_periods_total", 0) / periods
            )
    old = {pod["uid"]: pod for pod in initial["pods"]}
    node_metrics = {
        key.split("/")[1]: containers.pop(key)
        for key in list(containers)
        if key.startswith("_node/")
    }
    node_file = directory / "before/nodes.json"
    if node_file.exists():
        for node in json.loads(node_file.read_text()):
            if node["name"] in node_metrics:
                value = node["allocatable"]["cpu"]
                cores = (
                    float(value[:-1]) / 1000 if value.endswith("m") else float(value)
                )
                node_metrics[node["name"]]["allocatable_cpu_cores"] = cores
                node_metrics[node["name"]]["average_cpu_percent_of_allocatable"] = (
                    100 * node_metrics[node["name"]].get("average_cpu_cores", 0) / cores
                )
    replacements = [pod["name"] for pod in final["pods"] if pod["uid"] not in old]
    restarts = []
    for pod in final["pods"]:
        previous = {
            c["name"]: c.get("restartCount", 0)
            for c in old.get(pod["uid"], {}).get("containers", [])
        }
        for container in pod["containers"]:
            if container.get("restartCount", 0) > previous.get(container["name"], 0):
                restarts.append(f"{pod['namespace']}/{pod['name']}/{container['name']}")
    if parameters.get("telemetry_recovered_late"):
        # A recovered Kubernetes job retains its valid Locust statistics, but
        # counter deltas collected much later include an unrelated idle window.
        containers = {}
        node_metrics = {}
    errors = list(csv.DictReader((directory / "locust/run_failures.csv").open()))
    classified = failure_counts(errors)
    result = {
        "failure_categories": classified,
        "strict_application_pass": parameters.get("population_valid", False)
        and parameters.get("duration_valid", False)
        and parameters.get("exit_code") == 0,
        "control_plane_stability": "Review monitor.jsonl and deployment restarts separately; a clean Locust run alone does not qualify control-plane continuity",
        "parameters": parameters,
        "operations": operations,
        "requests": sum(op["requests"] for op in operations),
        "failures": sum(op["failures"] for op in operations),
        "counter_window_seconds_including_ramp": elapsed,
        "counter_window_suitable_for_load": not parameters.get(
            "telemetry_recovered_late", False
        ),
        "new_pods": replacements,
        "restarted_containers": restarts,
        "containers": containers,
        "nodes": node_metrics,
        "sampled_resources": sampled_resources(directory, parameters),
    }
    timing = directory / "locust/workload-timings.json"
    if timing.exists():
        result["timings"] = json.loads(timing.read_text())
    (directory / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    summary = summarize(parser.parse_args().run)
    print(
        json.dumps(
            {key: value for key, value in summary.items() if key != "containers"},
            indent=2,
        )
    )
