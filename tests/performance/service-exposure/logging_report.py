# SPDX-License-Identifier: Apache-2.0
"""Summarize raw logging resource samples within a balanced Locust load window."""

import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path

import logging_metrics


def counters(lines):
    return {
        line.rsplit(" ", 1)[0]: float(line.rsplit(" ", 1)[1])
        for line in lines
        if line.strip()
        and not line.startswith("#")
        and line.split("{", 1)[0].split()[0].endswith("_total")
    }


def distribution(values):
    ordered = sorted(values)
    if not ordered:
        return {}
    return {
        "samples": len(ordered),
        "p50": ordered[(len(ordered) - 1) // 2],
        "p95": ordered[int((len(ordered) - 1) * 0.95)],
        "max": ordered[-1],
    }


def summarize(resources, probes, load):
    parameters = json.loads((load / "parameters.json").read_text())
    target = parameters["sandboxes"] * parameters["clients"]
    rows = list(csv.DictReader((load / "locust/run_stats_history.csv").open()))
    full = [
        int(r["Timestamp"])
        for r in rows
        if r["Name"] == "Aggregated" and int(r["User Count"]) == target
    ]
    if not full or max(full) - min(full) < 120:
        raise ValueError("Insufficient balanced full-population observation window")
    start, end = min(full) + 60, max(full)
    values = defaultdict(list)
    previous = {}
    last_cpu_rates = {}
    errors = []
    pod_observations = {}
    log_metrics = {}
    initial_log_metrics = {}
    logging_samples = []
    for line in resources.read_text().splitlines():
        sample = json.loads(line)
        if "error" in sample:
            errors.append(sample)
            continue
        logging_samples.append(sample)
        current = {}
        for node in sample["nodes"]:
            for metric_line in node["metrics"]:
                metric, rest = metric_line.split("{", 1)
                labels, number = rest.split("}", 1)
                labels = dict(re.findall(r'(\w+)="([^"\\]*)"', labels))
                container = labels.get("container")
                if container not in ("openshell-gateway", "supervisor"):
                    continue
                pod = labels["pod"]
                key = (pod, container, metric)
                parts = number.split()
                observed = (
                    float(parts[0]),
                    float(parts[1]) / 1000 if len(parts) > 1 else sample["at"],
                )
                if key not in current or observed[0] > current[key][0]:
                    current[key] = observed
        totals = defaultdict(float)
        for (pod, container, metric), (value, source_time) in current.items():
            component = "gateway" if container == "openshell-gateway" else "supervisor"
            if metric == "container_cpu_usage_seconds_total":
                key = (pod, container)
                old = previous.get(key)
                if old is None:
                    previous[key] = (source_time, value)
                    continue
                if source_time > old[0]:
                    if value < old[1]:
                        errors.append({"error": f"CPU counter reset for {pod}"})
                        previous[key] = (source_time, value)
                        continue
                    last_cpu_rates[key] = (value - old[1]) / (source_time - old[0])
                    previous[key] = (source_time, value)
                if key not in last_cpu_rates:
                    continue
                # cAdvisor repeats cached source samples across scrapes.
                measured = last_cpu_rates[key]
                name = "cpu_cores"
            elif metric in (
                "container_memory_rss",
                "container_memory_working_set_bytes",
                "container_memory_cache",
            ):
                measured = value / 1048576
                name = (
                    metric.removeprefix("container_memory_").removesuffix("_bytes")
                    + "_mib"
                )
            else:
                continue
            if start <= sample["at"] <= end:
                values[f"{component}/{pod}/{name}"].append(measured)
                totals[f"{component}/total/{name}"] += measured
        for name, total in totals.items():
            values[name].append(total)
        for pod in sample["pods"]:
            pod_observations[pod["name"]] = pod
        for pod, metrics in sample["logging"].items():
            initial_log_metrics.setdefault(pod, metrics)
            log_metrics[pod] = metrics

    counter_deltas = {}
    for pod, metrics in log_metrics.items():
        initial = counters(initial_log_metrics[pod])
        counter_deltas[pod] = {
            name: value - initial.get(name, 0)
            for name, value in counters(metrics).items()
        }
        if any(value < 0 for value in counter_deltas[pod].values()):
            errors.append({"error": f"Logging counter reset for {pod}"})
    probe_rows = [json.loads(line) for line in probes.read_text().splitlines()]
    history = [r for r in probe_rows if r["kind"] == "history"]
    follow = [r for r in probe_rows if r["kind"] == "follow_resume"]
    if not history or not follow:
        raise ValueError("Logging API qualification evidence is incomplete")

    def aggregates(samples):
        try:
            return logging_metrics.summarize(samples)
        except ValueError as error:
            errors.append({"error": str(error)})
            return {"error": str(error)}

    all_aggregates = aggregates(logging_samples)
    full_aggregates = aggregates(
        [sample for sample in logging_samples if start <= sample["at"] <= end]
    )
    return {
        "measurement_window": {
            "start": start,
            "end": end,
            "full_population_seconds": max(full) - min(full),
        },
        "measurement_errors": errors,
        "resources": {name: distribution(v) for name, v in sorted(values.items())},
        "api": {
            "history_checks": len(history),
            "follow_resume_checks": len(follow),
            "history_seconds": distribution([r["seconds"] for r in history]),
            "marker_delivery_seconds": distribution(
                [r["live_marker_latency_seconds"] for r in follow]
            ),
        },
        "last_observed_pods": pod_observations,
        "last_observed_logging_metrics": log_metrics,
        "logging_counter_deltas": counter_deltas,
        "logging_aggregates": all_aggregates,
        "logging_aggregates_full_population": full_aggregates,
        "comparison": "Candidate qualification only; no matched baseline in this run.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--resources", type=Path, required=True)
    parser.add_argument("--probes", type=Path, required=True)
    parser.add_argument("--load", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = summarize(args.resources, args.probes, args.load)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    if result["measurement_errors"]:
        raise SystemExit("Resource measurement contains failed samples")


if __name__ == "__main__":
    main()
