# SPDX-License-Identifier: Apache-2.0
"""Aggregate logging counters and gauges across scraped replicas."""

import math
import re
from collections import defaultdict


def parse(lines):
    types = {}
    for line in lines:
        if line.startswith("# TYPE "):
            _, _, name, kind = line.split()
            types[name] = kind
    counters, gauges = {}, {}
    for line in lines:
        if line.startswith("#"):
            continue
        match = re.fullmatch(r"([\w:]+)(\{.*\})?\s+(\S+)(?:\s+\S+)?", line)
        if not match:
            continue
        name, raw_labels, raw_value = match.groups()
        labels = sorted(re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', raw_labels or ""))
        series = name
        if labels:
            series += "{" + ",".join(f'{key}="{value}"' for key, value in labels) + "}"
        value = float(raw_value)
        if not math.isfinite(value):
            raise ValueError(f"Non-finite logging metric: {name}")
        base, _, suffix = name.rpartition("_")
        if types.get(name) == "summary":
            # Client-side quantiles cannot be summed across replicas.
            continue
        cumulative = (
            types.get(name) == "counter"
            or name.endswith("_total")  # Historical captures omitted TYPE metadata.
            or (
                types.get(base) in ("histogram", "summary")
                and suffix in ("bucket", "sum", "count")
            )
        )
        (counters if cumulative else gauges)[series] = value
    return counters, gauges


def summarize(samples):
    if not samples:
        return {}
    initial, previous, final = {}, {}, {}
    gauge_values = defaultdict(list)
    for sample in samples:
        totals = defaultdict(float)
        for pod, lines in sample["logging"].items():
            counters, gauges = parse(lines)
            initial.setdefault(pod, counters)
            for series, value in counters.items():
                if value < previous.get(pod, {}).get(series, 0):
                    raise ValueError(f"Logging counter reset for {pod}: {series}")
            previous[pod] = counters
            final[pod] = counters
            for series, value in gauges.items():
                totals[series] += value
        for series, value in totals.items():
            gauge_values[series].append(value)
    deltas = defaultdict(float)
    for pod, counters in final.items():
        for series, value in counters.items():
            deltas[series] += value - initial[pod].get(series, 0)
    seconds = samples[-1]["at"] - samples[0]["at"]
    return {
        "window": {
            "start": samples[0]["at"],
            "end": samples[-1]["at"],
            "seconds": seconds,
        },
        "targets": sorted(final),
        "counter_totals": dict(sorted(deltas.items())),
        "counter_rates_per_second": {
            series: value / seconds
            for series, value in sorted(deltas.items())
            if seconds > 0
        },
        "gauge_totals": {
            series: {
                "last": values[-1],
                "max": max(values),
                "mean": sum(values) / len(values),
            }
            for series, values in sorted(gauge_values.items())
        },
        "histogram_note": "Bucket/count/sum deltas are summed before calculating quantiles. Summary quantiles are omitted. Do not sum overlapping pipeline counters as unique records.",
    }
