# SPDX-License-Identifier: Apache-2.0
"""Measurement validity and failure classification, independent of the target."""

from itertools import pairwise


def population_window(history, target):
    rows = sorted(
        (r for r in history if r.get("Name", "Aggregated") == "Aggregated"),
        key=lambda r: float(r["Timestamp"]),
    )
    full = [i for i, r in enumerate(rows) if int(r["User Count"]) == target]
    if not full:
        return {"seconds": 0, "continuous": False}
    window = rows[full[0] : full[-1] + 1]
    times = [float(r["Timestamp"]) for r in window]
    return {
        "seconds": times[-1] - times[0],
        "continuous": all(int(r["User Count"]) == target for r in window)
        and all(b - a <= 15 for a, b in pairwise(times)),
    }


def failure_counts(rows):
    counts = {"dns": 0, "other": 0}
    for row in rows:
        dns = any(
            marker in row["Error"]
            for marker in (
                "gaierror",
                "NameResolutionError",
                "Name or service not known",
            )
        )
        counts["dns" if dns else "other"] += int(row["Occurrences"])
    return counts
