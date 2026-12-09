# SPDX-License-Identifier: Apache-2.0
"""Compare component CPU/memory summaries for two fixed-replica scale runs."""

import argparse
import json
from pathlib import Path


def compare(before, after):
    comparisons = {}
    for component in ("gateway", "supervisor"):
        comparisons[component] = {}
        for metric in ("cpu_cores", "rss_mib", "working_set_mib"):
            key = f"{component}/total/{metric}"
            old = before["resources"][key]
            new = after["resources"][key]
            comparisons[component][metric] = {
                "before": old,
                "after": new,
                "p95_change": new["p95"] - old["p95"],
                "p95_change_percent": (
                    100 * (new["p95"] / old["p95"] - 1) if old["p95"] else None
                ),
            }
    return comparisons


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    before = json.loads(args.before.read_text())
    after = json.loads(args.after.read_text())
    if before["measurement_errors"] or after["measurement_errors"]:
        parser.error("Both runs must have complete resource measurements")
    args.output.write_text(json.dumps(compare(before, after), indent=2) + "\n")


if __name__ == "__main__":
    main()
