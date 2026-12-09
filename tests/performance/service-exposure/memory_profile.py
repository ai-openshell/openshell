# SPDX-License-Identifier: Apache-2.0
"""Prepare source snapshots, capture Linux memory, and compare matched logging runs."""

import argparse
import hashlib
import json
import math
import re
import subprocess
import tarfile
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
COMPONENTS = {"openshell-gateway": "gateway", "supervisor": "supervisor"}
CONDITIONS = (
    "sandboxes",
    "clients_per_sandbox",
    "log_readers",
    "log_rate_per_sandbox",
    "log_payload_bytes",
    "warmup_seconds",
    "steady_seconds",
    "workload_image",
    "load_image",
    "build_profile",
    "instrumentation",
    "load_profile",
)


def read(path):
    return json.loads(path.read_text())


def write(path, value):
    with path.open("x") as output:
        json.dump(value, output, indent=2, allow_nan=False)
        output.write("\n")


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def prepare(output, baseline):
    """Archive only Git-tracked files and explicitly allowed new product sources."""
    output.mkdir(parents=True, exist_ok=False)
    baseline = git("rev-parse", "--verify", f"{baseline}^{{commit}}").decode().strip()
    candidate = git("rev-parse", "HEAD").decode().strip()
    subprocess.run(
        [
            "git",
            "-C",
            str(ROOT),
            "archive",
            "--format=tar.gz",
            f"--output={output.resolve() / 'before.tar.gz'}",
            baseline,
        ],
        check=True,
    )
    tracked = git("ls-files", "-z").split(b"\0")
    untracked = git("ls-files", "--others", "--exclude-standard", "-z").split(b"\0")
    additions = [
        name
        for name in untracked
        if name
        and name.decode().startswith(
            ("crates/", "proto/", "deploy/docker/supervisor-history/")
        )
        and (
            Path(name.decode()).suffix in (".rs", ".toml", ".proto")
            or name.decode() == "deploy/docker/supervisor-history/.keep"
        )
    ]
    with tarfile.open(output / "after.tar.gz", "w:gz") as archive:
        for raw in sorted(set(tracked + additions) - {b""}):
            name = raw.decode()
            path = ROOT / name
            if path.exists() or path.is_symlink():
                archive.add(path, arcname=name, recursive=False)
    with tarfile.open(output / "harness.tar.gz", "w:gz") as archive:
        for path in sorted(Path(__file__).parent.iterdir()):
            if path.is_file() and (
                path.suffix in (".py", ".sh", ".md")
                or path.name.startswith("Dockerfile")
            ):
                archive.add(path, arcname=path.name, recursive=False)
    manifest = {
        "before_commit": baseline,
        "after_commit": candidate,
        "after_dirty": bool(git("status", "--porcelain", "--untracked-files=no")),
        "included_untracked_sources": [name.decode() for name in additions],
        "archives": {
            name: hashlib.file_digest((output / name).open("rb"), "sha256").hexdigest()
            for name in ("before.tar.gz", "after.tar.gz", "harness.tar.gz")
        },
        "note": "Build from these archives, not a changing working tree. Untracked credentials and benchmark results are excluded.",
    }
    write(output / "sources.json", manifest)
    return manifest


def parse_kib(text):
    """Keep only kernel memory fields with explicit kB units; expose bytes."""
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0].endswith(":") and fields[2] == "kB":
            result[fields[0][:-1] + "_bytes"] = int(fields[1]) * 1024
    if not result:
        raise ValueError("No Linux memory fields found")
    return result


def capture(output, phase):
    # Imported only for commands which intentionally contact the selected cluster.
    import campaign as c

    pods = read_pods(c)
    records = []
    for pod in pods:
        for container in pod["spec"]["containers"]:
            name = container["name"]
            if name not in COMPONENTS:
                continue
            statuses = {
                s["name"]: s for s in pod["status"].get("containerStatuses", [])
            }
            status = statuses.get(name, {})
            if not status.get("ready") or not status.get("imageID"):
                raise ValueError(
                    f"Unready or unidentified memory target: {pod['metadata']['name']}/{name}"
                )

            def proc(path, pod_name=pod["metadata"]["name"], container_name=name):
                return c.kube(
                    "-n",
                    c.NAMESPACE,
                    "exec",
                    pod_name,
                    "-c",
                    container_name,
                    "--",
                    "/usr/local/bin/busybox",
                    "cat",
                    path,
                    timeout=30,
                ).stdout

            started = time.time()
            process_status = proc("/proc/1/status")
            if not re.search(r"^Name:\s+openshell", process_status, re.MULTILINE):
                raise ValueError(
                    "PID 1 is not the OpenShell process; shared PID namespaces need explicit process selection"
                )
            smaps = proc("/proc/1/smaps_rollup")
            records.append(
                {
                    "component": COMPONENTS[name],
                    "pod": pod["metadata"]["name"],
                    "uid": pod["metadata"]["uid"],
                    "container": name,
                    "node": pod["spec"].get("nodeName"),
                    "image": container["image"],
                    "image_id": status["imageID"],
                    "restarts": status.get("restartCount", 0),
                    "resources": container.get("resources", {}),
                    "started_at": started,
                    "finished_at": time.time(),
                    "status": parse_kib(process_status),
                    "smaps": parse_kib(smaps),
                    "raw_status": process_status,
                    "raw_smaps_rollup": smaps,
                }
            )
    if set(COMPONENTS.values()) - {r["component"] for r in records}:
        raise ValueError("Both gateway and supervisor targets are required")
    write(output, {"phase": phase, "context": c.CONTEXT, "records": records})


def read_pods(c):
    return [
        p
        for p in json.loads(
            c.kube(
                "-n",
                c.NAMESPACE,
                "get",
                "pods",
                "-l",
                "app.kubernetes.io/instance=openshell",
                "-o",
                "json",
            ).stdout
        )["items"]
        if not p["metadata"].get("deletionTimestamp")
    ]


def inventory(snapshot):
    return Counter(
        (r["component"], json.dumps(r["resources"], sort_keys=True))
        for r in snapshot["records"]
    )


def memory_samples(root, snapshot, summary):
    """Sum each sample before computing percentiles, including combined memory."""
    from logging_report import distribution

    targets = {(r["pod"], r["container"]): r for r in snapshot["records"]}
    metrics = {
        "container_memory_rss": "rss_mib",
        "container_memory_working_set_bytes": "working_set_mib",
        "container_memory_cache": "cache_mib",
    }
    values = defaultdict(list)
    window = summary["measurement_window"]
    for raw in (root / "resource-series.jsonl").read_text().splitlines():
        sample = json.loads(raw)
        if "error" in sample:
            raise ValueError("Failed resource sample")
        if not window["start"] <= sample["at"] <= window["end"]:
            continue
        observed = {}
        for pod in sample["pods"]:
            for container in pod["containers"]:
                target = targets.get((pod["name"], container["name"]))
                if target is None:
                    if container["name"] in COMPONENTS:
                        raise ValueError("Unexpected replica during measurement")
                    continue
                if (
                    pod["uid"] != target["uid"]
                    or container["restarts"] != target["restarts"]
                    or container["imageID"] != target["image_id"]
                    or container.get("resources") != target["resources"]
                ):
                    raise ValueError(
                        "Process identity, image, or resources changed during measurement"
                    )
                observed[(pod["name"], container["name"])] = target
        if observed.keys() != targets.keys():
            raise ValueError("Missing replica during measurement")
        current = {}
        for node in sample["nodes"]:
            for line in node["metrics"]:
                match = re.fullmatch(r"(\w+)\{(.*)\}\s+(\S+)(?:\s+\S+)?", line)
                if not match or match[1] not in metrics:
                    continue
                labels = dict(re.findall(r'(\w+)="([^"\\]*)"', match[2]))
                key = (labels.get("pod"), labels.get("container"))
                if key in targets:
                    series = (*key, metrics[match[1]])
                    value = float(match[3])
                    if not math.isfinite(value) or value < 0:
                        raise ValueError("Invalid memory gauge value")
                    current[series] = max(value, current.get(series, 0))
        if len(current) != len(targets) * len(metrics):
            raise ValueError("Missing per-container memory measurement")
        totals = defaultdict(float)
        for (pod, container, metric), value in current.items():
            component = targets[(pod, container)]["component"]
            mib = value / 1048576
            values[f"{component}/{pod}/{metric}"].append(mib)
            totals[f"{component}/total/{metric}"] += mib
            totals[f"combined/total/{metric}"] += mib
        for series, value in totals.items():
            values[series].append(value)
    if min((len(v) for v in values.values()), default=0) < 3:
        raise ValueError("Insufficient memory measurement samples")
    return {series: distribution(data) for series, data in sorted(values.items())}


def compare(before, after):
    """Reject unmatched runs; retain failed qualification as an explicit result."""
    contracts = [read(root / "memory-run.json") for root in (before, after)]
    for contract in contracts:
        if not re.fullmatch(r"[0-9a-f]{64}", contract.get("source_archive_sha256", "")):
            raise ValueError("Record the immutable source archive SHA256")
    for field in CONDITIONS:
        if field not in contracts[0] or field not in contracts[1]:
            raise ValueError(f"Missing comparison condition: {field}")
        if contracts[0][field] != contracts[1][field]:
            raise ValueError(f"Unmatched comparison condition: {field}")
    if contracts[0]["instrumentation"] != "none":
        raise ValueError(
            "Allocation-profiler runs cannot qualify normal memory footprint"
        )
    for field in ("sandboxes", "steady_seconds", "clients_per_sandbox", "log_readers"):
        if contracts[0][field] <= 0:
            raise ValueError(f"Invalid comparison condition: {field}")
    snapshots = [read(root / "memory-steady.json") for root in (before, after)]
    if any(s["phase"] != "steady" for s in snapshots):
        raise ValueError("Expected steady-state process snapshots")
    if inventory(snapshots[0]) != inventory(snapshots[1]):
        raise ValueError("Replica counts or component resource allocations differ")
    for snapshot, contract in zip(snapshots, contracts, strict=True):
        for record in snapshot["records"]:
            digest = contract.get(record["component"] + "_image_digest", "")
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest) or not record[
                "image_id"
            ].endswith(digest):
                raise ValueError(
                    "Observed image does not match the recorded build digest"
                )
    summaries = [read(root / "logging-summary.json") for root in (before, after)]
    if any(s["measurement_errors"] for s in summaries):
        raise ValueError("Resource measurements contain errors")
    qualifications = [
        read(root / "qualification-checks.json") for root in (before, after)
    ]
    memories = [
        memory_samples(root, snapshot, summary)
        for root, snapshot, summary in zip(
            (before, after), snapshots, summaries, strict=True
        )
    ]
    controlled_logs = all(
        contracts[0][field] is not None and contracts[0][field] > 0
        for field in ("log_rate_per_sandbox", "log_payload_bytes")
    )
    result = {
        "conditions": contracts[0],
        "sources": contracts,
        "qualified": controlled_logs
        and all(q.get("qualified") is True for q in qualifications),
        "log_input_controlled": controlled_logs,
        "qualification": qualifications,
        "components": {},
    }
    for component in ("gateway", "supervisor"):
        count = sum(r["component"] == component for r in snapshots[0]["records"])
        if count == 0:
            raise ValueError(f"No {component} replicas")
        values = {}
        for metric in ("rss_mib", "working_set_mib", "cache_mib", "cpu_cores"):
            old, new = [
                (s["resources"] if metric == "cpu_cores" else m)[
                    f"{component}/total/{metric}"
                ]
                for s, m in zip(summaries, memories, strict=True)
            ]
            values[metric] = {
                "before": old,
                "after": new,
                "p95_change": new["p95"] - old["p95"],
                "p95_change_percent": 100 * (new["p95"] / old["p95"] - 1)
                if old["p95"]
                else None,
            }
        result["components"][component] = {"replicas": count, "measurements": values}
    result["memory"] = memories
    result["combined_memory"] = {
        metric: {
            "before": memories[0][f"combined/total/{metric}"],
            "after": memories[1][f"combined/total/{metric}"],
            "p95_change": memories[1][f"combined/total/{metric}"]["p95"]
            - memories[0][f"combined/total/{metric}"]["p95"],
        }
        for metric in ("rss_mib", "working_set_mib", "cache_mib")
    }
    result["process_snapshots"] = snapshots
    result["note"] = (
        "Combined memory is summed per sample before calculating percentiles. Qualification requires declared controlled log input and the existing application/log API/no-drop gates; resource differences alone do not qualify logging. Unpaced service-exposure traffic alone is exploratory because log volume can differ with throughput."
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prepare_parser = sub.add_parser("prepare")
    prepare_parser.add_argument("--baseline-ref", required=True)
    prepare_parser.add_argument("--output", type=Path, required=True)
    capture_parser = sub.add_parser("capture")
    capture_parser.add_argument(
        "--phase",
        choices=("idle", "filled", "steady", "cooldown", "removed"),
        required=True,
    )
    capture_parser.add_argument("--output", type=Path, required=True)
    pair = sub.add_parser("compare")
    pair.add_argument("before", type=Path)
    pair.add_argument("after", type=Path)
    pair.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        print(json.dumps(prepare(args.output, args.baseline_ref), indent=2))
    elif args.command == "capture":
        capture(args.output, args.phase)
    else:
        result = compare(args.before, args.after)
        write(args.output, result)
        if not result["qualified"]:
            raise SystemExit(
                "Memory comparison saved; logging/application qualification failed"
            )


if __name__ == "__main__":
    main()
