# SPDX-License-Identifier: Apache-2.0
"""Run distributed Locust on the dedicated GKE pool and retrieve its evidence."""

import argparse
import csv
import hashlib
import io
import json
import math
import re
import time
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import campaign
from qualification import population_window

import telemetry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manifest",
        type=Path,
        help="Existing route manifest for another exposure integration",
    )
    parser.add_argument("--sandboxes", type=int, required=True)
    parser.add_argument("--clients", type=int, required=True)
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--worker-processes", type=int, default=1)
    parser.add_argument("--worker-heartbeat-seconds", type=int, default=3)
    parser.add_argument("--worker-traceback-seconds", type=int, default=0)
    parser.add_argument("--spawn-rate", type=int, default=250)
    parser.add_argument("--ramp-grace-seconds", type=int, default=90)
    parser.add_argument("--seconds", type=int, default=270)
    parser.add_argument(
        "--steady-seconds",
        type=int,
        help="Run this long after the expected ramp; overrides --seconds",
    )
    parser.add_argument("--profile", choices=("baseline", "mixed"), default="baseline")
    parser.add_argument(
        "--fault",
        choices=("discovery-isolation", "proxy-rollout"),
        help="Separate disruption run; begins after reaching the full user population",
    )
    parser.add_argument("--fresh-connection-percent", type=int, default=5)
    parser.add_argument(
        "--stream-seconds",
        type=float,
        default=1,
        help="Target duration of paced SSE and WebSocket sessions (0.1..60 seconds)",
    )
    controls = parser.add_mutually_exclusive_group()
    controls.add_argument(
        "--direct-supervisors",
        action="store_true",
        help="Control run: bypass the edge and proxy using discovered supervisor endpoints",
    )
    controls.add_argument(
        "--direct-proxy",
        action="store_true",
        help="Control run: reach the proxy's private Service, bypassing the Gateway/public path",
    )
    parser.add_argument(
        "--image", required=True, help="Locust image, preferably pinned by digest"
    )
    parser.add_argument(
        "--mode",
        default="proxy",
        help="Result label; deployment is selected separately with Helm",
    )
    args = parser.parse_args()
    if args.ramp_grace_seconds < 0:
        parser.error("--ramp-grace-seconds must be nonnegative")
    if args.direct_proxy and args.mode != "proxy":
        parser.error("--direct-proxy requires --mode proxy")
    if (
        any(
            value < 1
            for value in (
                args.sandboxes,
                args.clients,
                args.workers,
                args.worker_processes,
                args.worker_heartbeat_seconds,
                args.spawn_rate,
                args.seconds,
            )
        )
        or not 0 <= args.fresh_connection_percent <= 100
        or not 0.1 <= args.stream_seconds <= 60
        or args.worker_traceback_seconds < 0
    ):
        parser.error(
            "Counts/durations must be positive and fresh connection percent must be 0..100"
        )
    if args.steady_seconds is not None:
        if args.steady_seconds < 1:
            parser.error("--steady-seconds must be positive")
        args.seconds = (
            math.ceil(args.sandboxes * args.clients / args.spawn_rate)
            + args.steady_seconds
            + args.ramp_grace_seconds
        )
    if args.fault and (
        args.direct_supervisors
        or args.direct_proxy
        or args.mode != "proxy"
        or not args.steady_seconds
        or args.steady_seconds < 180
    ):
        parser.error("Fault runs need the proxy path and at least --steady-seconds 180")
    try:
        raise SystemExit(execute(args))
    finally:
        # Also stop workers after failed preflight, evidence collection, or timeout.
        try:
            campaign.run(
                [
                    "helm",
                    "--kubeconfig",
                    campaign.KUBE[2],
                    "--kube-context",
                    campaign.CONTEXT,
                    "upgrade",
                    "ingress-perf-load",
                    str(campaign.HERE / "chart-load"),
                    "-n",
                    campaign.LOAD_NAMESPACE,
                    "--reuse-values",
                    "--set",
                    "workerReplicas=0",
                ],
                timeout=60,
            )
        finally:
            if args.fault == "discovery-isolation":
                configure_fixture("proxyBlockDiscovery=false")


def configure_fixture(setting):
    campaign.run(
        [
            "helm",
            "--kubeconfig",
            campaign.KUBE[2],
            "--kube-context",
            campaign.CONTEXT,
            "upgrade",
            campaign.LOAD_NAMESPACE,
            str(campaign.HERE / "chart"),
            "-n",
            campaign.NAMESPACE,
            "--reuse-values",
            "--set",
            setting,
        ],
        timeout=60,
    )


def stop_master(master):
    """Let Locust flush evidence before the shell wrapper records its exit code."""
    campaign.kube(
        "-n",
        campaign.LOAD_NAMESPACE,
        "exec",
        "-i",
        master,
        "--",
        "python",
        "-",
        input="""import os,signal
from pathlib import Path
matches=[]
for path in Path('/proc').glob('[0-9]*/cmdline'):
 try: argv=path.read_bytes().split(b'\\0')
 except OSError: continue
 if len(argv)>1 and argv[1].endswith(b'/locust') and b'--master' in argv:
  matches.append(int(path.parent.name))
assert len(matches)==1, matches
os.kill(matches[0],signal.SIGINT)
""",
        timeout=30,
    )


def execute(args):
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
    path = args.mode
    if args.direct_supervisors:
        path = "supervisor-direct"
    elif args.direct_proxy:
        path = "proxy-private"
    run_id = f"{path}-{args.profile}{'-' + args.fault if args.fault else ''}-{args.sandboxes}x{args.clients}-{stamp}"
    output = campaign.RESULTS / run_id
    output.mkdir(parents=True)
    manifest = args.manifest or campaign.RESULTS / f"routes-{args.sandboxes}.json"
    routes = json.loads(manifest.read_text())
    assert len(routes) == args.sandboxes
    urls = [route["url"] for sandbox in routes for route in sandbox["routes"]]
    assert len(set(urls)) == len(urls), "Duplicate service URLs"
    assert all(
        urlsplit(url).scheme == "https" and urlsplit(url).hostname for url in urls
    )
    if campaign.SETTINGS.get("application_domain"):
        assert all(
            re.fullmatch(
                r"[a-z2-7]{16}\." + re.escape(campaign.SETTINGS["application_domain"]),
                urlsplit(url).hostname,
            )
            for url in urls
        )
    aliases = []
    if args.direct_supervisors:
        with campaign.forwarded_gateway():
            discovered = campaign.snapshot()
        endpoints = {
            (r["workspace"], r["sandbox"], r["name"]): r
            for r in discovered["snapshot"]["routes"]
        }
        grouped = defaultdict(set)
        for sandbox in routes:
            for route in sandbox["routes"]:
                current = endpoints[
                    (sandbox["workspace"], sandbox["sandbox"], route["service"])
                ]
                hostname = urlsplit(route["url"]).hostname
                assert hostname == current["hostname"]
                endpoint = current["endpoint"]
                grouped[endpoint["host"]].add(hostname)
                route["url"] = f"https://{hostname}:{endpoint['port']}/"
        aliases = [
            {"ip": address, "hostnames": sorted(hosts)}
            for address, hosts in grouped.items()
        ]
        manifest = output / "direct-routes.json"
        manifest.write_text(json.dumps(routes, indent=2))
        (output / "direct-discovery.json").write_text(json.dumps(discovered, indent=2))
    elif args.direct_proxy:
        service = json.loads(
            campaign.kube(
                "-n",
                campaign.NAMESPACE,
                "get",
                "service",
                "ingress-perf-proxy",
                "-o",
                "json",
            ).stdout
        )
        address = service["spec"]["clusterIP"]
        assert address and address != "None"
        port = next(p["port"] for p in service["spec"]["ports"] if p["name"] == "tls")
        hosts = []
        for sandbox in routes:
            for route in sandbox["routes"]:
                hostname = urlsplit(route["url"]).hostname
                hosts.append(hostname)
                route["url"] = f"https://{hostname}:{port}/"
        aliases = [{"ip": address, "hostnames": hosts}]
        manifest = output / "private-proxy-routes.json"
        manifest.write_text(json.dumps(routes, indent=2))
        (output / "proxy-service.json").write_text(json.dumps(service, indent=2))
    (output / "routes.json").write_text(json.dumps(routes, indent=2) + "\n")
    (output / "generator-source.py").write_text(
        (campaign.HERE / "locustfile.py").read_text()
    )
    (output / "suite-source-sha256.json").write_text(
        json.dumps(
            {
                str(p.relative_to(campaign.HERE)): hashlib.sha256(
                    p.read_bytes()
                ).hexdigest()
                for p in campaign.HERE.rglob("*")
                if p.is_file()
                and p.suffix in (".py", ".yaml")
                and "evidence" not in p.parts
            },
            indent=2,
        )
    )
    params = {
        k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()
    } | {
        "run_id": run_id,
        "started_at": time.time(),
        "route_manifest": str(manifest),
        "route_manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        "source_commit": campaign.run(
            ["git", "-C", str(campaign.ROOT), "rev-parse", "HEAD"]
        ).stdout.strip(),
        "source_dirty": bool(
            campaign.run(
                [
                    "git",
                    "-C",
                    str(campaign.ROOT),
                    "status",
                    "--porcelain",
                    "--untracked-files=no",
                ]
            ).stdout.strip()
        ),
        "context": campaign.CONTEXT,
        "statistics_include_ramp": True,
        "automatic_stats_reset": False,
    }
    (output / "parameters.json").write_text(json.dumps(params, indent=2))
    helm = [
        "helm",
        "--kubeconfig",
        campaign.KUBE[2],
        "--kube-context",
        campaign.CONTEXT,
    ]
    deployed = campaign.run(
        [
            *helm,
            "upgrade",
            "--install",
            "ingress-perf-load",
            str(campaign.HERE / "chart-load"),
            "-n",
            campaign.LOAD_NAMESPACE,
            "--create-namespace",
            "--set-file",
            f"routeManifest={manifest}",
            "--set",
            f"workers={args.workers}",
            "--set-file",
            f"locustfileSource={campaign.HERE / 'locustfile.py'}",
            "--set-json",
            f"nodeSelector={json.dumps(campaign.SETTINGS['load_node_selector'])}",
            "--set-json",
            f"tolerations={json.dumps(campaign.SETTINGS['load_tolerations'])}",
            "--set",
            f"workerProcesses={args.worker_processes}",
            "--set",
            f"workerHeartbeatLiveness={args.worker_heartbeat_seconds}",
            "--set",
            f"workerTracebackSeconds={args.worker_traceback_seconds}",
            "--set",
            "workerReplicas=0",
            "--set",
            f"clientsPerSandbox={args.clients}",
            "--set",
            f"users={args.sandboxes * args.clients}",
            "--set",
            f"spawnRate={args.spawn_rate}",
            "--set",
            f"duration={args.seconds}s",
            "--set",
            f"run={run_id}",
            "--set",
            f"profile={args.profile}",
            "--set",
            f"freshConnectionPercent={args.fresh_connection_percent}",
            "--set",
            f"streamSeconds={args.stream_seconds}",
            "--set-json",
            f"hostAliases={json.dumps(aliases)}",
            *(
                [
                    "--set-json",
                    f"masterResources={json.dumps(campaign.SETTINGS['load_master_resources'])}",
                ]
                if "load_master_resources" in campaign.SETTINGS
                else []
            ),
            *(["--set-string", f"image={args.image}"] if args.image else []),
            "--wait",
            "--timeout",
            "5m",
        ],
        timeout=320,
    )
    (output / "helm.txt").write_text(deployed.stdout)
    verified = campaign.kube(
        "-n",
        campaign.LOAD_NAMESPACE,
        "exec",
        "-i",
        "deployment/locust-master",
        "--",
        "python",
        "-",
        input=(campaign.HERE / "check.py").read_text(),
        timeout=max(180, args.sandboxes),
        check=False,
    )
    (output / "tls-and-identity-check.txt").write_text(
        verified.stdout + verified.stderr
    )
    if verified.returncode:
        raise RuntimeError(f"TLS/identity preflight failed; see {output}")
    telemetry.capture(output, "before")
    campaign.run(
        [
            *helm,
            "upgrade",
            "ingress-perf-load",
            str(campaign.HERE / "chart-load"),
            "-n",
            campaign.LOAD_NAMESPACE,
            "--reuse-values",
            "--set",
            f"workerReplicas={args.workers}",
            "--wait",
            "--timeout",
            "5m",
        ],
        timeout=320,
    )
    pods = json.loads(
        campaign.kube("-n", campaign.LOAD_NAMESPACE, "get", "pods", "-o", "json").stdout
    )["items"]
    nodes = json.loads(campaign.kube("get", "nodes", "-o", "json").stdout)["items"]
    labels = {node["metadata"]["name"]: node["metadata"]["labels"] for node in nodes}
    pods = [
        p
        for p in pods
        if p["metadata"].get("labels", {}).get("app") == "ingress-perf-locust"
        and not p["metadata"].get("deletionTimestamp")
    ]
    assert len(pods) == args.workers + 1
    assert all(
        all(
            labels[pod["spec"]["nodeName"]].get(k) == v
            for k, v in campaign.SETTINGS["load_node_selector"].items()
        )
        for pod in pods
    )
    (output / "placement.json").write_text(
        json.dumps(
            [
                {
                    "pod": p["metadata"]["name"],
                    "node": p["spec"]["nodeName"],
                    "image": p["status"]
                    .get("containerStatuses", [{}])[0]
                    .get("imageID"),
                }
                for p in pods
            ],
            indent=2,
        )
    )
    master = next(
        p["metadata"]["name"]
        for p in pods
        if p["metadata"]["labels"]["role"] == "master"
    )
    deadline = time.monotonic() + args.seconds + 600
    fault_started = None
    fault_restored = False
    stopped_early = False
    while True:
        result = campaign.kube(
            "-n",
            campaign.LOAD_NAMESPACE,
            "exec",
            master,
            "--",
            "cat",
            "/results/exit-code",
            check=False,
        )
        if result.returncode == 0:
            break
        if time.monotonic() > deadline:
            raise RuntimeError(f"Locust did not finish; inspect {master}")
        missing = campaign.kube(
            "-n",
            campaign.LOAD_NAMESPACE,
            "exec",
            master,
            "--",
            "grep",
            "-c",
            "setting state to missing",
            "/results/locust.log",
            check=False,
        )
        if (
            not stopped_early
            and missing.stdout.strip().isdigit()
            and int(missing.stdout)
        ):
            # Reassigning users after a lost heartbeat can overshoot the target
            # population. Preserve this diagnostic and stop before it cascades.
            stop_master(master)
            stopped_early = True
            (output / "stopped-early.json").write_text(
                json.dumps(
                    {
                        "at": time.time(),
                        "reason": "Locust worker heartbeat lost",
                    }
                )
            )
            continue
        if args.fault and not stopped_early:
            if fault_started is None:
                progress = campaign.kube(
                    "-n",
                    campaign.LOAD_NAMESPACE,
                    "exec",
                    master,
                    "--",
                    "cat",
                    "/results/run_stats_history.csv",
                    check=False,
                )
                rows = (
                    list(csv.DictReader(io.StringIO(progress.stdout)))
                    if progress.returncode == 0
                    else []
                )
                if any(
                    (row.get("User Count") or "").isdigit()
                    and int(row["User Count"]) == args.sandboxes * args.clients
                    for row in rows
                ):
                    configure_fixture(
                        "proxyBlockDiscovery=true"
                        if args.fault == "discovery-isolation"
                        else f"proxyRollout={run_id}"
                    )
                    fault_started = time.monotonic()
                    (output / "fault.json").write_text(
                        json.dumps({"kind": args.fault, "started_at": time.time()})
                    )
            elif (
                args.fault == "discovery-isolation"
                and not fault_restored
                and time.monotonic() - fault_started >= 90
            ):
                configure_fixture("proxyBlockDiscovery=false")
                fault_restored = True
                event = json.loads((output / "fault.json").read_text())
                event["restored_at"] = time.time()
                (output / "fault.json").write_text(json.dumps(event, indent=2))
        with (output / "resources.jsonl").open("a") as metrics:
            for namespace in (
                campaign.NAMESPACE,
                campaign.LOAD_NAMESPACE,
                campaign.SETTINGS["edge_namespace"],
            ):
                top = campaign.kube(
                    "top", "pods", "-n", namespace, "--no-headers", check=False
                )
                metrics.write(
                    json.dumps(
                        {"at": time.time(), "namespace": namespace, "top": top.stdout}
                    )
                    + "\n"
                )
        autoscalers = campaign.kube(
            "-n", campaign.NAMESPACE, "get", "hpa", "-o", "json", check=False
        )
        if autoscalers.returncode == 0:
            with (output / "autoscaling.jsonl").open("a") as history:
                history.write(
                    json.dumps(
                        {
                            "at": time.time(),
                            "hpas": json.loads(autoscalers.stdout)["items"],
                        }
                    )
                    + "\n"
                )
        time.sleep(10)
    campaign.kube(
        "-n",
        campaign.LOAD_NAMESPACE,
        "cp",
        "--retries=3",
        f"{master}:/results",
        str(output / "locust"),
    )
    telemetry.capture(output, "after")
    worker_logs = campaign.kube(
        "-n",
        campaign.LOAD_NAMESPACE,
        "logs",
        "deployment/locust-worker",
        "--all-pods=true",
        "--prefix",
        "--tail=1000",
        check=False,
        timeout=60,
    )
    (output / "workers.log").write_text(worker_logs.stdout)
    params.update(finished_at=time.time(), exit_code=int(result.stdout.strip()))
    params["stopped_early"] = stopped_early
    if args.fault:
        params["fault_started"] = fault_started is not None
        params["fault_restored_during_run"] = (
            fault_restored if args.fault == "discovery-isolation" else None
        )
        if (
            fault_started is None
            or (args.fault == "discovery-isolation" and not fault_restored)
        ) and params["exit_code"] == 0:
            params["exit_code"] = 2
    if args.mode == "proxy" and not args.direct_supervisors:
        logs = campaign.kube(
            "-n",
            campaign.NAMESPACE,
            "logs",
            "deployment/ingress-perf-proxy",
            "--all-pods=true",
            "--since=1h",
            check=False,
            timeout=30,
        )
        (output / "proxy.log").write_text(logs.stdout)
    history = list(csv.DictReader((output / "locust/run_stats_history.csv").open()))
    params["peak_users"] = max(int(row["User Count"]) for row in history)
    params["missing_worker_events"] = (
        (output / "locust/locust.log").read_text().count("setting state to missing")
    )
    window = population_window(history, args.sandboxes * args.clients)
    params["observed_full_population_seconds"] = window["seconds"]
    params["continuous_full_population"] = window["continuous"]
    params["measurement"] = (
        "Includes ramp; operation latency includes full bodies/streams"
    )
    params["generator_cpu_warning_events"] = (
        (output / "locust/locust.log").read_text().count("CPU usage above")
    )
    allocation_file = output / "locust/allocation-full.json"
    allocation = (
        json.loads(allocation_file.read_text()) if allocation_file.exists() else {}
    )
    expected = {f"{row['workspace']}/{row['sandbox']}": args.clients for row in routes}
    params["user_allocation_verified"] = (
        allocation.get("counts") == expected
        and allocation.get("active_clients") == args.sandboxes * args.clients
    )
    params["master_cpu_warning_events"] = (
        (output / "locust/locust.log").read_text().count("CPU usage above")
    )
    params["worker_cpu_warning_events"] = (
        (output / "locust/locust.log").read_text().count("exceeded cpu threshold")
    )
    params["population_valid"] = (
        params["user_allocation_verified"]
        and window["continuous"]
        and params["peak_users"] == args.sandboxes * args.clients
        and params["missing_worker_events"] == 0
    )
    params["duration_valid"] = (
        args.steady_seconds is None
        or params["observed_full_population_seconds"] >= args.steady_seconds - 5
    )
    if (not params["population_valid"] or not params["duration_valid"]) and params[
        "exit_code"
    ] == 0:
        params["exit_code"] = 2
    (output / "parameters.json").write_text(json.dumps(params, indent=2))
    print(run_id, "Locust exit", params["exit_code"], flush=True)
    print((output / "locust/run_stats.csv").read_text(), flush=True)
    return params["exit_code"]


if __name__ == "__main__":
    main()
