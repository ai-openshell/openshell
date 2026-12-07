# SPDX-License-Identifier: Apache-2.0
"""Orchestrate the configured shared-supervisor fleet; measured HTTP traffic runs only in Kubernetes.

Use `uv run --no-project campaign.py credentials|provision|snapshot`.
The credential directory is private and stays outside the checkout.
"""

import argparse
import base64
import hashlib
import json
import os
import ssl
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
# An explicit profile selects every cluster operation; no active-context fallback.
SETTINGS_PATH = Path(
    os.environ.get("EXPOSURE_CONFIG", HERE / "profiles/example.json")
).expanduser()
SETTINGS = json.loads(SETTINGS_PATH.read_text())
PRIVATE = Path(os.path.expandvars(SETTINGS["credential_directory"])).expanduser()
RESULTS = Path(os.path.expandvars(SETTINGS["results_directory"])).expanduser()
if not RESULTS.is_absolute():
    RESULTS = ROOT / RESULTS
CONTEXT = SETTINGS["context"]
KUBE = [
    "kubectl",
    "--kubeconfig",
    str(Path(os.path.expandvars(SETTINGS["kubeconfig"])).expanduser()),
    "--context",
    CONTEXT,
]
NAMESPACE = SETTINGS["namespace"]
LOAD_NAMESPACE = SETTINGS["load_namespace"]
WORKSPACES = SETTINGS["workspaces"]
PREFIX = SETTINGS["sandbox_prefix"]
os.umask(0o077)


def run(args, *, timeout=180, check=True, **kwargs):
    result = subprocess.run(
        args, text=True, capture_output=True, timeout=timeout, cwd="/tmp", **kwargs
    )
    if check and result.returncode:
        raise RuntimeError(f"{args[:5]} failed: {result.stderr[-2500:]}")
    return result


def kube(*args, **kwargs):
    return run([*KUBE, *args], **kwargs)


def credentials():
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    if PRIVATE.stat().st_mode & 0o077:
        raise RuntimeError("credential_directory must have mode 0700")
    for role in ("operator", "discovery"):
        bundle = json.loads(
            kube(
                "-n", NAMESPACE, "get", "secret", f"ingress-perf-{role}", "-o", "json"
            ).stdout
        )["data"]
        dest = PRIVATE / role
        dest.mkdir(mode=0o700, exist_ok=True)
        for key in ("ca.crt", "tls.crt", "tls.key"):
            (dest / key).write_bytes(base64.b64decode(bundle[key]))
    der = ssl.PEM_cert_to_DER_cert((PRIVATE / "discovery/tls.crt").read_text())
    print("Discovery certificate fingerprint:", hashlib.sha256(der).hexdigest())


def rpc(method, payload, role="operator", check=True):
    certs = PRIVATE / role
    result = run(
        [
            "grpcurl",
            "-cacert",
            str(certs / "ca.crt"),
            "-cert",
            str(certs / "tls.crt"),
            "-key",
            str(certs / "tls.key"),
            "-import-path",
            str(ROOT / "proto"),
            "-proto",
            "openshell.proto",
            "-d",
            "@",
            f"localhost:{SETTINGS['local_gateway_port']}",
            method,
        ],
        input=json.dumps(payload),
        check=check,
        timeout=600,
    )
    return result


def snapshot():
    # The API accepts one workspace per finite-grant request.
    combined = {"snapshot": {"routes": []}}
    for workspace in WORKSPACES:
        for attempt in range(10):
            result = rpc(
                "openshell.v1.ServiceDiscovery/GetServiceRouteSnapshot",
                {"workspaceScope": {"workspace": workspace}},
                role="discovery",
                check=False,
            )
            if result.returncode == 0:
                combined["snapshot"]["routes"].extend(
                    json.loads(result.stdout).get("snapshot", {}).get("routes", [])
                )
                break
            if not any(
                code in result.stderr for code in ("Unavailable", "ResourceExhausted")
            ):
                raise RuntimeError(result.stderr)
            time.sleep(min(attempt + 1, 3))
        else:
            raise RuntimeError(f"Discovery remained unavailable: {result.stderr}")
    return combined


def provision(
    count,
    _mode,
    workload_image,
    refresh_workload=False,
    provision_workers=4,
    start_index=0,
    indices=None,
):
    for workspace in WORKSPACES:
        result = rpc(
            "openshell.v1.OpenShell/CreateWorkspace", {"name": workspace}, check=False
        )
        if result.returncode and "alreadyexists" not in result.stderr.lower():
            raise RuntimeError(result.stderr)
    RESULTS.mkdir(parents=True, exist_ok=True)
    timeline_lock = threading.Lock()
    view_lock = threading.Lock()
    observed_routes = set()
    view_at = 0.0

    def route_visible(workspace, sandbox, service):
        nonlocal observed_routes, view_at
        # Share one full-view observation per second across provisioning workers.
        # Fetching a full growing snapshot per service adds quadratic API traffic.
        with view_lock:
            if time.monotonic() - view_at >= 1:
                observed_routes = {
                    (route["workspace"], route["sandbox"], route["name"])
                    for route in snapshot().get("snapshot", {}).get("routes", [])
                }
                view_at = time.monotonic()
            return (workspace, sandbox, service) in observed_routes

    def record(event):
        with timeline_lock, (RESULTS / "registration.jsonl").open("a") as output:
            output.write(json.dumps(event) + "\n")

    def provision_one(index):
        workspace = WORKSPACES[index % len(WORKSPACES)]
        name = f"{PREFIX}{index:03}"
        scope = {"workspace": workspace}
        found = rpc(
            "openshell.v1.OpenShell/GetSandbox",
            {"workspaceScope": scope, "name": name},
            check=False,
        )
        if found.returncode and "NotFound" not in found.stderr:
            raise RuntimeError(found.stderr)
        if found.returncode:
            if not workload_image:
                raise RuntimeError(
                    "New workload sandboxes require --workload-image built with perf:exposure:images workload"
                )
            start = time.time()
            driver = {
                "kubernetes": {
                    "pod": {
                        "runtime_class_name": f"{SETTINGS['runtime_class_prefix']}{workspace}"
                    }
                }
            }
            rpc(
                "openshell.v1.OpenShell/CreateSandbox",
                {
                    "workspaceScope": scope,
                    "name": name,
                    "spec": {
                        "template": {
                            "image": workload_image,
                            "driverConfig": driver,
                            "resources": {
                                "requests": {"cpu": "250m", "memory": "256Mi"},
                                "limits": {"cpu": "1", "memory": "512Mi"},
                            },
                        },
                        "command": [
                            "python",
                            "/usr/local/lib/openshell-perf/app.py",
                            name,
                        ],
                    },
                },
            )
            record(
                {
                    "sandbox": name,
                    "event": "create_ack",
                    "at": time.time(),
                    "seconds": time.time() - start,
                }
            )
        elif refresh_workload:
            if not workload_image:
                raise RuntimeError("--refresh-workload requires --workload-image")
            payload = {"workspaceScope": scope, "name": name}
            command = ["python", "/usr/local/lib/openshell-perf/app.py", name]
            current = json.loads(found.stdout)["sandbox"]

            def updated(sandbox):
                return (
                    sandbox["spec"]["template"]["image"] == workload_image
                    and sandbox["spec"].get("command") == command
                )

            if not updated(current):
                rpc("openshell.v1.OpenShell/StopSandbox", payload)
                for attempt in range(30):
                    current = json.loads(
                        rpc("openshell.v1.OpenShell/GetSandbox", payload).stdout
                    )["sandbox"]
                    if updated(current):
                        break
                    result = rpc(
                        "openshell.v1.SandboxUpdates/UpdateSandbox",
                        payload
                        | {
                            "image": workload_image,
                            "command": {"argv": command},
                            "expectedResourceVersion": current["metadata"][
                                "resourceVersion"
                            ],
                        },
                        check=False,
                    )
                    if result.returncode == 0:
                        break
                    if not any(
                        code in result.stderr for code in ("Aborted", "Unavailable")
                    ):
                        raise RuntimeError(result.stderr)
                    time.sleep(min(1 + attempt, 3))
                else:
                    raise RuntimeError(f"Workload update remained conflicted: {name}")
                rpc("openshell.v1.OpenShell/StartSandbox", payload)
            elif current.get("status", {}).get("phase") != "SANDBOX_PHASE_READY":
                rpc("openshell.v1.OpenShell/StartSandbox", payload)
        # Separate pod cold start from subsequent exposure/convergence measurement.
        pod = f"{workspace}--{name}"
        deadline = time.monotonic() + 300
        while kube("-n", NAMESPACE, "get", "pod", pod, check=False).returncode:
            if time.monotonic() > deadline:
                raise RuntimeError(f"Workload Pod {pod} did not appear")
            time.sleep(1)
        kube(
            "-n",
            NAMESPACE,
            "wait",
            f"pod/{pod}",
            "--for=condition=Ready",
            "--timeout=300s",
            timeout=310,
        )
        exposed_services = []
        for service, port in (("web", "8080"), ("api", "8081")):
            start = time.time()
            exposed = json.loads(
                rpc(
                    "openshell.v1.OpenShell/ExposeService",
                    {
                        "workspaceScope": scope,
                        "sandbox": name,
                        "targetPort": int(port),
                        "name": service,
                        "domain": True,
                    },
                ).stdout
            )
            assert exposed["url"] == exposed["applicationUrl"]
            assert not exposed.get("gatewayUrl")
            common = {
                "sandbox": name,
                "service": service,
                "workspace": workspace,
                "fresh_sandbox": bool(found.returncode),
            }
            record(
                common
                | {
                    "event": "expose_ack",
                    "at": time.time(),
                    "seconds": time.time() - start,
                }
            )
            exposed_services.append((service, exposed, start, common))
        # Submit the full service set before observing its final installation.
        # Waiting between writes observes an intermediate configuration that the
        # next exposure immediately replaces.
        for service, exposed, start, common in exposed_services:
            deadline = time.monotonic() + 120
            while not route_visible(workspace, name, service):
                if time.monotonic() > deadline:
                    raise RuntimeError(
                        f"Discovery did not publish {workspace}/{name}/{service}"
                    )
                time.sleep(0.25)
            record(
                common
                | {
                    "event": "discovery_visible",
                    "at": time.time(),
                    "seconds": time.time() - start,
                }
            )
            probe = """import json,sys,time,urllib.request,urllib.error
started=time.time()
deadline=time.monotonic()+120
attempts=0
while True:
 attempts+=1
 try:
  with urllib.request.urlopen(sys.argv[1],timeout=5) as response:
   identity=json.load(response)
  assert identity=={"sandbox":sys.argv[2],"service":sys.argv[3]}, identity
  print(json.dumps({"first_success_at":time.time(),"probe_started_at":started,"attempts":attempts}))
  break
 except (urllib.error.URLError,TimeoutError,ConnectionError):
  if time.monotonic()>deadline:raise
  time.sleep(0.1)
"""
            success = json.loads(
                kube(
                    "-n",
                    LOAD_NAMESPACE,
                    "exec",
                    "deployment/locust-master",
                    "--",
                    "python",
                    "-c",
                    probe,
                    exposed["url"],
                    name,
                    service,
                    timeout=140,
                ).stdout
            )
            record(
                common
                | success
                | {
                    "event": "first_success",
                    "at": time.time(),
                    "seconds": time.time() - start,
                }
            )
        print(f"{workspace}/{name} ready and exposed", flush=True)

    with ThreadPoolExecutor(max_workers=provision_workers) as workers:
        list(
            workers.map(
                provision_one,
                range(start_index, count)
                if indices is None
                else dict.fromkeys(indices),
            )
        )
    expected_names = {f"{PREFIX}{i:03}" for i in range(count)}
    deadline = time.monotonic() + 120
    while True:
        view = snapshot()
        routes = view.get("snapshot", {}).get("routes", [])
        selected = [r for r in routes if r["sandbox"] in expected_names]
        if len(selected) == 2 * count:
            break
        if time.monotonic() > deadline:
            raise RuntimeError(f"Only {len(selected)}/{2 * count} routes discovered")
        time.sleep(1)
    manifest = []
    for index in range(count):
        name = f"{PREFIX}{index:03}"
        subset = [r for r in selected if r["sandbox"] == name]
        manifest.append(
            {
                "sandbox": name,
                "workspace": subset[0]["workspace"],
                "routes": [
                    {"service": r["name"], "url": "https://" + r["hostname"] + "/"}
                    for r in subset
                ],
            }
        )
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / f"routes-{count}.json").write_text(json.dumps(manifest, indent=2))
    (RESULTS / f"discovery-{count}.json").write_text(json.dumps(view, indent=2))
    print(f"Captured {len(selected)} discovery routes for {count} sandboxes")


@contextmanager
def forwarded_gateway():
    PRIVATE.mkdir(mode=0o700, exist_ok=True)
    if PRIVATE.stat().st_mode & 0o077:
        raise RuntimeError("credential_directory must have mode 0700")
    with (PRIVATE / "port-forward.log").open("w") as log:
        forward = subprocess.Popen(
            [
                *KUBE,
                "-n",
                NAMESPACE,
                "port-forward",
                f"service/{SETTINGS['gateway_service']}",
                f"{SETTINGS['local_gateway_port']}:{SETTINGS['gateway_port']}",
            ],
            cwd="/tmp",
            stdout=log,
            stderr=log,
        )
        try:
            time.sleep(2)
            if forward.poll() is not None:
                raise RuntimeError("Gateway port-forward failed")
            yield
        finally:
            forward.terminate()
            forward.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("credentials", "provision", "snapshot"))
    parser.add_argument("--sandboxes", type=int, default=2)
    parser.add_argument("--mode", choices=("proxy",), default="proxy")
    parser.add_argument("--workload-image")
    parser.add_argument("--provision-workers", type=int, default=4)
    resume = parser.add_mutually_exclusive_group()
    resume.add_argument("--start-index", type=int, default=0)
    resume.add_argument(
        "--indices",
        type=int,
        nargs="+",
        help="Retry selected sandbox indices while requiring the complete fleet manifest",
    )
    parser.add_argument(
        "--refresh-workload",
        action="store_true",
        help="Stop/update/start the selected performance sandboxes",
    )
    args = parser.parse_args()
    if (
        args.sandboxes < 1
        or args.provision_workers < 1
        or not 0 <= args.start_index < args.sandboxes
    ):
        parser.error("Sandbox and provisioning worker counts must be positive")
    if args.indices is not None and any(
        index < 0 or index >= args.sandboxes for index in args.indices
    ):
        parser.error("Selected sandbox indices must be within the requested fleet")
    if args.action == "credentials":
        credentials()
        return
    with forwarded_gateway():
        if args.action == "snapshot":
            print(json.dumps(snapshot(), indent=2))
        else:
            provision(
                args.sandboxes,
                args.mode,
                args.workload_image,
                args.refresh_workload,
                args.provision_workers,
                args.start_index,
                args.indices,
            )


if __name__ == "__main__":
    main()
