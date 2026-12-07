# SPDX-License-Identifier: Apache-2.0
"""Measure route publication and withdrawal on a disposable canary under load."""

import argparse
import json
import time
import uuid

import campaign

PROBE = """import json,ssl,sys,time,urllib.error,urllib.request
url,sandbox,want=sys.argv[1:]
want=want=='present'
started=time.time()
deadline=time.monotonic()+90
consecutive=0
attempts=0
while True:
 attempts+=1
 try:
  with urllib.request.urlopen(url,timeout=5) as response:
   identity=json.load(response)
  assert identity=={'sandbox':sandbox,'service':'web'}, identity
  present=True
 except urllib.error.HTTPError as error:
  if error.code not in (404,502,503,504):raise
  present=False
 except urllib.error.URLError as error:
  if isinstance(error.reason,ssl.SSLCertVerificationError):raise
  present=False
 except (TimeoutError,ConnectionError):
  present=False
 consecutive=consecutive+1 if present==want else 0
 if consecutive >= (1 if want else 3):
  print(json.dumps({'probe_started_at':started,'observed_at':time.time(),'attempts':attempts}))
  break
 if time.monotonic()>deadline:raise RuntimeError('Route did not converge')
 time.sleep(0.25)
"""


def exercise(image, cycles, output):
    name = f"churn-{uuid.uuid4().hex[:8]}"
    scope = {"workspace": campaign.WORKSPACES[0]}
    sandbox = {"workspaceScope": scope, "name": name}
    route = {"workspaceScope": scope, "sandbox": name, "name": "web"}
    events = []

    def record(kind, start, **extra):
        event = {
            "event": kind,
            "sandbox": name,
            "at": time.time(),
            "seconds_since_mutation": time.time() - start,
        } | extra
        events.append(event)
        output.write_text(json.dumps(events, indent=2) + "\n")
        print(json.dumps(event), flush=True)

    def wait_discovery(present):
        deadline = time.monotonic() + 90
        while True:
            routes = campaign.snapshot().get("snapshot", {}).get("routes", [])
            found = [
                r
                for r in routes
                if r["workspace"] == campaign.WORKSPACES[0] and r["sandbox"] == name
            ]
            if bool(found) == present:
                return found
            if time.monotonic() > deadline:
                raise RuntimeError("Discovery did not converge")
            time.sleep(0.25)

    def probe(url, present):
        return json.loads(
            campaign.kube(
                "-n",
                campaign.LOAD_NAMESPACE,
                "exec",
                "deployment/locust-master",
                "--",
                "python",
                "-c",
                PROBE,
                url,
                name,
                "present" if present else "absent",
                timeout=110,
            ).stdout
        )

    created = False
    try:
        campaign.rpc(
            "openshell.v1.OpenShell/CreateSandbox",
            sandbox
            | {
                "spec": {
                    "template": {
                        "image": image,
                        "driverConfig": {
                            "kubernetes": {
                                "pod": {
                                    "runtime_class_name": f"{campaign.SETTINGS['runtime_class_prefix']}{campaign.WORKSPACES[0]}"
                                }
                            }
                        },
                        "resources": {
                            "requests": {"cpu": "250m", "memory": "256Mi"},
                            "limits": {"cpu": "1", "memory": "512Mi"},
                        },
                    },
                    "command": ["python", "/usr/local/lib/openshell-perf/app.py", name],
                }
            },
        )
        created = True
        deadline = time.monotonic() + 300
        pod = f"{campaign.WORKSPACES[0]}--{name}"
        while campaign.kube(
            "-n", campaign.NAMESPACE, "get", "pod", pod, check=False
        ).returncode:
            if time.monotonic() > deadline:
                raise RuntimeError("Canary Pod did not appear")
            time.sleep(1)
        campaign.kube(
            "-n",
            campaign.NAMESPACE,
            "wait",
            f"pod/{pod}",
            "--for=condition=Ready",
            "--timeout=300s",
            timeout=310,
        )
        for cycle in range(cycles):
            started = time.time()
            exposed = json.loads(
                campaign.rpc(
                    "openshell.v1.OpenShell/ExposeService",
                    route | {"targetPort": 8080, "domain": True},
                ).stdout
            )
            record("expose_ack", started, cycle=cycle)
            discovered = wait_discovery(True)
            assert discovered[0]["hostname"] == exposed["url"].split("/")[2]
            record("discovery_present", started, cycle=cycle)
            record("https_present", started, cycle=cycle, **probe(exposed["url"], True))
            started = time.time()
            campaign.rpc("openshell.v1.OpenShell/DeleteService", route)
            record("delete_ack", started, cycle=cycle)
            wait_discovery(False)
            record("discovery_absent", started, cycle=cycle)
            record("https_absent", started, cycle=cycle, **probe(exposed["url"], False))
    finally:
        if created:
            campaign.rpc("openshell.v1.OpenShell/DeleteSandbox", sandbox)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--cycles", type=int, default=3)
    args = parser.parse_args()
    if args.cycles < 1:
        parser.error("--cycles must be positive")
    output = (
        campaign.RESULTS
        / f"route-churn-{time.strftime('%Y%m%d-%H%M%S', time.gmtime())}.json"
    )
    with campaign.forwarded_gateway():
        exercise(args.image, args.cycles, output)
