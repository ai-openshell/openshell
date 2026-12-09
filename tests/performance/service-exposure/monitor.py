# SPDX-License-Identifier: Apache-2.0
"""Sample fleet identity, discovery ownership, and Pod restarts during a run."""

import argparse
import collections
import hashlib
import json
import time
from pathlib import Path

import campaign as c


def fleet():
    found = {}
    for workspace in c.WORKSPACES:
        token = ""
        while True:
            page = json.loads(
                c.rpc(
                    "openshell.v1.OpenShell/ListSandboxes",
                    {
                        "workspaceScope": {"workspace": workspace},
                        "pageSize": 500,
                        "pageToken": token,
                    },
                ).stdout
            )
            for sandbox in page.get("sandboxes", []):
                metadata = sandbox["metadata"]
                if not metadata["name"].startswith(c.PREFIX):
                    continue
                annotations = metadata.get("annotations", {})
                found[f"{workspace}/{metadata['name']}"] = {
                    "id": metadata["id"],
                    "phase": sandbox.get("status", {}).get("phase"),
                    "generation": annotations.get(
                        "internal.openshell.ai/runtime-generation"
                    ),
                    "auth_epoch": annotations.get("internal.openshell.ai/auth-epoch"),
                    "refresh_issued_at": annotations.get(
                        "internal.openshell.ai/refresh-issued-at"
                    ),
                }
            token = page.get("nextPageToken", "")
            if not token:
                break
    return found


def sample():
    routes = [
        r
        for r in c.snapshot()["snapshot"]["routes"]
        if r["sandbox"].startswith(c.PREFIX)
    ]
    # Expiry is a refresh hint; exclude it from installation/ownership identity.
    identities = sorted(
        (
            r["workspace"],
            r["sandbox"],
            r["name"],
            r["hostname"],
            r["endpoint"]["host"],
            r["endpoint"]["port"],
            r.get("installationVersion"),
            r.get("declarationRevision"),
        )
        for r in routes
    )
    pods = json.loads(c.kube("-n", c.NAMESPACE, "get", "pods", "-o", "json").stdout)[
        "items"
    ]
    return {
        "at": time.time(),
        "fleet": fleet(),
        "routes": len(routes),
        "route_identity_sha256": hashlib.sha256(
            json.dumps(identities).encode()
        ).hexdigest(),
        "routes_by_supervisor": dict(
            collections.Counter(r["endpoint"]["host"] for r in routes)
        ),
        "pods": [
            {
                "name": p["metadata"]["name"],
                "uid": p["metadata"]["uid"],
                "containers": [
                    {
                        "name": s["name"],
                        "restarts": s.get("restartCount", 0),
                        "last_state": s.get("lastState"),
                    }
                    for s in p["status"].get("containerStatuses", [])
                ],
            }
            for p in pods
            if p["metadata"].get("labels", {}).get("app.kubernetes.io/component")
            in ("gateway", "supervisor")
            or p["metadata"].get("labels", {}).get("app") == "ingress-perf-proxy"
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--seconds", type=int, default=4200)
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--stop-file", type=Path)
    args = parser.parse_args()
    if min(args.seconds, args.interval) < 1:
        parser.error("Durations must be positive")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + args.seconds
    # Use a second profile/local port when provisioning already owns a forward.
    with c.forwarded_gateway(), args.output.open("x") as output:
        while time.monotonic() < deadline and not (
            args.stop_file and args.stop_file.exists()
        ):
            try:
                row = sample()
            except Exception as error:
                row = {"at": time.time(), "error": str(error)}
            output.write(json.dumps(row) + "\n")
            output.flush()
            time.sleep(min(args.interval, max(0, deadline - time.monotonic())))


if __name__ == "__main__":
    main()
