# SPDX-License-Identifier: Apache-2.0
"""Validate established shared-host scale-out and active relay rollout draining.

Run with mise run e2e:kubernetes:gateway-session-migration. The gateway wrapper
owns the cluster/release and provides isolated CLI credentials and metadata.
"""

import contextlib
import json
import os
import re
import selectors
import shutil
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path


def run(args, **kwargs):
    return subprocess.run(
        args, check=True, text=True, capture_output=True, timeout=120, **kwargs
    ).stdout


def wait_for(description, check, timeout=180):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = check()
            if last:
                return last
        except (subprocess.SubprocessError, OSError) as error:
            last = getattr(error, "stderr", None) or str(error)
        time.sleep(1)
    raise AssertionError(f"Timed out waiting for {description}: {last}")


class Fleet:
    def __init__(self, stack):
        self.stack = stack
        self.namespace = os.environ["OPENSHELL_E2E_KUBE_NAMESPACE"]
        self.release = os.environ["OPENSHELL_E2E_KUBE_RELEASE"]
        self.cli = os.environ["OPENSHELL_BIN"]
        self.kubectl = [
            "kubectl",
            "--context",
            os.environ["OPENSHELL_E2E_KUBE_CONTEXT"],
        ]
        if os.environ.get("OPENSHELL_E2E_KUBECONFIG"):
            self.kubectl += ["--kubeconfig", os.environ["OPENSHELL_E2E_KUBECONFIG"]]
        self.kubectl += ["-n", self.namespace]
        self.forwards = {}
        self.aliases = {}

    def kube(self, *args):
        return run([*self.kubectl, *args])

    def pods(self):
        return json.loads(self.kube("get", "pods", "-o", "json"))["items"]

    def gateways(self, ready=True):
        return [
            pod["metadata"]["name"]
            for pod in self.pods()
            if pod["metadata"].get("labels", {}).get("app.kubernetes.io/name")
            == "openshell"
            and pod["metadata"].get("labels", {}).get("app.kubernetes.io/instance")
            == self.release
            and (
                not ready
                or (
                    not pod["metadata"].get("deletionTimestamp")
                    and any(
                        item["type"] == "Ready" and item["status"] == "True"
                        for item in pod.get("status", {}).get("conditions", [])
                    )
                )
            )
        ]

    def forward(self, pod, remote):
        key = (pod, remote)
        if key in self.forwards:
            return self.forwards[key]
        log = self.stack.enter_context(tempfile.TemporaryFile(mode="w+"))  # noqa: SIM115 - ExitStack owns the file.
        process = subprocess.Popen(
            [
                *self.kubectl,
                "port-forward",
                "--address=127.0.0.1",
                f"pod/{pod}",
                f":{remote}",
            ],
            stdout=log,
            stderr=log,
        )

        def stop():
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

        self.stack.callback(stop)

        def announced_port():
            if process.poll() is not None:
                raise AssertionError(f"Port-forward exited for {pod}:{remote}")
            log.seek(0)
            match = re.search(r"Forwarding from 127\.0\.0\.1:(\d+)", log.read())
            return int(match.group(1)) if match else None

        port = wait_for("port-forward", announced_port, 30)
        self.forwards[key] = port
        return port

    def command(self, pod, *args):
        if pod not in self.aliases:
            port = self.forward(pod, 8080)
            alias = f"migration-{pod}"
            base = Path(os.environ["XDG_CONFIG_HOME"]) / "openshell" / "gateways"
            destination = base / alias
            shutil.copytree(base / os.environ["OPENSHELL_GATEWAY"], destination)
            metadata = json.loads((destination / "metadata.json").read_text())
            metadata.update(
                name=alias,
                gateway_endpoint=f"https://127.0.0.1:{port}",
                gateway_port=port,
            )
            (destination / "metadata.json").write_text(json.dumps(metadata))
            self.aliases[pod] = alias
        env = dict(os.environ, OPENSHELL_GATEWAY=self.aliases[pod])
        return [self.cli, *args], env

    def call(self, pod, *args):
        command, env = self.command(pod, *args)
        return run(command, env=env)

    def exec(self, pod, sandbox, script):
        return self.call(
            pod,
            "sandbox",
            "exec",
            "--name",
            sandbox,
            "--no-tty",
            "--",
            "sh",
            "-c",
            script,
        )

    def distribution(self, replicas, sandboxes):
        pods = self.gateways()
        if len(pods) != replicas:
            return None
        counts = {}
        for pod in pods:
            port = self.forward(pod, 9090)
            with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/metrics", timeout=5
            ) as response:
                metrics = response.read().decode()
            counts[pod] = next(
                (
                    int(float(line.split()[-1]))
                    for line in metrics.splitlines()
                    if line.startswith("openshell_server_supervisor_sessions ")
                ),
                0,
            )
        if sum(counts.values()) == sandboxes and min(counts.values()) > 0:
            print(json.dumps({"session_distribution": counts}), flush=True)
            return counts
        return None

    def data_plane(self):
        return {
            pod["metadata"]["name"]: pod["metadata"]["uid"]
            for pod in self.pods()
            if pod["metadata"].get("labels", {}).get("openshell.ai/boundary-role")
            == "workload"
            or pod["metadata"].get("labels", {}).get("app.kubernetes.io/name")
            == "openshell-supervisor"
        }


def main():
    with contextlib.ExitStack() as stack:
        fleet = Fleet(stack)
        pod = wait_for("initial gateway", lambda: fleet.gateways() or None)[0]
        names = [f"mig-{int(time.time())}-{i}" for i in range(12)]
        before = {}
        try:
            for name in names:
                fleet.call(
                    pod,
                    "sandbox",
                    "create",
                    "--from",
                    "nvcr.io/nvidia/base/ubuntu:24.04",
                    "--detach",
                    "--name",
                    name,
                    "--",
                    "sh",
                    "-c",
                    "echo $$ > /sandbox/main.pid; exec sleep infinity",
                )
                before[name] = wait_for(
                    "sandbox readiness",
                    lambda name=name: fleet.exec(pod, name, "cat /sandbox/main.pid"),
                )
            wait_for("initial sessions", lambda: fleet.distribution(1, len(names)))
            identities = fleet.data_plane()
            for replicas in (2, 3):
                fleet.kube(
                    "scale", f"deployment/{fleet.release}", f"--replicas={replicas}"
                )
                wait_for(
                    f"established sessions on {replicas} gateways",
                    lambda replicas=replicas: fleet.distribution(replicas, len(names)),
                )

            original = set(fleet.gateways())
            streams = []
            for pod in original:
                command, env = fleet.command(
                    pod,
                    "sandbox",
                    "exec",
                    "--name",
                    names[0],
                    "--no-tty",
                    "--",
                    "sh",
                    "-c",
                    "echo stream-start; while [ ! -f /sandbox/release ]; do sleep 1; done; echo stream-finished",
                )
                process = subprocess.Popen(
                    command,
                    env=env,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                assert process.stdout is not None
                stack.callback(
                    lambda process=process: process.poll() is None and process.kill()
                )
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    assert selector.select(30), f"No initial output through {pod}"
                assert process.stdout.readline().strip() == "stream-start"
                streams.append(process)

            fleet.kube("rollout", "restart", f"deployment/{fleet.release}")

            def terminating_gateway():
                return next(
                    (
                        p["metadata"]["name"]
                        for p in fleet.pods()
                        if p["metadata"]["name"] in original
                        and p["metadata"].get("deletionTimestamp")
                    ),
                    None,
                )

            terminating = wait_for("an old gateway draining", terminating_gateway)
            replacement = wait_for(
                "a ready replacement",
                lambda: next(iter(set(fleet.gateways()) - original), None),
            )
            # Exceed the ten-second control-session cleanup budget. The old
            # process must remain alive specifically for its established relays.
            time.sleep(12)
            assert terminating in fleet.gateways(ready=False), (
                "Gateway exited with active streams"
            )
            fleet.exec(replacement, names[0], "touch /sandbox/release")
            for process in streams:
                stdout, stderr = process.communicate(timeout=45)
                assert process.returncode == 0 and "stream-finished" in stdout, (
                    stdout,
                    stderr,
                )
            fleet.kube(
                "rollout", "status", f"deployment/{fleet.release}", "--timeout=120s"
            )
            wait_for(
                "sessions after rollout", lambda: fleet.distribution(3, len(names))
            )
            pod = fleet.gateways()[0]
            for name in names:
                assert fleet.exec(pod, name, "cat /sandbox/main.pid") == before[name]
            assert fleet.data_plane() == identities, (
                "Workload or supervisor pods changed during gateway migration"
            )
            print(
                "PASS: scale-out migrated established sessions; rollout drained active local and peer relays; workload PIDs survived",
                flush=True,
            )
        finally:
            ready = fleet.gateways()
            if ready:
                for name in names:
                    with contextlib.suppress(subprocess.SubprocessError):
                        fleet.call(ready[0], "sandbox", "delete", name)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(error.stderr, flush=True)
        raise
