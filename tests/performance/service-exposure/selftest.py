# SPDX-License-Identifier: Apache-2.0
"""Exercise Helm rendering and distributed verified-TLS load on loopback only."""

import csv
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml
from qualification import failure_counts, population_window

HERE = Path(__file__).resolve().parent


def command(args, **kwargs):
    result = subprocess.run(args, text=True, capture_output=True, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{args[:3]} failed:\n{result.stdout}\n{result.stderr}")
    return result


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    assert failure_counts([{"Error": "gaierror(-3)", "Occurrences": "2"}]) == {
        "dns": 2,
        "other": 0,
    }
    history = [
        {"Timestamp": str(i), "User Count": str(users)}
        for i, users in [(1, 4), (2, 3), (3, 4)]
    ]
    assert not population_window(history, 4)["continuous"]
    assert not population_window([], 4)["continuous"]
    assert population_window([history[0], history[2]], 4) == {
        "seconds": 2,
        "continuous": True,
    }
    assert not population_window(
        [history[0], {"Timestamp": "30", "User Count": "4"}], 4
    )["continuous"]
    for chart in ("chart", "chart-load"):
        flag = "proxyEnvoyConfig" if chart == "chart" else "locustfileSource"
        source = "envoy-proxy.yaml" if chart == "chart" else "locustfile.py"
        rendered = command(
            [
                "helm",
                "template",
                "ingress-perf",
                str(HERE / chart),
                "--set-file",
                f"{flag}={HERE / source}",
            ]
        ).stdout
        documents = [doc for doc in yaml.safe_load_all(rendered) if doc]
        assert any(doc["kind"] == "Deployment" for doc in documents)
        if chart == "chart-load":
            cm = next(
                d
                for d in documents
                if d["kind"] == "ConfigMap" and "locustfile.py" in d.get("data", {})
            )
            compile(cm["data"]["locustfile.py"], "rendered-locustfile", "exec")
        else:
            cm = next(
                d
                for d in documents
                if d["kind"] == "ConfigMap" and "envoy.yaml" in d.get("data", {})
            )
            assert yaml.safe_load(cm["data"]["envoy.yaml"])["static_resources"][
                "listeners"
            ]

    children = []
    with tempfile.TemporaryDirectory(prefix="openshell-exposure-selftest-") as tmp:
        directory = Path(tmp)
        command(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                str(directory / "key.pem"),
                "-out",
                str(directory / "ca.pem"),
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ]
        )
        ports = []
        while len(ports) < 4:
            candidate = port()
            if candidate not in ports:
                ports.append(candidate)
        routes = [
            {
                "workspace": "test",
                "sandbox": f"perf{i}",
                "routes": [
                    {
                        "service": service,
                        "url": f"https://127.0.0.1:{ports[i * 2 + j]}/",
                    }
                    for j, service in enumerate(("web", "api"))
                ],
            }
            for i in range(2)
        ]
        manifest = directory / "routes.json"
        manifest.write_text(json.dumps(routes))
        server = directory / "server.py"
        server.write_text("""import asyncio, ssl, sys
from pathlib import Path
from aiohttp import web
sys.path.insert(0, sys.argv[1])
from app import application
async def main():
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(sys.argv[2], sys.argv[3])
    for i,p in enumerate(sys.argv[5:]):
        runner=web.AppRunner(application(f"perf{i//2}", ["web","api"][i%2]))
        await runner.setup()
        await web.TCPSite(runner,"127.0.0.1",int(p),ssl_context=ctx).start()
    Path(sys.argv[4]).touch()
    await asyncio.Event().wait()
asyncio.run(main())
""")
        env = os.environ | {
            "ROUTES_FILE": str(manifest),
            "APP_CA": str(directory / "ca.pem"),
            "LOAD_RESULTS_DIR": str(directory),
            "LOAD_PROFILE": "mixed",
            "CLIENTS_PER_SANDBOX": "2",
        }
        try:
            ready = directory / "server.ready"
            children.append(
                subprocess.Popen(
                    [
                        sys.executable,
                        str(server),
                        str(HERE),
                        str(directory / "ca.pem"),
                        str(directory / "key.pem"),
                        str(ready),
                        *map(str, ports),
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
            )
            deadline = time.monotonic() + 15
            while not ready.exists():
                if children[0].poll() is not None:
                    raise RuntimeError(children[0].stderr.read().decode())
                if time.monotonic() >= deadline:
                    raise TimeoutError("Local workload did not become ready")
                time.sleep(0.05)
            command([sys.executable, str(HERE / "check.py")], env=env, timeout=30)
            master_port = port()
            common = [sys.executable, "-m", "locust", "-f", str(HERE / "locustfile.py")]
            master = subprocess.Popen(
                [
                    *common,
                    "--master",
                    "--master-bind-host",
                    "127.0.0.1",
                    "--master-bind-port",
                    str(master_port),
                    "--expect-workers",
                    "2",
                    "--expect-workers-max-wait",
                    "15",
                    "--headless",
                    "--users",
                    "4",
                    "--spawn-rate",
                    "4",
                    "--run-time",
                    "12s",
                    "--stop-timeout",
                    "5",
                    "--csv",
                    str(directory / "run"),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            children.append(master)
            time.sleep(1)
            for _ in range(2):
                children.append(
                    subprocess.Popen(
                        [
                            *common,
                            "--worker",
                            "--master-host",
                            "127.0.0.1",
                            "--master-port",
                            str(master_port),
                        ],
                        env=env,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                )
            output, _ = master.communicate(timeout=40)
            assert master.returncode == 0, output.decode()
            allocation = json.loads((directory / "allocation-full.json").read_text())
            assert allocation["counts"] == {"test/perf0": 2, "test/perf1": 2}
            rows = list(csv.DictReader((directory / "run_stats.csv").open()))
            total = next(row for row in rows if row["Name"] == "Aggregated")
            assert (
                int(total["Request Count"]) > 0 and int(total["Failure Count"]) == 0
            ), rows
            print(
                f"PASS: both Helm charts; measurement guards; all protocol preflights; two distributed workers, four balanced users, {total['Request Count']} verified-TLS operations without failures."
            )
        finally:
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
            for child in children:
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()


if __name__ == "__main__":
    main()
