# SPDX-License-Identifier: Apache-2.0
"""Validate existing log APIs through each gateway while exposure load runs."""

import argparse
import json
import subprocess
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path

import campaign as c
import monitor


@contextmanager
def gateway_forward(pod, port):
    with (c.PRIVATE / f"logging-{port}.log").open("w") as log:
        process = subprocess.Popen(
            [*c.KUBE, "-n", c.NAMESPACE, "port-forward", f"pod/{pod}", f"{port}:8080"],
            cwd="/tmp",
            stdout=log,
            stderr=log,
        )
        try:
            time.sleep(2)
            if process.poll() is not None:
                raise RuntimeError(f"Port-forward failed for {pod}")
            yield f"localhost:{port}"
        finally:
            process.terminate()
            process.wait(timeout=10)


def decode_messages(text):
    decoder = json.JSONDecoder()
    messages = []
    while text.strip():
        value, end = decoder.raw_decode(text.lstrip())
        messages.append(value)
        text = text.lstrip()[end:]
    return messages


class Client:
    def __init__(self, endpoint, role="operator"):
        self.endpoint = endpoint
        self.role = role

    def command(self, method, payload, seconds=15):
        certs = c.PRIVATE / self.role
        return [
            "grpcurl",
            "-max-time",
            str(seconds),
            "-cacert",
            str(certs / "ca.crt"),
            "-cert",
            str(certs / "tls.crt"),
            "-key",
            str(certs / "tls.key"),
            "-import-path",
            str(c.ROOT / "proto"),
            "-proto",
            "openshell.proto",
            "-d",
            json.dumps(payload),
            self.endpoint,
            f"openshell.v1.OpenShell/{method}",
        ]

    def request(self, method, payload, seconds=15, denied=False):
        start = time.monotonic()
        result = subprocess.run(
            self.command(method, payload, seconds),
            cwd="/tmp",
            text=True,
            capture_output=True,
            timeout=seconds + 10,
        )
        if denied:
            assert result.returncode and "PermissionDenied" in result.stderr, (
                result.stderr
            )
        elif result.returncode:
            raise RuntimeError(f"{method}: {result.stderr[-1000:]}")
        return decode_messages(result.stdout), time.monotonic() - start

    def watch(self, payload, seconds=8, on_event=None):
        start = time.monotonic()
        events = []
        first = None
        with subprocess.Popen(
            self.command("WatchSandbox", payload, seconds),
            cwd="/tmp",
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as process:
            pending = ""
            try:
                for line in process.stdout:
                    pending += line
                    if len(pending) > 1024 * 1024:
                        raise RuntimeError("Oversized log API response")
                    try:
                        event = json.loads(pending)
                    except json.JSONDecodeError:
                        continue
                    if first is None:
                        first = time.monotonic() - start
                    event["_received_at"] = time.time()
                    events.append(event)
                    if on_event is not None:
                        on_event(event)
                    pending = ""
                    if len(events) > 10000:
                        raise RuntimeError("Log probe exceeded event limit")
                error = process.stderr.read()
                process.wait(timeout=10)
                if process.returncode and "DeadlineExceeded" not in error:
                    raise RuntimeError(f"WatchSandbox: {error[-1000:]}")
                if pending.strip():
                    raise RuntimeError("Truncated watch JSON")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=10)
        return events, first


def payload_for(key):
    workspace, sandbox = key.split("/", 1)
    return {"workspaceScope": {"workspace": workspace}, "sandbox": sandbox}


def is_live(record, legacy_provenance=False):
    return record.get("provenance") == "SANDBOX_LOG_PROVENANCE_LIVE" or (
        legacy_provenance and "provenance" not in record
    )


def dns_denials(records, sandbox_id, marker, legacy_provenance=False):
    message = f"NET:REFUSE [MED] DENIED {marker}.invalid [reason:policy_dns_ineligible]"
    matching = [record for record in records if record.get("message") == message]
    assert matching, "Expected OCSF DNS policy denial missing"
    for record in matching:
        assert record.get("sandboxId") == sandbox_id, "Cross-sandbox OCSF event"
        assert record.get("source") == "sandbox" and record.get("target") == "ocsf"
        assert record.get("level") == "OCSF"
        assert is_live(record, legacy_provenance), "Expected live OCSF event"
        assert datetime.fromisoformat(record["eventTime"]).tzinfo is not None
    return matching


def check_stream_history(client, payload, records):
    replies, _ = client.request(
        "GetSandboxLogs", payload | {"sources": ["sandbox"], "lines": 200}
    )
    history_records = replies[0].get("logs", [])
    assert all(record in history_records for record in records), (
        "OCSF stream/history record mismatch"
    )


def history(client, key, sandbox_id, allow_recovered=False, legacy_provenance=False):
    payload = payload_for(key)
    replies, elapsed = client.request("GetSandboxLogs", payload | {"lines": 20})
    records = replies[0].get("logs", [])
    assert 0 < len(records) <= 20, f"No history for {key} through {client.endpoint}"
    assert all(r["sandboxId"] == sandbox_id for r in records), "Cross-sandbox log leak"
    assert all(r.get("source") in ("sandbox", "gateway") for r in records)
    allowed = {"SANDBOX_LOG_PROVENANCE_LIVE"}
    if allow_recovered:
        allowed.add("SANDBOX_LOG_PROVENANCE_RECOVERED_UNVERIFIED")
    assert all(
        r.get("provenance") in allowed or is_live(r, legacy_provenance) for r in records
    ), "Unexpected log provenance"
    times = [datetime.fromisoformat(r["eventTime"]) for r in records]
    regressions = [(a - b).total_seconds() for a, b in pairwise(times) if a > b]
    return {
        "kind": "history",
        "sandbox": key,
        "gateway": client.endpoint,
        "seconds": elapsed,
        "records": len(records),
        "provenance_counts": dict(
            Counter(r.get("provenance", "ABSENT_LEGACY") for r in records)
        ),
        "buffer_total": replies[0].get("bufferTotal", 0),
        "event_time_regressions": len(regressions),
        "max_event_time_regression_seconds": max(regressions, default=0),
    }


def trigger(client, payload, marker):
    script = (
        "import socket\n"
        "try:\n"
        f" socket.create_connection(('{marker}.invalid',80),timeout=2).close()\n"
        "except OSError: pass\n"
    )
    events, _ = client.request(
        "ExecSandbox",
        payload
        | {
            "command": ["python", "-c", script],
            "noLoginShell": True,
            "executionTimeout": "10s",
        },
        seconds=15,
    )
    exits = [e["exit"] for e in events if "exit" in e]
    assert len(exits) == 1 and int(exits[0].get("exitCode", 0)) == 0, events


def exercise(clients, key, sandbox_id, allow_recovered=False, legacy_provenance=False):
    payload = payload_for(key)
    client, peer = clients
    # Source/time/level filters must be applied without changing the public API.
    for extra in (
        {"sources": ["absent-performance-source"]},
        {"sinceTime": "2100-01-01T00:00:00Z"},
    ):
        replies, _ = client.request("GetSandboxLogs", payload | extra)
        assert not replies[0].get("logs"), (key, extra)
    sandbox_only, _ = client.request(
        "GetSandboxLogs", payload | {"sources": ["sandbox"], "lines": 20}
    )
    # Both implementations select the bounded tail before applying filters.
    # A gateway-only tail legitimately has no sandbox-source matches.
    assert all(r.get("source") == "sandbox" for r in sandbox_only[0].get("logs", []))
    replies, _ = client.request("GetSandboxLogs", payload | {"minLevel": "ERROR"})
    assert all(r.get("level") in ("ERROR", "OCSF") for r in replies[0].get("logs", []))
    Client(client.endpoint, "discovery").request("GetSandboxLogs", payload, denied=True)
    watch = payload | {
        "followLogs": True,
        "followEvents": True,
        "logTailLines": 20,
        "eventTail": 20,
    }
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(client.watch, watch, 10)
        time.sleep(2)
        marker = "logging-probe-" + uuid.uuid4().hex
        triggered_at = time.time()
        trigger(peer, payload, marker)
        events, first = future.result(timeout=25)
    assert not any("warning" in e for e in events), "Watch reported a delivery gap"
    cursors = [e["cursor"] for e in events if e.get("cursor")]
    assert cursors and cursors == sorted(set(cursors)), "Duplicate or unordered cursor"
    matching = [
        e
        for e in events
        if e.get("log", {}).get("source") == "sandbox"
        and e["log"].get("level") == "OCSF"
        and is_live(e["log"], legacy_provenance)
        and marker in json.dumps(e["log"])
    ]
    assert matching, f"Known live supervisor event missing for {key}"
    assert all(e["log"]["sandboxId"] == sandbox_id for e in matching)
    denials = dns_denials(
        [e["log"] for e in matching], sandbox_id, marker, legacy_provenance
    )
    check_stream_history(peer, payload, denials)
    # Resume via the other gateway: the same supervisor owns the cursor space.
    cursor = cursors[-1]
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(peer.watch, watch | {"resumeAfterCursor": cursor}, 10)
        time.sleep(2)
        marker2 = "logging-resume-" + uuid.uuid4().hex
        trigger(client, payload, marker2)
        resumed, _ = future.result(timeout=25)
    resumed_cursors = [e["cursor"] for e in resumed if e.get("cursor")]
    assert resumed_cursors and all(c > cursor for c in resumed_cursors)
    assert resumed_cursors == sorted(set(resumed_cursors))
    assert not any("warning" in e for e in resumed)
    assert any(
        e.get("log", {}).get("source") == "sandbox"
        and e["log"].get("level") == "OCSF"
        and is_live(e["log"], legacy_provenance)
        and marker2 in json.dumps(e["log"])
        for e in resumed
    )
    resumed_denials = dns_denials(
        [e["log"] for e in resumed if "log" in e],
        sandbox_id,
        marker2,
        legacy_provenance,
    )
    check_stream_history(client, payload, resumed_denials)
    histories = [
        history(connection, key, sandbox_id, allow_recovered, legacy_provenance)
        for connection in clients
    ]
    return {
        "kind": "follow_resume",
        "history_checks": histories,
        "sandbox": key,
        "first_record_seconds": first,
        "triggered_at": triggered_at,
        "events": len(events),
        "resumed_events": len(resumed),
        "live_marker_seen": True,
        "live_marker_latency_seconds": min(e["_received_at"] for e in matching)
        - triggered_at,
        "cross_gateway_resume": client.endpoint != peer.endpoint,
        "ocsf_dns_denial": denials[0],
        "resumed_ocsf_dns_denial": resumed_denials[0],
        "ocsf_stream_history_consistent": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=int, default=900)
    parser.add_argument("--interval", type=int, default=30)
    parser.add_argument("--sandboxes", type=int, default=50)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument(
        "--history-workers",
        type=int,
        default=1,
        help="Concurrent initial history requests (1..32; default: 1)",
    )
    parser.add_argument(
        "--follow-sandbox",
        action="append",
        default=[],
        help="Pin one workspace/name follower; repeat exactly --samples times",
    )
    parser.add_argument(
        "--history-samples",
        type=int,
        help="Limit initial history checks to this many spread-out sandboxes (default: all)",
    )
    parser.add_argument(
        "--legacy-provenance",
        action="store_true",
        help="Baseline only: accept absent provenance from the pre-redesign API",
    )
    parser.add_argument(
        "--owner-local",
        action="store_true",
        help="Pin reads/resume to a gateway with sandbox records; use on both sides of footprint comparisons",
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--stop-file", type=Path)
    parser.add_argument(
        "--allow-recovered-history",
        action="store_true",
        help="Accept labelled recovered history after a prior handoff; new markers must be live",
    )
    args = parser.parse_args()
    assert min(args.seconds, args.interval, args.sandboxes, args.samples) > 0
    if args.history_samples is not None and args.history_samples < 1:
        parser.error("--history-samples must be positive")
    if args.follow_sandbox and (
        len(args.follow_sandbox) != args.samples
        or len(set(args.follow_sandbox)) != args.samples
    ):
        parser.error(
            "--follow-sandbox requires exactly --samples distinct workspace/name values"
        )
    if not 1 <= args.history_workers <= 32:
        parser.error("--history-workers must be between 1 and 32")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    pods = json.loads(
        c.kube(
            "-n",
            c.NAMESPACE,
            "get",
            "pods",
            "-l",
            "app.kubernetes.io/instance=openshell,app.kubernetes.io/name=openshell",
            "-o",
            "json",
        ).stdout
    )["items"]
    gateways = sorted(
        p["metadata"]["name"]
        for p in pods
        if not p["metadata"].get("deletionTimestamp")
    )
    assert len(gateways) == 2, gateways
    with ExitStack() as stack, args.output.open("x") as output:
        clients = [
            Client(stack.enter_context(gateway_forward(p, 28920 + i)))
            for i, p in enumerate(gateways)
        ]
        c.SETTINGS["local_gateway_port"] = 28920
        fleet = monitor.fleet()
        assert len(fleet) == args.sandboxes and all(
            s["phase"] == "SANDBOX_PHASE_READY" for s in fleet.values()
        ), fleet
        keys = sorted(fleet)
        history_keys = keys
        if args.history_samples is not None:
            history_keys = keys[:: max(1, len(keys) // args.history_samples)][
                : args.history_samples
            ]
        routes = {}
        if args.owner_local:

            def locate(job):
                index, key = job
                for client in clients[index % 2 :] + clients[: index % 2]:
                    replies, _ = client.request(
                        "GetSandboxLogs",
                        payload_for(key) | {"sources": ["sandbox"], "lines": 20},
                    )
                    if any(
                        r.get("source") == "sandbox"
                        and r.get("sandboxId") == fleet[key]["id"]
                        for r in replies[0].get("logs", [])
                    ):
                        return key, client
                raise RuntimeError(f"No gateway has sandbox records for {key}")

            with ThreadPoolExecutor(max_workers=args.history_workers) as pool:
                routes = dict(pool.map(locate, enumerate(keys)))
        jobs = [
            (key, client)
            for key in history_keys
            for client in ([routes[key]] if args.owner_local else clients)
        ]

        def check_history(job):
            key, client = job
            return history(
                client,
                key,
                fleet[key]["id"],
                args.allow_recovered_history,
                args.legacy_provenance,
            )

        with ThreadPoolExecutor(max_workers=args.history_workers) as pool:
            # Submit bounded groups so a failed check does not queue the rest
            # of a large fleet behind it. Only the main thread writes results.
            for start in range(0, len(jobs), args.history_workers):
                for row in pool.map(
                    check_history, jobs[start : start + args.history_workers]
                ):
                    output.write(json.dumps(row | {"at": time.time()}) + "\n")
                    output.flush()
        selected = (
            args.follow_sandbox
            or keys[:: max(1, len(keys) // args.samples)][: args.samples]
        )
        if any(key not in fleet for key in selected):
            parser.error("--follow-sandbox must name a sandbox in the campaign fleet")
        deadline = time.monotonic() + args.seconds
        while time.monotonic() < deadline and not (
            args.stop_file and args.stop_file.exists()
        ):
            with ThreadPoolExecutor(max_workers=args.samples) as pool:
                futures = [
                    pool.submit(
                        exercise,
                        [routes[key], routes[key]]
                        if args.owner_local
                        else clients[i % 2 :] + clients[: i % 2],
                        key,
                        fleet[key]["id"],
                        args.allow_recovered_history,
                        args.legacy_provenance,
                    )
                    for i, key in enumerate(selected)
                ]
                for future in futures:
                    row = future.result()
                    output.write(json.dumps(row | {"at": time.time()}) + "\n")
                    output.flush()
            time.sleep(min(args.interval, max(0, deadline - time.monotonic())))
    print(
        json.dumps(
            {
                "status": "passed",
                "history_sandboxes": len(history_keys),
                "gateways": gateways,
                "sampled_followers": len(selected),
                "finished_at": datetime.now(UTC).isoformat(),
            }
        ),
        flush=True,
    )


if __name__ == "__main__":
    main()
