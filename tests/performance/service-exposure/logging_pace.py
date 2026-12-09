# SPDX-License-Identifier: Apache-2.0
"""Generate paced, fixed-length DNS attempts through existing sandbox exec APIs."""

import argparse
import base64
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import campaign as c
import monitor
from logging_probe import Client, payload_for


def script(rate, seconds, start_at, marker_bytes):
    if rate <= 0 or seconds <= 0 or not 24 <= marker_bytes <= 63:
        raise ValueError("Positive rate/duration and DNS label length 24..63 required")
    return f"""
import json, socket, time
rate, seconds, start_at, width = {rate!r}, {seconds!r}, {start_at!r}, {marker_bytes!r}
started = time.monotonic() + start_at - time.time()
time.sleep(max(0, started - time.monotonic()))
attempts, errors, late, worst = 0, 0, 0, 0.0
count = int(rate * seconds)
for index in range(count):
    target = started + index / rate
    time.sleep(max(0, target - time.monotonic()))
    delay = max(0, time.monotonic() - target)
    worst = max(worst, delay)
    late += delay > max(0.1, 2 / rate)
    label = ('memorylog-%010d-' % index).ljust(width, 'x')
    try:
        socket.create_connection((label + '.invalid', 80), timeout=0.05).close()
    except OSError:
        errors += 1
    attempts += 1
print(json.dumps(dict(attempts=attempts, expected=count, errors=errors,
                     late=late, worst_lateness_seconds=worst,
                     elapsed_seconds=time.monotonic()-started,
                     marker_bytes=width, scheduled_start_at=start_at)))
raise SystemExit(0 if attempts == count and late == 0 else 1)
"""


def generate(client, key, code, timeout):
    events, elapsed = client.request(
        "ExecSandbox",
        payload_for(key)
        | {
            "command": ["python", "-c", code],
            "noLoginShell": True,
            "executionTimeout": f"{timeout}s",
        },
        seconds=timeout + 10,
    )
    exits = [event["exit"].get("exitCode", 0) for event in events if "exit" in event]
    stdout = b"".join(
        base64.b64decode(event["stdout"]["data"])
        for event in events
        if "stdout" in event
    ).decode()
    result = json.loads(stdout)
    return result | {
        "sandbox": key,
        "rpc_seconds": elapsed,
        "qualified": exits == [0]
        and result["late"] == 0
        and result["attempts"] == result["expected"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sandboxes", type=int, required=True)
    parser.add_argument("--rate", type=float, default=20)
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--marker-bytes", type=int, default=55)
    parser.add_argument("--start-delay", type=int, default=60)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not 1 <= args.sandboxes <= 100 or args.start_delay < 10:
        parser.error("1..100 sandboxes and at least 10 seconds startup delay required")
    code = script(
        args.rate, args.seconds, time.time() + args.start_delay, args.marker_bytes
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with c.forwarded_gateway(), args.output.open("x") as output:
        fleet = monitor.fleet()
        if len(fleet) != args.sandboxes or any(
            s["phase"] != "SANDBOX_PHASE_READY" for s in fleet.values()
        ):
            raise ValueError("Paced input requires the exact Ready campaign fleet")
        timeout = args.seconds + args.start_delay + 90
        client = Client(f"localhost:{c.SETTINGS['local_gateway_port']}")
        with ThreadPoolExecutor(max_workers=args.sandboxes) as pool:
            futures = [
                pool.submit(generate, client, key, code, timeout)
                for key in sorted(fleet)
            ]
            results = []
            for future in futures:
                row = future.result()
                results.append(row)
                output.write(json.dumps(row) + "\n")
                output.flush()
        if not all(row["qualified"] for row in results):
            raise SystemExit("Paced input missed its rate; evidence saved")


if __name__ == "__main__":
    main()
