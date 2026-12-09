# SPDX-License-Identifier: Apache-2.0
"""One fixed population per sandbox; validate identity, status, and verified TLS."""

import hashlib
import json
import os
import random
import ssl
import time
import uuid
from collections import Counter, defaultdict, deque
from functools import lru_cache
from pathlib import Path

import gevent
import locust.runners as locust_runners
import websocket
from gevent.event import AsyncResult
from locust import argument_parser, between, events, task
from locust.contrib.fasthttp import FastHttpUser
from locust.runners import MasterRunner
from workloads import (
    DIGESTS,
    MIX,
    PAYLOADS,
    REVISION,
    STREAM_INTERVAL,
)

PROFILE = os.environ.get("LOAD_PROFILE", "baseline")
# Large distributed starts can delay heartbeat scheduling beyond Locust's 3s
# default. This changes generator coordination only, not application timeouts.
locust_runners.HEARTBEAT_LIVENESS = int(
    os.environ.get("WORKER_HEARTBEAT_LIVENESS", "3")
)
# Locust 2.43.3 rebuilds its parser per option per spawn message. This fixture
# has fixed CLI defaults; cache them so parsing cannot starve worker heartbeats.
argument_parser.default_args_dict = lru_cache(maxsize=1)(
    argument_parser.default_args_dict
)
FRESH_CONNECTION_PERCENT = int(os.environ.get("FRESH_CONNECTION_PERCENT", "5"))
STREAM_EVENTS = max(
    2, round(float(os.environ.get("STREAM_SECONDS", "1")) / STREAM_INTERVAL)
)
TIMINGS = defaultdict(Counter)
WORKER_TIMINGS = {}


@events.init.add_listener
def diagnostic_worker_stacks(environment, **_kwargs):
    if not isinstance(environment.runner, MasterRunner) and os.environ.get(
        "WORKER_TRACEBACK_SECONDS"
    ):
        import faulthandler

        faulthandler.dump_traceback_later(
            int(os.environ["WORKER_TRACEBACK_SECONDS"]), repeat=True
        )


def timing(name, elapsed_ms):
    TIMINGS[name][min(300000, round(elapsed_ms))] += 1


@events.request.add_listener
def success_timings(request_type, name, response_time, exception, **_kwargs):
    if exception is None:
        timing(f"success:{request_type}:{name}", response_time)


@events.report_to_master.add_listener
def report_timings(data, **_kwargs):
    data["workload_timings"] = {name: dict(hist) for name, hist in TIMINGS.items()}


@events.worker_report.add_listener
def receive_timings(client_id, data, **_kwargs):
    WORKER_TIMINGS[client_id] = data.get("workload_timings", {})


@events.quitting.add_listener
def save_timings(environment, **_kwargs):
    if not isinstance(environment.runner, MasterRunner):
        return
    combined = defaultdict(Counter)
    for histograms in WORKER_TIMINGS.values():
        for name, histogram in histograms.items():
            combined[name].update({int(ms): count for ms, count in histogram.items()})
    summaries = {}
    for name, histogram in combined.items():
        count = sum(histogram.values())
        result = {"samples": count}
        for fraction, label in ((0.5, "p50_ms"), (0.95, "p95_ms"), (0.99, "p99_ms")):
            cumulative = 0
            for ms, frequency in sorted(histogram.items()):
                cumulative += frequency
                if cumulative >= count * fraction:
                    result[label] = ms
                    break
        summaries[name] = result
    (
        Path(os.environ.get("LOAD_RESULTS_DIR", "/results")) / "workload-timings.json"
    ).write_text(
        json.dumps(
            {
                "profile": PROFILE,
                "workers_reporting": len(WORKER_TIMINGS),
                "scope": "Cumulative successful samples including ramp; latest periodic worker reports may omit final samples.",
                "metrics": summaries,
            },
            indent=2,
        )
    )


ROUTES = json.loads(
    Path(os.environ.get("ROUTES_FILE", "/test/routes.json")).read_text()
)


@lru_cache(maxsize=1)
def tls_context():
    return ssl.create_default_context(cafile=os.environ.get("APP_CA") or None)


class SandboxUser(FastHttpUser):
    abstract = True
    insecure = False
    ssl_context_factory = staticmethod(tls_context)
    connection_timeout = 5
    network_timeout = 10
    wait_time = between(0.5, 1.5)

    @task
    def request(self):
        route = self.routes[self.iteration % len(self.routes)]
        self.iteration += 1
        if PROFILE == "mixed":
            operation = random.choices(list(MIX), weights=list(MIX.values()), k=1)[0]
            if operation == "websocket":
                self.websocket_session(route)
            else:
                self.mixed_request(route, operation)
            return
        with self.client.get(
            route["url"], name=route["service"], catch_response=True
        ) as response:
            if response.status_code == 0:
                response.failure(
                    f"transport {response.error!r} ({self.sandbox}/{route['service']})"
                )
                return
            if response.status_code != 200:
                response.failure(f"HTTP {response.status_code}")
                return
            try:
                identity = response.json()
            except ValueError:
                response.failure("non-JSON response")
                return
            if identity != {"sandbox": self.sandbox, "service": route["service"]}:
                response.failure("WRONG_SANDBOX_OR_SERVICE")

    def mixed_request(self, route, operation):
        request_id = uuid.uuid4().hex
        expected = {
            "sandbox": self.sandbox,
            "service": route["service"],
            "request_id": request_id,
        }
        paths = {
            "api": "api",
            "artifact64k": "artifact/65536",
            "artifact1m": "artifact/1048576",
            "upload": "upload",
            "sse": f"events?count={STREAM_EVENTS}",
            "slow_reader": "artifact/1048576",
            "cancel_sse": "events",
        }
        if random.randrange(100) < FRESH_CONNECTION_PERCENT:
            self.client.client.clientpool.close()
        started = time.perf_counter()
        with self.client.request(
            "POST" if operation == "upload" else "GET",
            route["url"] + paths[operation],
            name=operation,
            headers={"X-Request-ID": request_id},
            data=PAYLOADS[65536] if operation == "upload" else None,
            stream=True,
            catch_response=True,
        ) as response:
            raw = response._response
            length = 0
            try:
                if response.status_code != 200:
                    raise ValueError(
                        f"HTTP {response.status_code}"
                        if response.status_code
                        else f"transport {response.error!r}"
                    )
                assert response.headers.get("X-Sandbox") == self.sandbox, (
                    "WRONG_SANDBOX"
                )
                assert response.headers.get("X-Service") == route["service"], (
                    "WRONG_SERVICE"
                )
                assert response.headers.get("X-Request-ID") == request_id, (
                    "WRONG_REQUEST"
                )
                assert response.headers.get("X-Workload-Revision") == REVISION, (
                    "WRONG_WORKLOAD_REVISION"
                )
                if operation in ("sse", "cancel_sse"):
                    seen = 0
                    expected_count = 3 if operation == "cancel_sse" else STREAM_EVENTS
                    for _ in range(expected_count * 3):
                        line = raw.readline(b"\n")
                        if not line:
                            break
                        length += len(line)
                        if not line.startswith(b"data: "):
                            continue
                        value = json.loads(line[6:])
                        assert value == expected | {"sequence": seen}, (
                            "INVALID_SSE_EVENT"
                        )
                        if seen == 0:
                            timing(
                                "sse/first_event",
                                (time.perf_counter() - started) * 1000,
                            )
                        seen += 1
                        if operation == "cancel_sse" and seen == 3:
                            break
                    assert seen == expected_count, "TRUNCATED_SSE"
                elif operation == "slow_reader":
                    digest = hashlib.sha256()
                    while chunk := raw.read(65536):
                        digest.update(chunk)
                        length += len(chunk)
                        gevent.sleep(0.025)
                    assert (
                        length == 1048576 and digest.hexdigest() == DIGESTS[1048576]
                    ), "PAYLOAD_INTEGRITY_MISMATCH"
                else:
                    body = raw.read()
                    length = len(body)
                    if operation.startswith("artifact"):
                        size = 65536 if operation == "artifact64k" else 1048576
                        assert (
                            length == size
                            and hashlib.sha256(body).hexdigest() == DIGESTS[size]
                        ), "PAYLOAD_INTEGRITY_MISMATCH"
                    elif operation == "upload":
                        assert json.loads(body) == expected | {
                            "bytes": 65536,
                            "sha256": DIGESTS[65536],
                        }, "UPLOAD_INTEGRITY_MISMATCH"
                    else:
                        assert json.loads(body) == expected | {"data": "x" * 4096}, (
                            "API_RESPONSE_MISMATCH"
                        )
            except Exception as error:
                response.failure(str(error))
            finally:
                if raw is not None:
                    raw.release()  # Unread SSE bytes close the cancelled socket.
                response.request_meta["response_time"] = (
                    time.perf_counter() - started
                ) * 1000
                response.request_meta["response_length"] = length

    def websocket_session(self, route):
        request_id = uuid.uuid4().hex
        started = time.perf_counter()
        error = None
        complete = False
        socket = None
        length = 0
        try:
            socket = websocket.create_connection(
                route["url"]
                .replace("https://", "wss://", 1)
                .replace("http://", "ws://", 1)
                + "ws",
                timeout=10,
                sslopt={"context": tls_context()},
                header=[f"X-Request-ID: {request_id}"],
                enable_multithread=False,
            )
            timing("websocket/connect", (time.perf_counter() - started) * 1000)
            for sequence in range(STREAM_EVENTS):
                message = f"{sequence}:" + "x" * 128
                sent = time.perf_counter()
                socket.send(message)
                received = socket.recv()
                length += len(received)
                assert json.loads(received) == {
                    "sandbox": self.sandbox,
                    "service": route["service"],
                    "request_id": request_id,
                    "echo": message,
                }, "WEBSOCKET_IDENTITY_OR_PAYLOAD_MISMATCH"
                timing("websocket/message_rtt", (time.perf_counter() - sent) * 1000)
                gevent.sleep(STREAM_INTERVAL)
            complete = True
        except Exception as failure:
            error = failure
        finally:
            if socket is not None:
                try:
                    socket.close(timeout=1)
                except Exception as failure:
                    error = error or failure
            if not complete and error is None:
                error = RuntimeError("WEBSOCKET_SESSION_INTERRUPTED")
            self.environment.events.request.fire(
                request_type="WS",
                name="websocket",
                response_time=(time.perf_counter() - started) * 1000,
                response_length=length,
                exception=error,
                context={},
            )

    def on_start(self):
        self.iteration = 0


# Assign clients once at user startup, rather than creating a class per sandbox.

_pending_allocations = {}
_free_slots = deque(range(len(ROUTES) * int(os.environ["CLIENTS_PER_SANDBOX"])))
_active_allocations = {}
_sandbox_allocations = Counter()


def _record_full_allocation():
    if _free_slots:
        return
    clients = int(os.environ["CLIENTS_PER_SANDBOX"])
    counts = {
        row["workspace"] + "/" + row["sandbox"]: _sandbox_allocations[index]
        for index, row in enumerate(ROUTES)
    }
    if any(count != clients for count in counts.values()):
        return
    (
        Path(os.environ.get("LOAD_RESULTS_DIR", "/results")) / "allocation-full.json"
    ).write_text(
        json.dumps(
            {
                "at": time.time(),
                "sandboxes": len(ROUTES),
                "clients_per_sandbox": clients,
                "active_clients": len(_active_allocations),
                "counts": counts,
                "balanced": True,
            },
            indent=2,
        )
    )


@events.init.add_listener
def register_user_allocation(environment, **_kwargs):
    if isinstance(environment.runner, MasterRunner):

        def allocate(environment, msg, **_kwargs):
            key = (msg.node_id, msg.data["request_id"])
            slot = _active_allocations.get(key)
            if slot is None:
                if not _free_slots:
                    environment.runner.send_message(
                        "slot-assigned",
                        {
                            "request_id": key[1],
                            "error": "allocation capacity exhausted",
                        },
                        client_id=msg.node_id,
                    )
                    return
                slot = _free_slots.popleft()
                _active_allocations[key] = slot
                _sandbox_allocations[
                    slot // int(os.environ["CLIENTS_PER_SANDBOX"])
                ] += 1
                _record_full_allocation()
            environment.runner.send_message(
                "slot-assigned",
                {
                    "request_id": key[1],
                    "slot": slot,
                },
                client_id=msg.node_id,
            )

        def release(environment, msg, **_kwargs):  # noqa: ARG001 - Locust callback signature
            slot = _active_allocations.pop((msg.node_id, msg.data["request_id"]), None)
            if slot is not None:
                _sandbox_allocations[
                    slot // int(os.environ["CLIENTS_PER_SANDBOX"])
                ] -= 1
                _free_slots.append(slot)

        environment.runner.register_message("allocate-slot", allocate)
        environment.runner.register_message("release-slot", release)
    else:

        def assigned(environment, msg, **_kwargs):  # noqa: ARG001 - Locust callback signature
            pending = _pending_allocations.get(msg.data["request_id"])
            if pending is not None:
                pending.set(msg.data)

        environment.runner.register_message("slot-assigned", assigned)


class DiscoveryLoadUser(SandboxUser):
    abstract = False
    host = ROUTES[0]["routes"][0]["url"] if ROUTES else "https://unused.invalid"

    def on_start(self):
        super().on_start()
        self._slot_request_id = uuid.uuid4().hex
        pending = AsyncResult()
        _pending_allocations[self._slot_request_id] = pending
        try:
            self.environment.runner.send_message(
                "allocate-slot", {"request_id": self._slot_request_id}
            )
            reply = pending.get(timeout=60)
            if "error" in reply:
                raise RuntimeError(reply["error"])
            sandbox = ROUTES[reply["slot"] // int(os.environ["CLIENTS_PER_SANDBOX"])]
            self.sandbox = sandbox["sandbox"]
            self.routes = sandbox["routes"]
        finally:
            _pending_allocations.pop(self._slot_request_id, None)

    def on_stop(self):
        if hasattr(self, "_slot_request_id"):
            self.environment.runner.send_message(
                "release-slot", {"request_id": self._slot_request_id}
            )
