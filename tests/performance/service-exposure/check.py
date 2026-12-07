# SPDX-License-Identifier: Apache-2.0
"""Run inside a generator Pod: validate identities and reject an untrusted CA."""

import hashlib
import json
import os
import socket
import ssl
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from workloads import DIGESTS, PAYLOADS, REVISION, SSE_EVENTS

routes = json.loads(
    Path(os.environ.get("ROUTES_FILE", "/test/routes.json")).read_text()
)
verified_tls = ssl.create_default_context(cafile=os.environ.get("APP_CA") or None)
for sandbox in routes:
    for route in sandbox["routes"]:
        with urlopen(route["url"], context=verified_tls, timeout=10) as response:
            assert json.load(response) == {
                "sandbox": sandbox["sandbox"],
                "service": route["service"],
            }
            if os.environ.get("LOAD_PROFILE") == "mixed":
                assert response.headers["X-Workload-Revision"] == REVISION

if os.environ.get("LOAD_PROFILE") == "mixed":
    import websocket

    for sandbox in (routes[0], routes[-1]):
        for route in sandbox["routes"]:
            expected = {
                "sandbox": sandbox["sandbox"],
                "service": route["service"],
                "request_id": "preflight",
            }
            headers = {"X-Request-ID": "preflight"}

            def fetch(path, data=None, base_url=route["url"], request_headers=headers):
                return urlopen(
                    Request(base_url + path, data=data, headers=request_headers),
                    context=verified_tls,
                    timeout=10,
                )

            with fetch("api") as response:
                assert json.load(response) == expected | {"data": "x" * 4096}
            for size in PAYLOADS:
                with fetch(f"artifact/{size}") as response:
                    body = response.read()
                    assert (
                        len(body) == size
                        and hashlib.sha256(body).hexdigest() == DIGESTS[size]
                    )
            with fetch("upload", PAYLOADS[65536]) as response:
                assert json.load(response) == expected | {
                    "bytes": 65536,
                    "sha256": DIGESTS[65536],
                }
            with fetch("events") as response:
                received = [
                    json.loads(line[6:])
                    for line in response
                    if line.startswith(b"data: ")
                ]
                assert received == [
                    expected | {"sequence": i} for i in range(SSE_EVENTS)
                ]
            ws = websocket.create_connection(
                route["url"].replace("https://", "wss://", 1) + "ws",
                timeout=10,
                sslopt={"context": verified_tls},
                header=["X-Request-ID: preflight"],
            )
            try:
                ws.send("hello")
                assert json.loads(ws.recv()) == expected | {"echo": "hello"}
            finally:
                ws.close()
    print(
        "Mixed workload: revision, API, artifacts, upload, SSE and WebSocket checks passed"
    )
origin = urlsplit(routes[0]["routes"][0]["url"])
hostname = origin.hostname
empty_trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
try:
    with (
        socket.create_connection((hostname, origin.port or 443), timeout=10) as raw,
        empty_trust.wrap_socket(raw, server_hostname=hostname),
    ):
        raise AssertionError("Empty trust store accepted application certificate")
except ssl.SSLCertVerificationError:
    print("Identity checks passed; untrusted application certificate rejected")
