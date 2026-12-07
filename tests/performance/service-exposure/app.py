# SPDX-License-Identifier: Apache-2.0
"""HTTP, upload, streaming, and WebSocket workloads with verifiable identity."""

import asyncio
import hashlib
import json
import sys

from aiohttp import web
from workloads import PAYLOADS, REVISION, SSE_EVENTS, STREAM_INTERVAL


def application(sandbox, service):
    async def headers(request, response):
        response.headers.update(
            {
                "X-Sandbox": sandbox,
                "X-Service": service,
                "X-Workload-Revision": REVISION,
                "X-Request-ID": request.headers.get("X-Request-ID", ""),
            }
        )

    def identity(request):
        return {
            "sandbox": sandbox,
            "service": service,
            "request_id": request.headers.get("X-Request-ID", ""),
        }

    async def root(_request):
        return web.json_response({"sandbox": sandbox, "service": service})

    async def api(request):
        await asyncio.sleep(0.02)
        return web.json_response(identity(request) | {"data": "x" * 4096})

    async def artifact(request):
        size = int(request.match_info["size"])
        if size not in PAYLOADS:
            raise web.HTTPBadRequest()
        return web.Response(
            body=PAYLOADS[size], content_type="application/octet-stream"
        )

    async def upload(request):
        digest = hashlib.sha256()
        size = 0
        async for chunk in request.content.iter_chunked(65536):
            size += len(chunk)
            if size > 4 * 1024 * 1024:
                raise web.HTTPRequestEntityTooLarge(
                    max_size=4 * 1024 * 1024, actual_size=size
                )
            digest.update(chunk)
        return web.json_response(
            identity(request) | {"bytes": size, "sha256": digest.hexdigest()}
        )

    async def events(request):
        count = int(request.query.get("count", SSE_EVENTS))
        if not 1 <= count <= 1200:
            raise web.HTTPBadRequest()
        response = web.StreamResponse(
            headers={"Content-Type": "text/event-stream", "Cache-Control": "no-cache"}
        )
        await response.prepare(request)
        try:
            for sequence in range(count):
                event = json.dumps(identity(request) | {"sequence": sequence})
                await response.write(f"data: {event}\n\n".encode())
                await asyncio.sleep(STREAM_INTERVAL)
        except (ConnectionResetError, asyncio.CancelledError):
            pass
        return response

    async def websocket(request):
        socket = web.WebSocketResponse(heartbeat=15, max_msg_size=65536)
        await socket.prepare(request)
        async for message in socket:
            if message.type == web.WSMsgType.TEXT:
                await socket.send_json(identity(request) | {"echo": message.data})
            elif message.type == web.WSMsgType.ERROR:
                break
        return socket

    app = web.Application(client_max_size=4 * 1024 * 1024)
    app.on_response_prepare.append(headers)
    app.add_routes(
        [
            web.get("/", root),
            web.get("/api", api),
            web.get("/artifact/{size:\\d+}", artifact),
            web.post("/upload", upload),
            web.get("/events", events),
            web.get("/ws", websocket),
        ]
    )
    return app


async def main():
    runners = []
    for service, port in (("web", 8080), ("api", 8081)):
        runner = web.AppRunner(application(sys.argv[1], service), access_log=None)
        await runner.setup()
        await web.TCPSite(runner, "0.0.0.0", port).start()
        runners.append(runner)
    print(f"fixture ready revision={REVISION}", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        await asyncio.gather(*(runner.cleanup() for runner in runners))


if __name__ == "__main__":
    asyncio.run(main())
