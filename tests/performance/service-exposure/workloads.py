# SPDX-License-Identifier: Apache-2.0
"""Shared deterministic payloads and the workload contract for the test fixture."""

import hashlib

REVISION = "mixed-v1"
SSE_EVENTS = 20
WS_MESSAGES = 20
STREAM_INTERVAL = 0.05
PAYLOADS = {size: bytes(range(256)) * (size // 256) for size in (65536, 1048576)}
DIGESTS = {size: hashlib.sha256(body).hexdigest() for size, body in PAYLOADS.items()}
MIX = {
    "api": 53,
    "artifact64k": 15,
    "artifact1m": 5,
    "upload": 10,
    "sse": 10,
    "websocket": 5,
    "slow_reader": 1,
    "cancel_sse": 1,
}
