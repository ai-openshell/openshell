#!/usr/bin/python3
# SPDX-License-Identifier: Apache-2.0
"""Wait for a TCP endpoint, HTTP 200 URL, or Unix socket to become ready."""

import argparse
import os
import socket
import stat
import sys
import time
import urllib.error
import urllib.request


def check_tcp(target: str) -> bool:
    host, sep, port_str = target.rpartition(":")
    if not sep:
        raise ValueError(f"expected host:port, got {target!r}")
    host = host.strip("[]")
    try:
        with socket.create_connection((host, int(port_str)), timeout=2):
            return True
    except OSError:
        return False


def check_http(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as resp:
            return resp.status == 200
    except (OSError, urllib.error.URLError):
        return False


def check_socket(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=["tcp", "http", "socket"])
    ap.add_argument("target")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--interval", type=float, default=0.2)
    args = ap.parse_args()

    checks = {"tcp": check_tcp, "http": check_http, "socket": check_socket}
    check = checks[args.kind]

    deadline = time.monotonic() + args.timeout
    while True:
        if check(args.target):
            return
        if time.monotonic() >= deadline:
            sys.stderr.write(
                f"timed out after {args.timeout}s waiting for {args.kind} {args.target}\n"
            )
            sys.exit(1)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
