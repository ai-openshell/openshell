# SPDX-License-Identifier: Apache-2.0

import os
import socket
import stat
import sys
import threading
from contextlib import ExitStack


def connect(path, sock):
    parts = path.split("/")[2:]
    with ExitStack() as fds:
        directory = os.open("/sandbox", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        fds.callback(os.close, directory)
        for part in parts[:-1]:
            directory = os.open(
                part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory
            )
            fds.callback(os.close, directory)
        endpoint = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=directory)
        fds.callback(os.close, endpoint)
        info = os.fstat(endpoint)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
            raise PermissionError("expected a workload-owned Unix socket")
        sock.connect(f"/proc/self/fd/{endpoint}")


def send_input(sock):
    try:
        while data := os.read(0, 64 * 1024):
            sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        sock.shutdown(socket.SHUT_RDWR)


with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
    connect(sys.argv[1], connection)
    sys.stdout.buffer.write(b"\x01")
    sys.stdout.buffer.flush()
    threading.Thread(target=send_input, args=(connection,), daemon=True).start()
    while data := connection.recv(64 * 1024):
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
