#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Print the sorted paths an upper layer must not create as directories.

These are the directories a tar stream on stdin creates, the parents of every
entry, and symlinks (Fedora's usr/sbin links to bin, so emitting it as a
directory would replace the link). One relative path per line.
"""

import posixpath
import sys
import tarfile


def norm_path(raw: str) -> str:
    p = raw.lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    p = p.rstrip("/")
    return "" if p in ("", ".") else p


def main() -> None:
    dirs: set[str] = set()
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tf:
        for member in tf:
            name = norm_path(member.name)
            if (member.isdir() or member.issym()) and name:
                dirs.add(name)
            parent = posixpath.dirname(name)
            while parent:
                dirs.add(parent)
                parent = posixpath.dirname(parent)
    sys.stdout.write("".join(f"{d}\n" for d in sorted(dirs)))


if __name__ == "__main__":
    main()
