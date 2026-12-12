#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Print debugfs commands restoring the xattrs `mkfs.ext4 -d` drops.

Reads the tar stream that `mkfs.ext4 -d -` reads, on stdin, and prints one
`ea_set` per extended attribute except `security.capability`, which mkfs.ext4
applies itself. Later entries win, as in the filesystem mkfs.ext4 builds: a
directory adds its attributes to an earlier entry's, any other entry replaces
them (an overwritten file without attributes drops the earlier ones).
"""

import sys
import tarfile

PREFIX = "SCHILY.xattr."
SKIP = {"security.capability"}


def norm(name: str) -> str:
    name = name.lstrip("/")
    while name.startswith("./"):
        name = name[2:]
    name = name.rstrip("/")
    return "" if name in ("", ".") else name


def quote(path: str) -> str:
    """Quote a path for a debugfs command line.

    debugfs takes backslashes literally (systemd unit names contain `\x2d`)
    and reads `""` inside quotes as one `"`.
    """
    return '"' + path.replace('"', '""') + '"'


def escape(value: bytes) -> str:
    """Escape a value for debugfs's ea_set (\\xHH for anything unprintable)."""
    return "".join(
        chr(b) if 0x20 <= b < 0x7F and b not in b'"\\' else f"\\x{b:02x}"
        for b in value
    )


def main() -> None:
    xattrs: dict[str, dict[str, bytes]] = {}
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as stream:
        for member in stream:
            # tarfile decodes binary values (such as POSIX ACLs) with
            # surrogateescape, so this recovers the original bytes.
            attrs = {
                key[len(PREFIX) :]: value.encode("utf-8", "surrogateescape")
                for key, value in member.pax_headers.items()
                if key.startswith(PREFIX) and key[len(PREFIX) :] not in SKIP
            }
            path = norm(member.name)
            if member.isdir():
                if attrs:
                    xattrs.setdefault(path, {}).update(attrs)
            elif attrs:
                xattrs[path] = attrs
            else:
                xattrs.pop(path, None)
    # Read the archive's trailing padding so the writer never sees EPIPE.
    while sys.stdin.buffer.read(1 << 16):
        pass

    for path in sorted(xattrs):
        for key, value in sorted(xattrs[path].items()):
            if key == "security.selinux" and not value.endswith(b"\0"):
                value += b"\0"
            print(f'ea_set {quote("/" + path)} {key} "{escape(value)}"')


if __name__ == "__main__":
    main()
