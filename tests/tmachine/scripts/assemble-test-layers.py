#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write the two layers assemble.nix's check assembles (base.tar, upper.tar)."""

import io
import struct
import sys
import tarfile
from pathlib import Path

X = "SCHILY.xattr."


def raw(value: bytes) -> str:
    # tarfile writes pax values back with surrogateescape, keeping raw bytes.
    return value.decode("utf-8", "surrogateescape")


def acl(*entries: tuple[int, int, int]) -> bytes:
    """A POSIX ACL xattr value: version 2, then (tag, perm, id) entries."""
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


NOBODY = 0xFFFFFFFF
# user::rwx, user:10:r-x (id 10 is a newline byte), group::r-x, mask::r-x,
# other::r-x
ACL = acl((0x01, 7, NOBODY), (0x02, 5, 10), (0x04, 5, NOBODY), (0x10, 5, NOBODY), (0x20, 5, NOBODY))
# A v2 file capability granting cap_net_raw (bit 13), effective.
CAPABILITY = struct.pack("<IIIII", 0x02000001, 1 << 13, 0, 0, 0)


def add(tf, name, kind=tarfile.REGTYPE, data=b"", mode=0o644, uid=0, xattrs=None):
    info = tarfile.TarInfo(name)
    info.type = kind
    info.mode = mode
    info.uid = info.gid = uid
    info.size = len(data) if kind == tarfile.REGTYPE else 0
    info.pax_headers = {X + k: raw(v) for k, v in (xattrs or {}).items()}
    tf.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)


def selinux(label: str) -> bytes:
    return f"system_u:object_r:{label}:s0".encode() + b"\0"


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(parents=True)
    with tarfile.open(out / "base.tar", "w", format=tarfile.PAX_FORMAT) as tf:
        add(tf, "etc", tarfile.DIRTYPE, mode=0o755, xattrs={"security.selinux": selinux("etc_t")})
        add(tf, "etc/hosts", data=b"old\n", xattrs={"security.selinux": selinux("net_conf_t")})
        add(
            tf,
            "etc/ping",
            data=b"bin",
            mode=0o755,
            xattrs={"security.capability": CAPABILITY, "security.selinux": selinux("ping_exec_t")},
        )
        # debugfs must find names with backslashes and quotes.
        add(tf, "etc/a\\x2db.slice", data=b"", xattrs={"security.selinux": selinux("systemd_unit_file_t")})
        add(tf, 'etc/q"t', data=b"", xattrs={"security.selinux": selinux("etc_t")})
        add(tf, "var", tarfile.DIRTYPE, mode=0o755)
        add(tf, "var/acl", tarfile.DIRTYPE, mode=0o755, xattrs={"system.posix_acl_access": ACL})
    with tarfile.open(out / "upper.tar", "w", format=tarfile.PAX_FORMAT) as tf:
        # Repeating a directory adds to its xattrs.
        add(tf, "etc", tarfile.DIRTYPE, mode=0o755, xattrs={"user.marker": b"upper"})
        # Overwriting a file without xattrs drops its earlier label.
        add(tf, "etc/hosts", data=b"new\n")
        add(
            tf,
            "etc/newdir",
            tarfile.DIRTYPE,
            mode=0o750,
            uid=1000,
            xattrs={"security.selinux": selinux("container_file_t")},
        )
        add(tf, "etc/newdir/secret", data=b"ok\n", mode=0o600, uid=1000)


if __name__ == "__main__":
    main()
