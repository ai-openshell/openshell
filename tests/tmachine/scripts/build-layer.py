#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a canonical, deterministic PAX .tar.zst layer without root."""

import argparse
import io
import json
import posixpath
import subprocess
import sys
import tarfile
from pathlib import Path

# Directories that already exist in every distro base (or in bootCommon, which
# is always the first upper layer). Upper layers must not re-emit these unless
# explicitly requested in `spec.dirs`, so base modes/owners (e.g. home/tmachine
# 0700/0750, Fedora usr/bin 0555) are never clobbered.
BASE_DIRS = frozenset(
    {
        "etc",
        "etc/cloud",
        "etc/netplan",
        "etc/openshell-test",
        "etc/openshell-test/env.d",
        "etc/openshell-test/gateway-overrides.d",
        "etc/systemd",
        "etc/systemd/system",
        "etc/systemd/system/multi-user.target.wants",
        "etc/systemd/system/sockets.target.wants",
        "etc/systemd/system/tmachine-ready.target.d",
        "etc/systemd/system/tmachine-ready.target.requires",
        "etc/systemd/user",
        "etc/tmpfiles.d",
        "home",
        "home/tmachine",
        "mnt",
        "usr",
        "usr/bin",
        "usr/lib",
        "usr/lib/sysusers.d",
        "usr/lib64",
        "usr/local",
        "usr/local/bin",
        "usr/local/libexec",
        "usr/local/libexec/openshell-test",
        "usr/local/share",
        "usr/sbin",
        "usr/share",
        "var",
        "var/lib",
        "var/lib/systemd",
        "var/lib/systemd/linger",
        "var/log",
    }
)

USRMERGE_ROOTS = ("bin", "sbin", "lib", "lib64")


def norm_path(raw: str) -> str:
    p = raw.lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    p = p.rstrip("/")
    return "" if p in ("", ".") else p


def canonicalize_usrmerge(name: str) -> str | None:
    if name in USRMERGE_ROOTS:
        return None
    for root in USRMERGE_ROOTS:
        if name.startswith(root + "/"):
            return "usr/" + name
    return name


def parse_mode(val, default: int) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    return int(str(val), 8)


def add_stream_entries(entries: dict, tar_bytes: bytes) -> None:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            raw_name = norm_path(member.name)
            if not raw_name:
                continue
            name = canonicalize_usrmerge(raw_name)
            if name is None:
                continue
            if member.isdir() and name in BASE_DIRS:
                continue
            data = b""
            if member.isfile():
                f = tf.extractfile(member)
                data = f.read() if f is not None else b""
            ti = tarfile.TarInfo(name=name)
            ti.type = member.type
            ti.mode = member.mode & 0o7777
            ti.uid = member.uid
            ti.gid = member.gid
            ti.uname = ""
            ti.gname = ""
            ti.mtime = 0
            ti.size = len(data) if member.isfile() else 0
            if member.issym():
                ti.linkname = member.linkname
            elif member.islnk():
                target = canonicalize_usrmerge(norm_path(member.linkname))
                if target is None:
                    continue
                ti.linkname = target
            if member.pax_headers:
                xattrs = {
                    k: v
                    for k, v in member.pax_headers.items()
                    if k.startswith("SCHILY.xattr.")
                }
                if xattrs:
                    ti.pax_headers = xattrs
            entries[name] = (ti, data)
    for name in list(entries.keys()):
        ensure_parent_dirs(entries, name, 0, 0)


def ensure_parent_dirs(entries: dict, path: str, uid: int = 0, gid: int = 0) -> None:
    parent = posixpath.dirname(path)
    while parent and parent not in BASE_DIRS and parent not in entries:
        dir_uid = uid if parent.startswith("home/tmachine/") else 0
        dir_gid = gid if parent.startswith("home/tmachine/") else 0
        ti = tarfile.TarInfo(name=parent)
        ti.type = tarfile.DIRTYPE
        ti.mode = 0o755
        ti.uid = dir_uid
        ti.gid = dir_gid
        ti.mtime = 0
        entries[parent] = (ti, b"")
        parent = posixpath.dirname(parent)


def escape_tmpfiles_path(path: str) -> str:
    # Escape systemd specifier '%' and backslash/whitespace for tmpfiles.d(5).
    out = []
    for ch in path:
        if ch == "%":
            out.append("%%")
        elif ch == "\\":
            out.append("\\\\")
        elif ch.isspace():
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True)
    ap.add_argument("--spec", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()

    spec = json.loads(Path(args.spec).read_text())
    entries: dict[str, tuple[tarfile.TarInfo, bytes]] = {}

    # 1. Unpack .deb files via dpkg-deb --fsys-tarfile
    for deb in spec.get("debs", []):
        res = subprocess.run(
            ["dpkg-deb", "--fsys-tarfile", deb],
            check=True,
            stdout=subprocess.PIPE,
        )
        add_stream_entries(entries, res.stdout)

    # 2. Unpack .rpm files directly via bsdtar
    for rpm in spec.get("rpms", []):
        res = subprocess.run(
            ["bsdtar", "--format=pax", "-cf", "-", f"@{rpm}"],
            check=True,
            stdout=subprocess.PIPE,
        )
        add_stream_entries(entries, res.stdout)

    # 3. Explicit directories (typically non-default mode/owner or bootCommon shared dirs)
    for d in spec.get("dirs", []):
        name = norm_path(d["path"])
        uid = int(d.get("uid", 0))
        gid = int(d.get("gid", 0))
        ensure_parent_dirs(entries, name, uid, gid)
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.DIRTYPE
        ti.mode = parse_mode(d.get("mode"), 0o755)
        ti.uid = uid
        ti.gid = gid
        ti.mtime = 0
        if "xattrs" in d:
            ti.pax_headers = {f"SCHILY.xattr.{k}": v for k, v in d["xattrs"].items()}
        entries[name] = (ti, b"")

    # 4. Explicit regular files
    for f in spec.get("files", []):
        name = norm_path(f["path"])
        uid = int(f.get("uid", 0))
        gid = int(f.get("gid", 0))
        ensure_parent_dirs(entries, name, uid, gid)
        if "src" in f:
            data = Path(f["src"]).read_bytes()
        else:
            data = f.get("content", "").encode("utf-8")
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.REGTYPE
        ti.mode = parse_mode(f.get("mode"), 0o644)
        ti.uid = uid
        ti.gid = gid
        ti.mtime = 0
        ti.size = len(data)
        if "xattrs" in f:
            ti.pax_headers = {f"SCHILY.xattr.{k}": v for k, v in f["xattrs"].items()}
        entries[name] = (ti, data)

    # 5. Explicit symlinks
    for s in spec.get("symlinks", []):
        name = norm_path(s["path"])
        uid = int(s.get("uid", 0))
        gid = int(s.get("gid", 0))
        ensure_parent_dirs(entries, name, uid, gid)
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.SYMTYPE
        ti.linkname = s["target"]
        ti.mode = 0o777
        ti.uid = uid
        ti.gid = gid
        ti.mtime = 0
        entries[name] = (ti, b"")

    # 6. Explicit FIFOs
    for fifo in spec.get("fifos", []):
        name = norm_path(fifo["path"])
        uid = int(fifo.get("uid", 0))
        gid = int(fifo.get("gid", 0))
        ensure_parent_dirs(entries, name, uid, gid)
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.FIFOTYPE
        ti.mode = parse_mode(fifo.get("mode"), 0o644)
        ti.uid = uid
        ti.gid = gid
        ti.mtime = 0
        entries[name] = (ti, b"")

    # 7. Emit systemd-tmpfiles.d(5) relabel rules so SELinux-enforcing guests
    # (Fedora) restore real policy contexts on every path introduced by this
    # layer during early boot (no-op on non-SELinux guests).
    if entries:
        conf_path = f"etc/tmpfiles.d/90-tmachine-{args.name}.conf"
        relabel_paths = [
            name
            for name, (ti, _) in entries.items()
            if not (ti.pax_headers and "SCHILY.xattr.security.selinux" in ti.pax_headers)
        ]
        relabel_paths.append(conf_path)
        conf_lines = [
            f"z /{escape_tmpfiles_path(p)} - - - -\n" for p in sorted(set(relabel_paths))
        ]
        conf_bytes = "".join(conf_lines).encode("utf-8")
        ti = tarfile.TarInfo(name=conf_path)
        ti.type = tarfile.REGTYPE
        ti.mode = 0o644
        ti.uid = 0
        ti.gid = 0
        ti.mtime = 0
        ti.size = len(conf_bytes)
        entries[conf_path] = (ti, conf_bytes)

    # Stream canonical sorted PAX tar directly into zstd
    zstd = subprocess.Popen(
        ["zstd", "-T0", "-3", "-q", "-f", "-o", args.output],
        stdin=subprocess.PIPE,
    )
    assert zstd.stdin is not None
    with tarfile.open(fileobj=zstd.stdin, mode="w|", format=tarfile.PAX_FORMAT) as out_tf:
        for name in sorted(entries.keys()):
            ti, data = entries[name]
            if ti.isfile():
                out_tf.addfile(ti, io.BytesIO(data))
            else:
                out_tf.addfile(ti)
    zstd.stdin.close()
    rc = zstd.wait()
    if rc != 0:
        sys.exit(rc)


if __name__ == "__main__":
    main()
