#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build a canonical, deterministic OCI-style PAX .tar.zst layer without root."""

import argparse
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
from pathlib import Path


def norm_path(raw: str) -> str:
    p = raw.lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    p = p.rstrip("/")
    return "" if p in ("", ".") else p


def parse_mode(val, default: int) -> int:
    if val is None:
        return default
    if isinstance(val, int):
        return val
    return int(str(val), 8)


def add_stream_entries(entries: dict, tar_bytes: bytes) -> None:
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            name = norm_path(member.name)
            if not name:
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
                ti.linkname = norm_path(member.linkname)
            if member.pax_headers:
                xattrs = {
                    k: v
                    for k, v in member.pax_headers.items()
                    if k.startswith("SCHILY.xattr.")
                }
                if xattrs:
                    ti.pax_headers = xattrs
            entries[name] = (ti, data)


def main() -> None:
    ap = argparse.ArgumentParser()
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

    # 2. Unpack .rpm files via rpm2cpio | bsdtar --format=pax -cf - @-
    for rpm in spec.get("rpms", []):
        p1 = subprocess.Popen(["rpm2cpio", rpm], stdout=subprocess.PIPE)
        p2 = subprocess.Popen(
            ["bsdtar", "--format=pax", "-cf", "-", "@-"],
            stdin=p1.stdout,
            stdout=subprocess.PIPE,
        )
        assert p1.stdout is not None
        p1.stdout.close()
        out, _ = p2.communicate()
        rc1 = p1.wait()
        if rc1 != 0 or p2.returncode != 0:
            raise RuntimeError(f"failed to unpack rpm {rpm}: rpm2cpio={rc1} bsdtar={p2.returncode}")
        add_stream_entries(entries, out)

    # 3. Walk optional staging directory
    from_dir = spec.get("from_dir")
    if from_dir:
        root = Path(from_dir)
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            filenames.sort()
            rel_dir = os.path.relpath(dirpath, root)
            if rel_dir != ".":
                name = norm_path(rel_dir)
                st = os.lstat(dirpath)
                ti = tarfile.TarInfo(name=name)
                ti.type = tarfile.DIRTYPE
                ti.mode = stat.S_IMODE(st.st_mode)
                ti.uid = 0
                ti.gid = 0
                ti.mtime = 0
                entries[name] = (ti, b"")
            for fn in filenames:
                full = Path(dirpath) / fn
                name = norm_path(os.path.relpath(full, root))
                st = os.lstat(full)
                ti = tarfile.TarInfo(name=name)
                ti.uid = 0
                ti.gid = 0
                ti.mtime = 0
                if stat.S_ISLNK(st.st_mode):
                    ti.type = tarfile.SYMTYPE
                    ti.linkname = os.readlink(full)
                    ti.mode = 0o777
                    entries[name] = (ti, b"")
                elif stat.S_ISFIFO(st.st_mode):
                    ti.type = tarfile.FIFOTYPE
                    ti.mode = stat.S_IMODE(st.st_mode)
                    entries[name] = (ti, b"")
                elif stat.S_ISREG(st.st_mode):
                    data = full.read_bytes()
                    ti.type = tarfile.REGTYPE
                    ti.mode = stat.S_IMODE(st.st_mode)
                    ti.size = len(data)
                    entries[name] = (ti, data)

    # 4. Explicit directories
    for d in spec.get("dirs", []):
        name = norm_path(d["path"])
        uid = int(d.get("uid", 0))
        gid = int(d.get("gid", 0))
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.DIRTYPE
        ti.mode = parse_mode(d.get("mode"), 0o755)
        ti.uid = uid
        ti.gid = gid
        ti.mtime = 0
        if "xattrs" in d:
            ti.pax_headers = {f"SCHILY.xattr.{k}": v for k, v in d["xattrs"].items()}
        entries[name] = (ti, b"")

    # 5. Explicit regular files
    for f in spec.get("files", []):
        name = norm_path(f["path"])
        uid = int(f.get("uid", 0))
        gid = int(f.get("gid", 0))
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

    # 6. Explicit symlinks
    for s in spec.get("symlinks", []):
        name = norm_path(s["path"])
        uid = int(s.get("uid", 0))
        gid = int(s.get("gid", 0))
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.SYMTYPE
        ti.linkname = s["target"]
        ti.mode = 0o777
        ti.uid = uid
        ti.gid = gid
        ti.mtime = 0
        entries[name] = (ti, b"")

    # 7. Explicit FIFOs
    for fifo in spec.get("fifos", []):
        name = norm_path(fifo["path"])
        uid = int(fifo.get("uid", 0))
        gid = int(fifo.get("gid", 0))
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.FIFOTYPE
        ti.mode = parse_mode(fifo.get("mode"), 0o644)
        ti.uid = uid
        ti.gid = gid
        ti.mtime = 0
        entries[name] = (ti, b"")

    # 8. Explicit whiteouts
    for wh in spec.get("whiteouts", []):
        name = norm_path(wh)
        ti = tarfile.TarInfo(name=name)
        ti.type = tarfile.REGTYPE
        ti.mode = 0o644
        ti.uid = 0
        ti.gid = 0
        ti.mtime = 0
        ti.size = 0
        entries[name] = (ti, b"")

    # 9. Apply per-path metadata overrides
    for raw_path, ov in spec.get("overrides", {}).items():
        name = norm_path(raw_path)
        if name not in entries:
            raise KeyError(f"override target not in layer: {name}")
        ti, data = entries[name]
        if "mode" in ov:
            ti.mode = parse_mode(ov["mode"], ti.mode)
        if "uid" in ov:
            ti.uid = int(ov["uid"])
        if "gid" in ov:
            ti.gid = int(ov["gid"])
        if "xattrs" in ov:
            headers = dict(ti.pax_headers or {})
            for k, v in ov["xattrs"].items():
                headers[f"SCHILY.xattr.{k}"] = v
            ti.pax_headers = headers
        entries[name] = (ti, data)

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
