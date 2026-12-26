#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Resolve the package-manager layers' packages and write their pins.

Usage: lock_packages.py REQUESTS LOCK

REQUESTS is the JSON lock-packages.nix makes from `requests` in packages.nix.
For each layer and guest architecture, this copies the package database out of
the pinned cloud image, has the distro's resolver (apt or dnf) work out what
installing the requested packages adds to it, and records a permanent URL and
SHA-256 for each package. LOCK is only written once every layer resolved.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from urllib.parse import quote, unquote

UBUNTU_SNAPSHOT = "https://snapshot.ubuntu.com/ubuntu"
UBUNTU_KEYRING = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"
DEBIAN_ARCH = {"aarch64": "arm64", "x86_64": "amd64"}

# Fedora moves a release from the first to the second at end of life.
FEDORA_RELEASES = (
    "https://dl.fedoraproject.org/pub/fedora/linux/releases",
    "https://archives.fedoraproject.org/pub/archive/fedora/linux/releases",
)
KOJI = "https://kojipkgs.fedoraproject.org/packages"


def run(*args: object, env: dict[str, str] | None = None) -> str:
    """Run a command and return its stdout; its stderr goes to the terminal."""
    result = subprocess.run(
        [str(a) for a in args],
        stdout=subprocess.PIPE,
        text=True,
        env={**os.environ, "LC_ALL": "C", **(env or {})},
        check=False,
    )
    if result.returncode:
        sys.exit(f"{result.stdout}\n{args[0]} failed with status {result.returncode}")
    return result.stdout


def sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def root_partition(image: str, work: Path) -> Path:
    """Copy the cloud image's root partition, its largest, to a raw file."""
    disk, root = work / "disk.raw", work / "root.raw"
    run("qemu-img", "convert", "-O", "raw", image, disk)
    table = json.loads(run("sfdisk", "--json", disk))["partitiontable"]
    partition = max(table["partitions"], key=lambda p: p["size"])
    sector = table["sectorsize"]
    run(
        "dd",
        f"if={disk}",
        f"of={root}",
        "bs=4M",
        "iflag=skip_bytes,count_bytes",
        f"skip={partition['start'] * sector}",
        f"count={partition['size'] * sector}",
        "conv=sparse",
        "status=none",
    )
    disk.unlink()
    return root


def parse_apt_uris(output: str) -> list[dict[str, str]]:
    """Parse `apt-get --print-uris`: 'URL' FILE SIZE SHA256:HASH lines."""
    packages = []
    for line in output.splitlines():
        if not line.startswith("'"):
            continue
        match = re.fullmatch(r"'([^']+)' (\S+) \d+ SHA256:([0-9a-f]{64})", line)
        if match is None:
            sys.exit(f"unexpected apt-get --print-uris line: {line}")
        url, _, digest = match.groups()
        name = unquote(url.rsplit("/", 1)[1])
        packages.append({"name": name, "url": url, "sha256": digest})
    return packages


def check_exact_versions(packages: list[dict[str, str]], requested: list[str]) -> None:
    """Require an exact version for packages from repositories without snapshots.

    Otherwise the next release would change the lock with the same requests.
    """
    # apt also takes patterns such as `docker-ce=5:29*`, which aren't exact.
    exact = {
        match[1]
        for request in requested
        if (match := re.fullmatch(r"([^=]+)=[A-Za-z0-9.+~:-]+", request))
    }
    for package in packages:
        name = package["name"].split("_")[0]
        if not package["url"].startswith(f"{UBUNTU_SNAPSHOT}/") and name not in exact:
            sys.exit(f"request an exact version of {name}: {package['url']}")


def resolve_ubuntu(
    layer: dict, arch: str, root: Path, work: Path
) -> list[dict[str, str]]:
    request = layer["request"]

    def dump(source: str, target: Path) -> Path:
        # debugfs reports a missing file only on stderr.
        run("debugfs", "-R", f"dump {source} {target}", root)
        if not target.is_file() or not target.stat().st_size:
            sys.exit(f"the base image has no {source}")
        return target

    apt = work / "apt"
    for directory in (
        "etc/apt.conf.d",
        "etc/preferences.d",
        "etc/sources.list.d",
        "state/lists/partial",
        "cache/archives/partial",
    ):
        (apt / directory).mkdir(parents=True)
    status = dump("/var/lib/dpkg/status", apt / "status")
    keyring = dump(UBUNTU_KEYRING, apt / "ubuntu.gpg")

    debian_arch = DEBIAN_ARCH[arch]
    sources = [
        {
            "URIs": f"{UBUNTU_SNAPSHOT}/{request['snapshot']}",
            "Suites": "noble noble-updates noble-security",
            "Components": "main universe",
            "Signed-By": keyring,
        }
    ] + [
        {
            "URIs": repository["url"],
            "Suites": repository["suite"],
            "Components": repository["component"],
            "Signed-By": layer["keys"][repository["key"]["url"]],
        }
        for repository in request.get("repositories", [])
    ]
    (apt / "etc/sources.list.d/lock.sources").write_text(
        "\n".join(
            "Types: deb\n"
            f"Architectures: {debian_arch}\n"
            + "".join(f"{field}: {value}\n" for field, value in source.items())
            for source in sources
        )
    )
    config = apt / "apt.conf"
    config.write_text(
        f"""\
APT::Architecture "{debian_arch}";
APT::Architectures {{ "{debian_arch}"; }};
APT::Install-Recommends "false";
APT::Sandbox::User "";
APT::Update::Error-Mode "any";
Acquire::ForceHash "SHA256";
Acquire::Languages "none";
Dir::Etc "{apt}/etc";
Dir::State "{apt}/state";
Dir::State::status "{status}";
Dir::Cache "{apt}/cache";
"""
    )
    env = {"APT_CONFIG": str(config)}
    run("apt-get", "-q", "update", env=env)
    packages = parse_apt_uris(
        run(
            "apt-get",
            "-qq",
            "--no-remove",
            "--print-uris",
            "install",
            *request["packages"],
            env=env,
        )
    )
    check_exact_versions(packages, request["packages"])
    return packages


def koji_url(filename: str, source_rpm: str) -> str:
    """The build system's permanent URL of an RPM, from its source RPM's name."""
    name, version, release = source_rpm.removesuffix(".src.rpm").rsplit("-", 2)
    arch = filename.removesuffix(".rpm").rsplit(".", 1)[1]
    return "/".join(
        [KOJI, *(quote(part) for part in (name, version, release, arch, filename))]
    )


def koji_package(mirrored: Path, work: Path) -> dict[str, str]:
    """Pin Koji's copy of an RPM dnf downloaded.

    Koji keeps the unsigned RPM for good but prunes signed copies, so the file
    differs from the mirrors'. The signature isn't part of the header, whose
    digest also covers the payload: equal header digests mean equal packages.
    """

    def query(path: Path) -> list[str]:
        return run(
            "rpm",
            "-qp",
            "--nosignature",
            "--qf",
            "%{SOURCERPM}\n%{SHA256HEADER}",
            path,
        ).split("\n")

    source_rpm, header = query(mirrored)
    if not re.fullmatch("[0-9a-f]{64}", header):
        sys.exit(f"{mirrored.name} has no SHA-256 header digest")
    url = koji_url(mirrored.name, source_rpm)
    copy = work / "koji.rpm"
    with urllib.request.urlopen(url, timeout=60) as response, copy.open("wb") as file:
        shutil.copyfileobj(response, file)
    run("rpmkeys", "--checksig", "--nosignature", copy)
    if query(copy) != [source_rpm, header]:
        sys.exit(f"{url} isn't the package in the Fedora repository")
    return {"name": mirrored.name, "url": url, "sha256": sha256(copy)}


def resolve_fedora(
    layer: dict, arch: str, root: Path, work: Path
) -> list[dict[str, str]]:
    request = layer["request"]
    base, install_root, downloads = work / "base", work / "root", work / "rpms"
    for directory in (base, install_root, downloads):
        directory.mkdir()

    def restore(path: str) -> Path:
        # The root filesystem is the Btrfs subvolume `root`. The pattern has to
        # match each parent directory too.
        parts = f"root/{path}".split("/")
        pattern = "(|/.*)" + ")" * len(parts)
        pattern = "^/(|" + "(|/".join(re.escape(part) for part in parts) + pattern + "$"
        run("btrfs", "restore", "--symlink", "--path-regex", pattern, root, base)
        restored = base / "root" / path
        if not restored.is_dir():
            sys.exit(f"the base image has no /{path}")
        return restored

    # dnf looks for the database where its own rpm keeps it.
    database = install_root / run("rpm", "--eval", "%_dbpath").strip().lstrip("/")
    shutil.copytree(restore("usr/lib/sysimage/rpm"), database)
    release = request["release"]
    key = restore("etc/pki/rpm-gpg") / f"RPM-GPG-KEY-fedora-{release}-primary"

    config = work / "dnf.conf"
    base_urls = " ".join(
        f"{url}/{release}/Everything/{arch}/os/" for url in FEDORA_RELEASES
    )
    config.write_text(
        f"""\
[main]
cachedir={work}/cache
gpgcheck=1
install_weak_deps=0
logdir={work}/log
persistdir={work}/persist
plugins=0
reposdir=/dev/null

[fedora]
name=fedora
baseurl={base_urls}
gpgkey=file://{key}
"""
    )
    # dnf refuses to install without root, even into a scratch directory.
    run(
        "fakeroot",
        "dnf",
        "--assumeyes",
        f"--config={config}",
        f"--installroot={install_root}",
        f"--releasever={release}",
        f"--forcearch={arch}",
        "--downloadonly",
        f"--downloaddir={downloads}",
        "install",
        *request["packages"],
    )
    return [koji_package(path, work) for path in downloads.glob("*.rpm")]


RESOLVERS = {"fedora": resolve_fedora, "ubuntu": resolve_ubuntu}


def lock_layer(name: str, layer: dict) -> dict:
    request = layer["request"]
    locked = {"request": request}
    for arch, base in layer["bases"].items():
        print(f"Resolving {name} for {arch}", file=sys.stderr)
        with tempfile.TemporaryDirectory(prefix="tmachine-lock-") as directory:
            work = Path(directory)
            root = root_partition(base["image"], work)
            packages = RESOLVERS[request["distro"]](layer, arch, root, work)
        if not packages:
            sys.exit(f"the base of {name} already has every requested package")
        locked[arch] = {
            "base": base["hash"],
            "packages": sorted(packages, key=lambda package: package["name"]),
        }
    return locked


def main() -> None:
    requests, lock = Path(sys.argv[1]), Path(sys.argv[2])
    locked = {
        name: lock_layer(name, layer)
        for name, layer in json.loads(requests.read_text()).items()
    }
    lock.write_text(json.dumps(locked, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
