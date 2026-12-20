"""Measure a distribution Python runtime from dpkg on the trusted disposable host."""

import hashlib
import os
import re
import subprocess
from pathlib import Path

from toolchain.trials.channel import identity
from toolchain.trials.judge.records import checksum, digest, exact, require, tree

PYTHON = "usr/bin/python3.12"
PACKAGES = ("python3.12-minimal", "libpython3.12-minimal", "libpython3.12-stdlib")
DEPENDS = {
    "libc6": ("libc.so.6", "libm.so.6"),
    "zlib1g": ("libz.so.1",),
    "libexpat1": ("libexpat.so.1",),
    "libssl3t64": ("libcrypto.so.3",),
    "liblzma5": ("liblzma.so.5",),
    "libbz2-1.0": ("libbz2.so.1.0",),
}
EXTENSIONS = {"_json", "_hashlib", "_bz2", "_lzma"}


def dpkg(*args):
    return subprocess.check_output(
        ["/usr/bin/dpkg-query", *args],
        stdin=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        text=True,
    )


def package(name, architecture):
    status, arch, version = dpkg(
        "-W", "-f=${db:Status-Status} ${Architecture} ${Version}", name
    ).split()
    require(
        status == "installed" and arch == architecture, "missing distribution package"
    )
    # dpkg provides checksums for local package consistency. Trust in that
    # database comes from the independently authenticated hosted runner image.
    entries = {}
    for line in dpkg("--control-show", name, "md5sums").splitlines():
        pin, filename = line.split("  ", 1)
        if filename.startswith(("usr/bin/", "usr/lib/", "lib/")):
            path = (Path("/") / filename).resolve()
            require(
                path not in entries or entries[path] == pin, "conflicting dpkg alias"
            )
            entries[path] = pin
    return version, entries


def measure(root):
    """Copy only stdlib sources, the four needed extensions and their system libraries."""
    machine = os.uname().machine
    arch = {"x86_64": "amd64", "aarch64": "arm64"}[machine]
    versions, files = {}, {}
    folder = Path("/usr/lib") / (machine + "-linux-gnu")
    loader = {
        "amd64": "lib64/ld-linux-x86-64.so.2",
        "arm64": "lib/ld-linux-aarch64.so.1",
    }[arch]

    def copy(name, src, sums):
        src = src.resolve(strict=True)
        mode = src.stat()
        require(
            src in sums
            and mode.st_uid == 0
            and not mode.st_mode & 0o022
            and src.is_file()
            and name not in files,
            "untrusted runtime file",
        )
        raw = src.read_bytes()
        require(
            hashlib.md5(raw, usedforsecurity=False).hexdigest() == sums[src],
            "dpkg mismatch",
        )
        files[name] = digest(raw)
        if root is not None:
            dest = root / name
            dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            with dest.open("xb") as file:
                file.write(raw)
            dest.chmod(0o500 if name in (PYTHON, loader) else 0o400)

    found = set()
    for name in PACKAGES:
        versions[name], sums = package(name, arch)
        for src in sums:
            path = str(src.relative_to("/"))
            if (
                path == PYTHON
                or path.startswith("usr/lib/python3.12/")
                and path.endswith(".py")
            ):
                copy(path, src, sums)
            elif (
                path.startswith("usr/lib/python3.12/lib-dynload/")
                and path.endswith(".so")
                and src.name.split(".")[0] in EXTENSIONS
            ):
                copy(path, src, sums)
                found.add(src.name.split(".")[0])
    require(
        found == EXTENSIONS and "usr/lib/python3.12/os.py" in files, "incomplete stdlib"
    )
    for name, libs in DEPENDS.items():
        versions[name], sums = package(name, arch)
        for lib in libs:
            copy("lib/" + folder.name + "/" + lib, folder / lib, sums)
        if name == "libc6":
            copy(loader, Path("/") / loader, sums)
    if root is not None:
        require(tree(root) == files, "different staged interpreter")
    return {
        "architecture": arch,
        "packages": versions,
        "pythonSha256": files[PYTHON],
        "files": len(files),
        "runtimeSha256": identity(files),
    }


def verify(value):
    exact(value, "architecture packages pythonSha256 files runtimeSha256")
    versions = value["packages"]
    require(
        value["architecture"] == "amd64"
        and type(value["files"]) is int
        and value["files"] > 100
        and versions.keys() == set(PACKAGES) | set(DEPENDS)
        and all(re.fullmatch(r"[a-zA-Z0-9.+~:-]+", v) for v in versions.values())
        and all(versions[name].startswith("3.12.") for name in PACKAGES)
        and checksum(value["pythonSha256"])
        and checksum(value["runtimeSha256"]),
        "wrong interpreter or incomplete distribution measurement",
    )
