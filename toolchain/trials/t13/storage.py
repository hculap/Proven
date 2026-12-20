"""Private offline file operations. Never follow links or read special files."""

import os
import re
import stat
from pathlib import Path

from admission import require
from overlay import sha


def absolute(value):
    path = Path(value)
    require(
        path.is_absolute() and path.as_posix() == value and ".." not in path.parts and path != Path("/"),
        "need normalized absolute paths",
    )
    return path


def name(path, installed=False):
    if installed and path in ("locks/.bazelrc", "locks/.bazelversion"):
        return path
    parts = path.split("/")
    require(
        1 <= len(parts) <= 16
        and all(
            re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]{0,125}", p) or p in (".claude", ".agents")
            for p in parts
        ),
        "invalid relative path",
    )
    return path


def directory(path):
    require(path.resolve(strict=True) == path and stat.S_ISDIR(path.lstat().st_mode), "indirect directory")
    return path


def disjoint(*paths):
    for i, path in enumerate(paths):
        for other in paths[:i]:
            require(not (path.is_relative_to(other) or other.is_relative_to(path)), "overlapping input paths")


def fresh(path):
    root = directory(path.parent)
    require(
        root.stat().st_uid == os.geteuid() and stat.S_IMODE(root.stat().st_mode) == 0o700,
        "output parent must be private 0700",
    )
    path.mkdir(mode=0o700)


FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_RDONLY


def file(path, limit=4 << 20, executable=False, *, fd=None):
    if fd is None:
        directory(path.parent)
    # Check before opening and again through the file descriptor.
    first = os.stat(path, dir_fd=fd, follow_symlinks=False)
    require(
        stat.S_ISREG(first.st_mode)
        and first.st_nlink == 1
        and first.st_size <= limit
        and not first.st_mode & (0o7000 if executable else 0o7111),
        "non-regular, linked, executable or oversized file",
    )
    with os.fdopen(os.open(path, FLAGS, dir_fd=fd), "rb") as stream:
        raw = stream.read(limit + 1)
        last = os.fstat(stream.fileno())
    require(
        os.path.samestat(first, last)
        and first.st_ctime_ns == last.st_ctime_ns
        and first.st_size == len(raw)
        and last.st_nlink == 1,
        "input changed during read",
    )
    return raw


def tree(root, *, installed=False, allow_output=False):
    """Use directory descriptors throughout the candidate traversal."""
    out = {}
    total = 0

    def visit(path, parent, prefix):
        nonlocal total
        fd = os.open(path, FLAGS | os.O_DIRECTORY, dir_fd=parent)
        try:
            before = os.fstat(fd)
            found = sorted(os.listdir(fd))
            require(0 < len(found) <= 512, "empty or oversized directory")
            for part in found:
                key = name(prefix + part, installed)
                mode = os.stat(part, dir_fd=fd, follow_symlinks=False).st_mode
                if key == "out" and allow_output:
                    require(stat.S_ISDIR(mode), "indirect application output")
                    continue
                if stat.S_ISDIR(mode):
                    visit(part, fd, key + "/")
                    continue
                require(len(out) < 1024, "file count")
                raw = file(
                    part, (128 if installed else 4) << 20, installed and key == "checker/program", fd=fd
                )
                total += len(raw)
                require(total <= (256 if installed else 16) << 20, "input size")
                out[key] = raw
            require(before.st_ctime_ns == os.fstat(fd).st_ctime_ns, "directory changed")
        finally:
            os.close(fd)

    visit(directory(root), None, "")
    return out


def put(root, relative, raw, mode=0o400, installed=False):
    destination = root / name(relative, installed)
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory(destination.parent)
    with destination.open("xb") as target:
        target.write(raw)
        target.flush()
        os.fchmod(target.fileno(), mode)
        os.fsync(target.fileno())
    return sha(raw)


def write_tree(root, contents, *, installed=False):
    require(contents, "empty output")
    root.mkdir(mode=0o700)
    for k, raw in sorted(contents.items()):
        put(root, k, raw, 0o500 if installed and k == "checker/program" else 0o400, installed)
    require(tree(root, installed=installed) == contents, "written bytes differ")
