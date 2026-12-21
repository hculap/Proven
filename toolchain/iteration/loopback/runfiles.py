"""Audit only the internal Bazel outputs observed independently in run 50914592451."""

import hashlib
import os
import stat
from pathlib import Path


# Same output root over all six edited builds, and in the cold direct attempt.
APP = Path("/work/guest/home/.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2"
           "/execroot/_main/bazel-out/k8-fastbuild/bin/app")
FILES = {
    "hello.repo_mapping": ("664b1d137951e26bf69bcd778768e3acc5ff57f950c1a8b0d77729f7328424b0", 14),
    "hello.runfiles_manifest": ("7e4ce17197f47259fa3bf710c2046c5d311aee1603860bb4bf58539f97995d0f", 301),
}
TREE = "hello.runfiles"
DIRS = {TREE, TREE + "/_main", TREE + "/_main/app"}
LINKS = {
    TREE + "/MANIFEST": "hello.runfiles_manifest",
    TREE + "/_repo_mapping": "hello.repo_mapping",
    TREE + "/_main/app/hello": "hello",
}
ROOTS = {TREE, *FILES}


def need(ok):
    if not ok:
        raise ValueError("unexpected Bazel runfiles")


def inspect(root, read, failed):
    """No entry in this manifest can supply an action product."""
    need(root == APP and root.resolve(strict=True) == root)
    seen = {}

    def visit(path):
        name = path.relative_to(root).as_posix()
        before = path.lstat()
        need((before.st_uid, before.st_gid) == (os.getuid(), os.getgid()))
        kind = stat.S_IFMT(before.st_mode)
        mode = stat.S_IMODE(before.st_mode)
        if name in DIRS:
            need(kind == stat.S_IFDIR and mode == 0o700)
            seen[name] = {"directory": True}
            for member in path.iterdir():
                visit(member)
        elif name in LINKS:
            need(kind == stat.S_IFLNK and before.st_nlink == 1)
            target = os.readlink(path)
            need(target == str(root / LINKS[name]))
            seen[name] = {"target": target}
        else:
            need(name in FILES and kind == stat.S_IFREG and mode == 0o555 and before.st_nlink == 1)
            pin, size = FILES[name]
            need(before.st_size == size and hashlib.sha256(read(path, size)).hexdigest() == pin)
            seen[name] = {"sha256": pin}
        after = path.lstat()
        need(before[:7] == after[:7] and before.st_ctime_ns == after.st_ctime_ns
             and before.st_mtime_ns == after.st_mtime_ns)

    for name in sorted(ROOTS):
        path = root / name
        if os.path.lexists(path):
            visit(path)
    # A refused action may have no runfiles or only the earlier Bazel metadata.
    need(failed or seen.keys() == DIRS | LINKS.keys() | FILES.keys())
    return seen


def check(root, read, failed, collect):
    before = inspect(root, read, failed)
    products = collect(root, internal=True)
    need(before == inspect(root, read, failed))
    return products, before
