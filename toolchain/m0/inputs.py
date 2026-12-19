"""Reconcile immutable controller sources and an independently staged M0 module."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from toolchain.actions import require, sha
from toolchain.m0.receipt import manifest


def staged(work):
    module = work / "external"
    repo = HERE.parents[1]
    fixture = work / "upstream/rattle/tests/outside"
    for package in ("numeric", "tcp"):
        require(
            manifest(HERE / package) == manifest(module / package),
            "staged " + package + " drift",
        )
    require(
        manifest(fixture / "src") == manifest(module / "src"), "changed outside program"
    )
    for src, path in [
        (fixture, "BUILD.bazel"),
        (repo, ".bazelrc"),
        (repo, ".bazelversion"),
        (repo, "MODULE.bazel.lock"),
    ]:
        require(sha(src / path) == sha(module / path), "changed " + path)
    expected = (
        (repo / "MODULE.bazel")
        .read_bytes()
        .replace(b'"upstream/rattle"', b'"../upstream/rattle"')
    )
    require((module / "MODULE.bazel").read_bytes() == expected, "changed module")
    allowed = {
        "numeric",
        "tcp",
        "BUILD.bazel",
        "src",
        "MODULE.bazel",
        "MODULE.bazel.lock",
        ".bazelrc",
        ".bazelversion",
        "faulty",
        "repeat",
        "syntax",
    }
    for path in module.iterdir():
        if path.name.startswith("bazel-") and path.is_symlink():
            continue
        require(
            not path.is_symlink() and path.name in allowed,
            "unexpected module entry " + str(path),
        )


if __name__ == "__main__":
    staged(Path.cwd())
