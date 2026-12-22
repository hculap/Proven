"""Observe a separate source build. Never supply a product or release verdict."""

import re
from pathlib import Path

from probes import require, sha

IMAGE = "c98f560f8c7029dd5d1f641c8505fe7cba04a125c14ee5702c1d6dfc38f44af8"
ADAPTER = "f86d4161005bc11582ac89e5c98e0206e29aaf72f35970cdaf85b8d1af701a16"
GRAPH = "d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16"
PRISTINE = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"


def authenticate(p, relay):
    compiler = p.INPUT / "worker"
    require(
        p.COMPILER == PRISTINE
        and compiler.resolve(strict=True) == compiler
        and compiler.stat().st_nlink == 1
        and compiler.stat().st_mode & 0o7777 == 0o555
        and sha(compiler) == IMAGE
        and (p.INPUT / "experiment.txt").read_bytes() == b"origin-01\n"
        and sha(p.INPUT / "relay.sh") == relay == ADAPTER,
        "unexpected compiler or wrapper",
    )


def compare(p, name, pins, outputs, relay):
    authenticate(p, relay)
    require(
        sha(p.RESULT / (name + "-graph/program.json")) == GRAPH, "changed action graph"
    )
    # Compiler headers are intentionally different. The produced program
    # and its verdict must agree with the unmodified compiler in every view.
    require(
        outputs["hello"] == outputs["hello.verdict"] == pins[0]
        and tuple(outputs.values())[1:4] != pins[1:4],
        "publication mismatch or old compiler products",
    )
    if name in ("repair", "control"):
        changed = p.parse((p.RESULT / "changed/verified.json").read_bytes())
        require(outputs == changed["outputs"], "different current program outputs")


def eligible(role, name):
    require(
        role in {"hello.theorem", "hello.tests.theorem", "hello.verdict"},
        "different role",
    )
    if name == "judged" and role == "hello.verdict":
        return False
    relative = Path(name)
    require(
        relative.as_posix() == name
        and relative.parts in ((relative.name,), ("records", relative.name))
        and 0 < len(relative.name) <= 192
        and ".." not in name
        and re.fullmatch(r"[a-zA-Z0-9._'-]+", relative.name)
        and (
            relative.name.startswith(("Rattle-", "Quoted-"))
            or relative.name in ("Program.oantt", "Program.decls.oantt")
        )
        and relative.name.endswith(
            ".decls.oantt" if len(relative.parts) == 2 else ".oantt"
        ),
        "forbidden declaration input",
    )
    return True


def observed(p, name, previous):
    selected = {}
    for key, pin in previous.items():
        directory, leaf = key.split("/", 1)
        require(directory.endswith(".cache"), "unexpected output path")
        if eligible(directory.removesuffix(".cache"), leaf):
            selected[key] = pin
    require(selected, "missing declarations")
    p.record(p.RESULT / (name + "-transit.json"), previous)
    p.record(p.RESULT / (name + "-authorized.json"), selected)
    return selected
