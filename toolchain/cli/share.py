"""Stage authenticated starter profiles in the disconnected SDK builder."""

import hashlib
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.cli import materials
from toolchain.cli.prepare import (
    INPUTS,
    WORK,
    checksums,
    copy,
    put,
    read,
    relative,
    require,
    sha,
    snapshot,
)
from toolchain.distribution.payload import projects, runner

ADMISSION = {
    f"reviews/iteration-{view}.json": (f"validation/iteration/{view}", f"tests/iteration-domain/{view}")
    for view in ("baseline", "edited", "repair")
}


def alternate(destination, tracked):
    """Apply the exact reviewed test edit. Ship no incomplete proof source."""
    selector = "toolchain/cli/hello-control.json"
    require(sha(REPO / selector) == tracked[selector], "changed control")
    control = read(REPO / selector)
    original = destination / "examples/hello"
    edited = destination / "examples/hello-edited"
    files = snapshot(original)
    require(set(control["edit"]) <= files.keys(), "control changes starter layout")
    for path, digest in files.items():
        if path in control["edit"]:
            change = control["edit"][path]
            require(change["before"] == digest, "stale edit")
            (edited / path).parent.mkdir(parents=True, exist_ok=True)
            put(edited / path, change["text"].encode())
        else:
            copy(original / path, edited / path, digest)
    rule = read(destination / "reviews/hello-edited.json")
    allowed = {}
    for path, change in control["broken"].items():
        require(
            path in rule["writable"]
            and sha(edited / relative(path)) == change["before"],
            "unreviewed or stale diagnostic fixture",
        )
        allowed[path] = hashlib.sha256(change["text"].encode()).hexdigest()
    require(rule["approvedEdits"] == [allowed], "incorrect diagnostic inputs")


def stage(destination, tracked, identity):
    destination.mkdir(parents=True, mode=0o700)
    registry = {
        "revision": identity["revision"],
        "image": identity["image"],
        "starter": "examples/hello",
        "policies": ["reviews/hello.json", "reviews/hello-edited.json", *ADMISSION],
    }
    sources = {}
    for key in registry["policies"]:
        rule = read(REPO / (INPUTS + key))
        require(
            rule["profile"] == "general-v1" and not rule["b15"], "invalid SDK policy"
        )
        sources[key] = INPUTS + key
        for directory in [rule["baseline"], *rule.get("parents", [])]:
            target, source = ADMISSION.get(key, (directory, directory))
            require(directory == target, "different reviewed project path")
            for path in tracked:
                if path.startswith(relative(source) + "/"):
                    destination_key = relative(target + path[len(source):])
                    require(sources.get(destination_key, path) == path, "conflicting reviewed input")
                    sources[destination_key] = path
        for field in ("claims", "mutations", "tests", "reference"):
            path = relative(rule[field])
            sources[path] = INPUTS + path
        claims = read(REPO / sources[rule["claims"]])
        for claim in claims["properties"]:
            path = relative(claim["source"])
            if path not in sources:
                require(path.startswith("clauses/"), "unknown formula source")
                sources[path] = INPUTS + path
    for target, source in sources.items():
        copy(REPO / source, destination / target, tracked[source])
    docs = materials.assemble(destination / registry["starter"], tracked)
    alternate(destination, tracked)
    put(
        destination / "projects.json",
        json.dumps(registry, sort_keys=True).encode() + b"\n",
    )
    files = snapshot(destination)
    expected = {
        "examples/hello-edited/" + path
        for path in snapshot(destination / "examples/hello")
    }
    help_files = {registry["starter"] + "/" + name for name in docs}
    require(
        set(files) == {*sources, *expected, *help_files, "projects.json"},
        "unexpected SDK input",
    )
    projects(destination, files, identity["revision"])
    return registry


if __name__ == "__main__":
    require(
        Path.cwd() == WORK and os.geteuid() and os.statvfs(REPO).f_flag & os.ST_RDONLY,
        "isolated SDK builder required",
    )
    print(
        json.dumps(
            stage(
                WORK / "distribution/share",
                checksums(WORK / "evidence/proven.sha256"),
                runner(WORK),
            )
        )
    )
