"""Stage authenticated starter profiles in the disconnected SDK builder."""

import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.cli.prepare import (
    INPUTS,
    WORK,
    checksums,
    copy,
    put,
    read,
    relative,
    require,
    snapshot,
)
from toolchain.distribution.payload import projects, runner


def stage(destination, tracked, identity):
    destination.mkdir(parents=True, mode=0o700)
    registry = {
        "revision": identity["revision"],
        "image": identity["image"],
        "starter": "examples/hello",
        "policies": ["reviews/hello.json"],
    }
    sources = {}
    for key in registry["policies"]:
        rule = read(REPO / (INPUTS + key))
        require(rule["profile"] == "general-v1" and not rule["b15"], "invalid SDK policy")
        sources[key] = INPUTS + key
        for directory in [rule["baseline"], *rule.get("parents", [])]:
            for path in tracked:
                if path.startswith(relative(directory) + "/"):
                    sources[path] = path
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
    put(destination / "projects.json", json.dumps(registry, sort_keys=True).encode() + b"\n")
    files = snapshot(destination)
    require(set(files) == {*sources, "projects.json"}, "unexpected SDK input")
    projects(destination, files, identity["revision"])
    return registry


if __name__ == "__main__":
    require(
        Path.cwd() == WORK and os.geteuid() and os.statvfs(REPO).f_flag & os.ST_RDONLY,
        "isolated SDK builder required",
    )
    print(json.dumps(stage(WORK / "distribution/share",
                           checksums(WORK / "evidence/proven.sha256"), runner(WORK))))

