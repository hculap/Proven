"""Offline AG03 preparation from an authenticated installed starter measurement.

Produces an identical, disposable public sample. Does not launch an agent or
let the model client access a login, checkout, validator or live build host.
"""
import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.cli.materials import entries, inspect
from toolchain.cli.prepare import copy, read, require, sha, snapshot


def stage(measurement, lock_sha256, target):
    lock = measurement / "sdk.lock.json"
    manifest = read(measurement / "result.json")
    creation = read(measurement / "create-starter.json")
    require(
        creation["command"] == "new" and creation["exit"] == 0
        and sha(lock) == manifest["sdkLockSha256"] == lock_sha256,
        "expected the pinned successful starter pack",
    )
    prefix = "share/templates/hello/"
    expected = {
        name.removeprefix(prefix): file["sha256"]
        for name, file in read(lock)["entries"].items()
        if name.startswith(prefix) and file["kind"] == "file"
    }
    sources = entries()
    project = REPO / "examples/hello"
    all_names = {**{k:"examples/hello/" + k for k in snapshot(project)}, **sources}
    require(expected.keys() == all_names.keys(), "starter file inventory changed")
    target.mkdir(mode=0o700)
    for name in sorted(expected.keys()):
        copy(REPO / all_names[name], target / name, expected[name])
    observed = inspect(target)
    require(
        observed == read(measurement / "installed-materials.json")
        and snapshot(target) == expected, "different installed sample",
    )
    return dict(
        archiveSha256=manifest["assets"]["archive"]["sha256"], lockSha256=sha(lock),
        cliSha256=manifest["cliSha256"], executed=sha(measurement / "create-starter.json"),
        starter=expected, procedures=sorted(observed),
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--measurement", required=True, type=Path)
    p.add_argument("--lock-sha256", required=True)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args()
    print(json.dumps(stage(args.measurement.absolute(), args.lock_sha256, args.out.absolute()),
                     indent=2, sort_keys=True))
