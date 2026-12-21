"""Download immutable inputs of the separately verified compiler rebuild."""

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parent))
import artifacts

BASE = HERE.parents[1] / "out/build"
BUILD = 50854355563
REV = "d5dadfbb71593b5e9b9f07364feb2c52d3388dab"
PIN = {
    "name": "bootstrap-objects-1",
    "id": 17459064743,
    "digest": "sha256:72b4b23767ba90e48f2056e143511edf46a975de25fc267295760c0ec48dbc53",
    "size_in_bytes": 149818564,
}
DATA = "87af93174a1111d980a4b0d3f626ebe696cd3991c07f078a59dc1a1886356e5e"


def main():
    os.umask(0o077)
    run = artifacts.run_info(BUILD, REV, "worker-base")
    artifacts.require(
        run["attempt"] == 1 and run["branch"] == "feat/proven-native",
        "wrong predecessor",
    )
    actual = artifacts.lookup(BUILD, PIN["name"])
    artifacts.require(actual == PIN, "different bootstrap objects")
    path = BASE / "objects"
    artifacts.download(actual, path)
    artifacts.require(
        [p.name for p in path.iterdir()] == ["base.tar.zst"]
        and artifacts.digest(path / "base.tar.zst") == DATA,
        "wrong object archive",
    )
    with (BASE / "evidence/predecessor.json").open("x") as stream:
        print(
            json.dumps({"run": run, "archive": PIN, "content": DATA}, sort_keys=True),
            file=stream,
        )


if __name__ == "__main__":
    main()
