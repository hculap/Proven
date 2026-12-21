"""Recover only authenticated inputs of the completed official bootstrap."""

import json
import os
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parent))
import artifacts

LOCK = HERE.parent / "compiler.lock.json"
BASE = HERE.parents[1] / "out/build"
CHECKPOINT = {
    "name": "handoff-stage2",
    "id": 17333611358,
    "digest": "sha256:294c78dd2454dd9c651b5f13208e6c5593dbef304820825029cbd4f1270a87b6",
    "size_in_bytes": 93746268,
}


def fetch():
    artifacts.require(
        artifacts.digest(LOCK) == "69803bd86c528fe7d1ef9f6a730bdc26268891f46a91ae5c5059076a50446ada",
        "different authenticated compiler input",
    )
    data = json.loads(LOCK.read_bytes())
    artifacts.fetch(LOCK, BASE / "compiler")
    actual = artifacts.lookup(data["run"], CHECKPOINT["name"])
    artifacts.require(actual == CHECKPOINT, "different bootstrap checkpoint")
    artifacts.download(actual, BASE / "checkpoint")
    artifacts.require(
        artifacts.digest(BASE / "checkpoint/checkpoint.tar.zst") == data["handoffs"]["stage2"],
        "checkpoint content changed",
    )
    with (BASE / "evidence/bootstrap.json").open("x") as stream:
        print(json.dumps({"checkpoint": actual, "verifiedCompiler": data}, sort_keys=True), file=stream)


if __name__ == "__main__":
    os.umask(0o077)
    fetch()
