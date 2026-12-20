"""Fetch the original M0 witness. Never accept a current branch artifact."""

import json
import sys
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain import artifacts
from toolchain.actions import require, sha


def fetch():
    lock = json.loads((REPO / "toolchain/library.lock.json").read_bytes())
    meta = artifacts.run_info(lock["run"], lock["commit"], "m0")
    require(all(lock[k] == v for k, v in meta.items()), "M0 run identity")
    item = artifacts.lookup(lock["run"], "m0-" + str(lock["attempt"]))
    require(item == lock["measurement"], "M0 artifact identity")
    target = REPO / "out/build/qualification-m0"
    artifacts.download(item, target)
    require(
        sha(target / "m0.tar.zst") == lock["evidenceSha256"], "M0 measurement digest"
    )
    print(json.dumps({"m0": meta, "artifact": item, "sha256": lock["evidenceSha256"]}))


if __name__ == "__main__":
    fetch()
