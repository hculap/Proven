"""Import only the independently replayed checker and its original build receipt."""

from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import artifacts
from toolchain.actions import require, sha
from toolchain.cycle.checker_replay import check
from toolchain.m0 import library
from toolchain.m0.library import read


def fetch(root):
    lock = read(HERE / "acceptance.lock.json")
    meta = artifacts.run_info(lock["run"], lock["commit"], "acceptance")
    require(all(lock[k] == v for k, v in meta.items()), "checker revision")
    payload = artifacts.lookup(lock["run"], "acceptance-" + str(lock["attempt"]))
    require(payload == lock["artifact"], "checker archive")
    outside = root.parent / "checker-replay"
    artifacts.download(payload, outside / "artifact")
    tar = outside / "artifact/acceptance.tar.zst"
    require(sha(tar) == lock["archiveSha256"], "archive changed")
    library.unpack(tar, outside / "review", ("evidence", "checksums.txt"))
    review = check(outside / "review")
    require(review["programSha256"] == lock["programSha256"], "checker identity")
    source = outside / "review/evidence/acceptance/checked"
    root.mkdir(mode=0o700)
    require(sha(source / "binding.json") == lock["bindingSha256"], "checker binding")
    for item in ("program", "binding.json"):
        shutil.copyfile(source / item, root / item)
    (root / "program").chmod(0o500)
    (root / "binding.json").chmod(0o400)
    print(review)


if __name__ == "__main__":
    fetch(Path(sys.argv[1]).absolute())
