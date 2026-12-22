"""Admission compiler controls. Import nine source files per approved view, never a build product."""

import hashlib
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))

from toolchain import artifacts
from toolchain.artifacts import require

ROOT = REPO / "out" / "admission-sources"
RUN = 50856660266
REV = "a2ed0e123604788828d994ea78ed4d950971d9b1"
# Outer ZIP metadata, inner zstd, then the compact sorted path-digest map.
INPUTS = {
    "baseline": (17462870624, 12911122, "bd64fa014a9d22d1947610d2ac9efd628d88986aeba1acf4aec5888268aedbe2",
                 "add03823408b5f57e5b8f4ad3350a1553c59f6594ad30e6ddfceb249f3834d89",
                 "9815d67a509e05f17832ac7294af8de0839285b65aaf29bbba70ad820c4c0cd8"),
    "edited": (17462910569, 12794588, "edacfb268ec9630f04b7ca3713363a3d8111f0100a991e127ef96e6a781c8633",
               "f9cb7a7dbf3c21ef170e5a362e3e0f6b79bbb451bda36577c562dc382a2b6e26",
               "2857be119534e40002cf41ce191d15d4fbf996bd7bdb12a4cf401d4f64be0111"),
    "repair": (17461934017, 13050123, "ae05354dd1688978738d07605a2b38ddc07dc2d57f0f03016cb033b1ab82c338",
               "6e06c2b699abc2c30c3e4afc3134770d1681138be8a563aefb640fc903d4e93e",
               "c94b0db545c3789ff831b6e96d74a82b13fc6d34b258f8cc02aac820c177e40e"),
}
NAMES = frozenset(("BUILD.bazel", "proofs/Lib.antt", "proofs/Invariants.antt", "specs/G7Declaration.antt",
                   "specs/Generality.antt", "specs/Lib.antt", "src/main.rt", "src/openapi.json", "src/witnesses.rt"))
START = "evidence/domain/candidate/app/"


def record(view):
    actor, size, outer, inner, source = INPUTS[view]
    return {"artifact": {"id": actor, "name": f"iteration-domain-{view}-1",
                         "size_in_bytes": size, "digest": "sha256:" + outer},
            "archiveSha256": inner, "inputsSha256": source}


def fetch():
    require(artifacts.run_info(RUN, REV, "iteration-domain") == {
        "run": RUN, "attempt": 1, "commit": REV, "repository": "hculap/Proven",
        "branch": "feat/proven-native", "workflow": ".github/workflows/iteration-domain.yml",
    }, "wrong original Admission proofs")
    ROOT.mkdir(mode=0o700)
    for view in INPUTS:
        item = record(view)["artifact"]
        require(artifacts.lookup(RUN, item["name"]) == item, "unexpected Admission artifact")
        artifacts.download(item, ROOT / view)


def unpack(view, archive):
    require(archive.resolve(strict=True) == archive and archive.is_file()
            and archive.stat().st_nlink == 1 and artifacts.digest(archive) == record(view)["archiveSha256"],
            "unmeasured Admission data")
    selected = {}
    # Only read the nine exact paths. Never extract the archive to the filesystem.
    with subprocess.Popen(["zstd", "-dc", "--", str(archive)], stdout=subprocess.PIPE) as stream:
        try:
            with tarfile.open(fileobj=stream.stdout, mode="r|") as reader:
                for entry in reader:
                    if not entry.name.startswith(START):
                        continue
                    name = entry.name[len(START):]
                    if name in ("proofs", "specs", "src"):
                        require(entry.isdir(), "wrong source hierarchy")
                        continue
                    require(name in NAMES and name not in selected and entry.isreg() and not entry.sparse
                            and not entry.mode & 0o7111 and 0 < entry.size <= 1 << 20, "unexpected source")
                    with reader.extractfile(entry) as src:
                        selected[name] = src.read()
                    require(len(selected[name]) == entry.size, "short source")
            while stream.stdout.read(65536):
                pass
            require(stream.wait() == 0, "source decompression failed")
        finally:
            if stream.poll() is None:
                stream.kill()
    hashes = {k: hashlib.sha256(v).hexdigest() for k, v in selected.items()}
    encoded = json.dumps(hashes, sort_keys=True, separators=(",", ":")).encode()
    require(selected.keys() == NAMES and hashlib.sha256(encoded).hexdigest() == record(view)["inputsSha256"],
            "wrong approved sources")
    return selected


def stage(inputs, evidence):
    require(not {"GH_TOKEN", "GITHUB_TOKEN"} & os.environ.keys(), "unexpected credentials")
    for view in INPUTS:
        for key, raw in unpack(view, ROOT / view / "domain.tar.zst").items():
            output = inputs / "sources" / view / key
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as item:
                item.write(raw)
    with (evidence / "admission-sources.json").open("x") as receipt:
        print(json.dumps({"run": RUN, "revision": REV, "releaseCredit": False,
                          "inputs": {v: record(v) for v in INPUTS}}, sort_keys=True), file=receipt)


if __name__ == "__main__":
    require(sys.argv[1:] == ["fetch"], "fetch only")
    os.umask(0o077)
    fetch()
