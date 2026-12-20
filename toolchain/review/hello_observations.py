"""Reacquire the pinned R6 Hello exchanges and check each request and response."""

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from toolchain import artifacts
from toolchain.actions import require, sha
from toolchain.cycle.measurement import tracked
from toolchain.m0 import library

RECORDS = ROOT / "docs/evidence/intent-r6"
MEASUREMENT = "1f697def8d81a635975245d9bdea2bbd44380c806412e45d4add65a5ecba58f4"
READER = ROOT / "tests/intent/hello.py"


def observe(dest):
    path = RECORDS / "hello.json"
    require(sha(path) == MEASUREMENT, "reviewed measurement changed")
    receipt = json.loads(path.read_bytes())
    commit, run = receipt["commit"], receipt["run"]
    info = artifacts.run_info(run, commit, "intent-wire")
    require(info["attempt"] == 1 and info["branch"] == "feat/proven-native", "wrong worker")
    archive = artifacts.lookup(run, "intent-wire-1")
    require(archive == receipt["artifact"], "wrong artifact")
    require(not dest.exists(), "use a new destination")
    artifacts.download(archive, dest / "acquired")
    bundle = dest / "acquired/intent-wire.tar.zst"
    require(sha(bundle) == receipt["archiveSha256"], "wrong archive")
    review = dest / "review"
    library.unpack(bundle, review, {"evidence", "checksums.txt"})
    members = library.checked_files(review)
    evidence = review / "evidence"
    require(
        (evidence / "worker").read_text().splitlines() == [commit, str(run), "1"],
        "wrong measurement",
    )
    inputs = tracked(commit)
    require(
        (evidence / "inputs.sha256").read_text().splitlines()
        == [v + "  " + k for k, v in inputs.items()],
        "unrelated checkout",
    )
    result = {
        **info,
        "artifact": archive,
        "archiveSha256": sha(bundle),
        "files": len(members),
        "inputCount": len(inputs),
        "checksumsSha256": sha(review / "checksums.txt"),
        "observationsSha256": members["observations.json"],
    }
    raw = json.dumps(result, sort_keys=True, indent=2).encode() + b"\n"
    require(raw == path.read_bytes(), "reviewed evidence differs")
    require(
        (evidence / "observations.json").read_bytes()
        == (RECORDS / "hello-observations.json").read_bytes(),
        "reviewed observations differ",
    )
    require(sha(READER) == inputs["tests/intent/hello.py"], "changed corpus or reader")
    subprocess.run(
        [sys.executable, "-IBS", READER, "audit", evidence],
        cwd=ROOT,
        check=True,
    )
    (dest / "authenticated.json").write_bytes(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("out", type=Path)
    observe(parser.parse_args().out.absolute())
