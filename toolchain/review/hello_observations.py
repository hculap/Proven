"""Reacquire a pinned Hello worker and check every request and response."""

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

RELEASES = {
    "r6": ("1f697def8d81a635975245d9bdea2bbd44380c806412e45d4add65a5ecba58f4", "hello.py"),
    "r7": ("670fb6e8b220c4ff6769ca588e4bed4ce3eb070ab49d5a69a790e4300f521103", "hello_r7.py"),
    "r8": ("0520cce3f94b0115d234306513e372e6a3803aebf018babca94634c1d46a20f4", "hello_r8.py"),
    "r9": ("e6b977fd277f26e2701f5cc839e25eef6c416ed1ccb2c8f6f93fcabd8802bd69", "hello_r9.py"),
}


def observe(dest, release="r6"):
    measurement, entry = RELEASES[release]
    records = ROOT / "docs/evidence" / ("intent-" + release)
    path = records / "hello.json"
    require(sha(path) == measurement, "reviewed measurement changed")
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
        == (records / "hello-observations.json").read_bytes(),
        "reviewed observations differ",
    )
    for name in {"tests/intent/hello.py", "tests/intent/" + entry, "tests/sdk/probes.py",
                 "tests/wire/corpus.py", "tests/wire/response.py"}:
        require(sha(ROOT / name) == inputs[name], "changed corpus or reader")
    subprocess.run(
        [sys.executable, "-IBS", ROOT / "tests/intent" / entry, "audit", evidence],
        cwd=ROOT,
        check=True,
    )
    (dest / "authenticated.json").write_bytes(raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("out", type=Path)
    parser.add_argument("--release", choices=RELEASES, default="r6")
    args = parser.parse_args()
    observe(args.out.absolute(), args.release)
