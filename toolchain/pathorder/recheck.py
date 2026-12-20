"""Authenticate the hosted run, or replay a previously authenticated capture without execution."""

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO), str(REPO / "tests")]
from toolchain.actions import require, sha
from toolchain.cli.prepare import checksums
from toolchain.cycle.measurement import capture
from toolchain.history.probe import BUILD, GENERATOR
from toolchain.invoke import write
from toolchain.m0.library import WORK, checked_files
from toolchain.m0.warm import provenance, read
from toolchain.pathorder.checks import NAME, result
from toolchain.sensitivity.probe import COMPARISON, LOCK


def commands(folder):
    """The Rust libtest runner returns success even for filters that match nothing."""
    for role, name in (("generate-reference", GENERATOR), ("generate-candidate", GENERATOR),
                       ("before", COMPARISON), ("swapped", COMPARISON), ("engine", BUILD),
                       ("after", COMPARISON), ("exercise", None)):
        command = read(folder / f"{role}.command.json")
        status = read(folder / f"{role}.metrics.json")
        log = folder / f"{role}.log"
        require(command["cwd"] == str(WORK) and status["timeout"] is False
                and status["exitCode"] == 0 and status["logSha256"] == sha(log)
                and (folder / f"{role}.exit").read_text() == "0\n", f"unsuccessful {role}")
        if name:
            require(command["argv"] == [str(WORK / "engine-tests"), "--ignored", "--exact", name,
                                       "--nocapture"] and f"test {name} ..." in log.read_text()
                    and "test result: ok. 1 passed; 0 failed; 0 ignored;" in log.read_text(),
                    f"skipped {role}")
        else:
            require(status["stdoutSha256"] == sha(folder / "wire.json"), "wire output drift")


def recheck(root, receipt):
    review = root / "review"
    evidence = review / "evidence"
    require(receipt["repository"] == "hculap/Proven" and receipt["branch"] == "feat/proven-native"
            and receipt["workflow"] == ".github/workflows/pathorder.yml" and receipt["attempt"] == 1
            and receipt["artifact"]["name"] == "pathorder-1"
            and receipt["checksumsSha256"] == sha(review / "checksums.txt")
            and receipt["archiveSha256"] == sha(root / "original/pathorder.tar.zst"),
            "different operator or archive")
    hashes = checked_files(review)
    require(receipt["runId"] == f"gh-{receipt['run']}-1" == (evidence / "run-id").read_text().strip()
            and (evidence / "runner.txt").read_text().splitlines()[:3]
            == [receipt["commit"], str(receipt["run"]), "1"]
            and hashes["proven.sha256"] == receipt["inputsSha256"]
            and (evidence / "controller-status.log").read_bytes() == b"", "revision or input mismatch")
    inputs = checksums(evidence / "proven.sha256")
    for name in ("compiler.lock.json", "library.lock.json"):
        require(hashes[name] == inputs["toolchain/" + name] == sha(REPO / "toolchain" / name),
                "pin drift " + name)
    for name, digest in inputs.items():
        if name.startswith(("tests/pathorder/", "toolchain/pathorder/", "framework/", "runtime/",
                            "tests/wire/", "tests/general/", "tools/proven/src/")) or name in (
                ".github/workflows/pathorder.yml", "toolchain/sensitivity/probe.py",
                "toolchain/sensitivity/recheck.py", "toolchain/history/probe.py",
                "toolchain/cycle/measurement.py", "toolchain/cli/prepare.py", "toolchain/guest.sh"):
            require(sha(REPO / name) == digest, f"source drift {name}")
    reuse = provenance(read(LOCK), evidence / "upstream/spawns.json")
    require(read(evidence / "upstream/reuse.json") == reuse | {"lockSha256": sha(LOCK)}
            and receipt["reuse"] == reuse["counts"] and receipt["compilerSha256"] == read(LOCK)["compilerSha256"],
            "upstream provenance mismatch")
    folder = evidence / NAME
    commands(folder)
    summary = result(folder)
    require(summary == read(folder / "summary.json"), "wrong published decision")
    return dict(**summary, summarySha256=sha(folder / "summary.json"),
                receiptSha256=sha(root / "measurement.json"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    methods = parser.add_subparsers(dest="method", required=True)
    fetch = methods.add_parser("fetch")
    fetch.add_argument("run", type=int)
    fetch.add_argument("commit")
    fetch.add_argument("dest", type=Path)
    offline = methods.add_parser("offline")
    offline.add_argument("dest", type=Path)
    offline.add_argument("receipt_sha256")
    args = parser.parse_args()
    root = args.dest.absolute()
    record = root / "measurement.json"
    if args.method == "fetch":
        write(record, capture(args.run, args.commit, root, NAME))
    else:
        require(sha(record) == args.receipt_sha256, "unauthenticated measurement")
    print(json.dumps(recheck(root, read(record)), indent=2, sort_keys=True))
