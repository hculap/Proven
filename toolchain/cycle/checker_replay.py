"""Recheck the native decision checker without running a downloaded binary."""

import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import actions
from toolchain.actions import require, sha
from toolchain.m0 import library, warm
from toolchain.m0.classify import metrics
from toolchain.m0.experiment import module_files
from toolchain.m0.library import WORK, read
from acceptance.tests.cases import cases


def check(review):
    identity = read(HERE / "acceptance.lock.json")
    require(sha(review / "checksums.txt") == identity["checksumsSha256"], "wrong archive")
    library.checked_files(review)
    log = review / "evidence/acceptance"
    worker = WORK / "evidence/acceptance"
    m = read(log / "observation.json")
    lock = read(REPO / "toolchain/library.lock.json")
    require(m["runId"] == identity["runId"], "different run")
    require(identity["compilerSha256"] == lock["compilerSha256"], "compiler changed")
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        package = root / "acceptance"
        package.mkdir()
        for part in ("proofs", "src", "specs"):
            shutil.copytree(REPO / "acceptance" / part, package / part)
        shutil.copyfile(REPO / "acceptance/BUILD.bazel", package / "BUILD.bazel")
        shared = REPO / "framework/specs/Generality.antt"
        require(sha(shared) == m["sharedSha256"], "changed shared logic")
        shutil.copyfile(shared, package / "specs/Generality.antt")
        require(module_files(package) == module_files(log / "inputs") ==
                read(log / "sources.json"), "changed checker")
        receipt = actions.audit(
            root, log / "checked", "//acceptance:acceptance", lock["compilerSha256"],
            original=(WORK / "external", worker / "checked"), measured_upstream=True,
        )
        require(receipt == warm.check_inputs(lock, log / "checked"), "binding mismatch")
    digest = identity["programSha256"]
    require(receipt["invocationId"] == m["invocationId"] and
            receipt["archivedSha256"] == m["issuedSha256"] == m["testedSha256"] == digest,
            "wrong verdict")
    require(read(log / "vectors.command.json") == dict(
        argv=["/usr/bin/python3", "-IB", str(WORK.parents[1] / "acceptance/tests/cases.py"),
              "run", "--binary", str(worker / "checked/program"), "--sha256", digest,
              "--out", str(worker / "cases")],
        cwd=str(worker), stdinSha256=None, timeoutSeconds=300), "wrong executable launched")
    timing = metrics(log, "vectors", 0)
    require(timing["start"] >= read(log / "checked/build.metrics.json")["end"], "order")
    tests = log / "cases"
    results = tests / "cases.jsonl"
    require(sha(REPO / "acceptance/tests/cases.py") == m["driverSha256"] ==
            m["tests"]["driverSha256"] and sha(results) == m["tests"]["casesSha256"],
            "driver or results changed")
    counts = {0: 0, 2: 0}
    for line, (name, payload, expected, output) in zip(
            results.read_text().splitlines(), cases(), strict=True):
        row = json.loads(line)
        folder = tests / name
        actual = row["actual"]
        require(row["name"] == name and row["size"] == len(payload)
                and row["inputSha256"] == sha(folder / "stdin")
                and (folder / "stdin").read_bytes() == payload
                and row["expectedExit"] == actual["exit"] == expected
                and row["expectedStdout"].encode() == output == (folder / "stdout").read_bytes()
                and (folder / "expected").read_bytes() == output
                and sha(folder / "stdout") == actual["stdoutSha256"]
                and not (folder / "stderr").read_bytes()
                and sha(folder / "stderr") == actual["stderrSha256"]
                and actual["elapsedNs"] > 0 and actual["error"] is None, name)
        counts[expected] += 1
    require(counts == {0: 152, 2: 26}, "missing vectors")
    return dict(runId=m["runId"], invocationId=m["invocationId"], programSha256=digest,
                typed=counts[0], malformed=counts[2], sharedSha256=m["sharedSha256"])


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("review", type=Path)
    print(json.dumps(check(cli.parse_args().review), sort_keys=True))

