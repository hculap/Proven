"""Renderer checks only. Optional --archive replays real compiler text without issuing receipts."""

import json
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.actions import EvidenceError
from toolchain.sensitivity.cases import CASES, MAIN, PROOF, SPEC
from toolchain.sensitivity.diagnostics import (
    SHARED_REJECTION,
    TEST_SOURCE,
    check_diagnostic,
    confirm_transcripts,
)

INDEX = {case.name: case for case in CASES}
SUBJECTS = [MAIN, PROOF, SPEC, TEST_SOURCE]


def load_inputs(archive, root):
    """Stream only the parser test inputs. Never execute archive contents or follow archive paths."""
    allowed = {
        f"evidence/sensitivity/{case.project}/{case.name}/{name}"
        for case in CASES
        for name in (
            "link/program/launch.log",
            "link/program/diagnostics.json",
            "inputs.json",
            "expectation.json",
            *("input/" + name for name in SUBJECTS),
        )
    }
    with subprocess.Popen(["/usr/bin/zstd", "-dc", "--", archive], stdout=subprocess.PIPE) as decoder:
        with tarfile.open(fileobj=decoder.stdout, mode="r|") as tape:
            for info in tape:
                if info.name not in allowed:
                    continue
                if not info.isreg() or info.issparse() or info.size > 4_000_000:
                    raise ValueError("unsafe parser test input")
                dst = root / info.name
                dst.parent.mkdir(parents=True, exist_ok=True)
                with dst.open("xb") as target, tape.extractfile(info) as source:
                    target.write(source.read())
        while decoder.stdout.read(65536):
            pass
        if decoder.wait():
            raise ValueError("incomplete archive")


def raw_premises(folder):
    """Parse the original failed run's two target blocks for checker unit tests only."""
    log = (folder / "link/program/launch.log").read_text()
    raw = re.findall(r"^error: `dispatch`.*?^found [12] errors?\n", log, re.MULTILINE | re.DOTALL)
    first, both = sorted(raw, key=len)
    inputs = json.loads((folder / "inputs.json").read_bytes())["app"]
    failure = {
        "validationFailed": True,
        "transcript": first,
        "validationTranscript": both,
        "sites": {"app/" + name: checksum for name, checksum in inputs.items()},
    }
    entries = []
    for block in both.removesuffix("\nfound 2 errors\n").split("\n\nerror: "):
        block = "error: " + block.removeprefix("error: ").rstrip("\n") + "\n"
        message, location = block.splitlines()[:2]
        path, line, column = location.split("--> ")[1].split(":")
        goals = [
            {"id": name, "line": int(number), "statement": text}
            for name, number, text in re.findall(r"^    goal (\S+), line (\d+) : (.+)$", block, re.MULTILINE)
        ]
        entries.append(
            {
                "kind": "openGoal",
                "phase": "proof",
                "logRef": "program/launch.log",
                "details": block,
                "function": message.split("`")[1],
                "message": message.split(": ", 1)[1],
                "goals": goals,
                "generatedSpan": {
                    "path": path,
                    "line": int(line),
                    "column": int(column),
                    "endLine": int(line),
                    "endColumn": int(column) + 1,
                },
            }
        )
    return failure, entries


class Diagnostics(unittest.TestCase):
    archive = None

    def test_exact_mismatch(self):
        item = {
            "message": SHARED_REJECTION,
            "kind": "rejectedProof",
            "phase": "proof",
            "function": None,
            "generatedSpan": {"path": SPEC, "line": 42, "endLine": 42, "column": 3, "endColumn": 5},
            "goals": [],
            "logRef": "program/launch.log",
        }
        check_diagnostic(INDEX["shared"], [item], {SPEC: 42})
        for edit in [
            {"function": "elsewhere"},
            {"kind": "unrecognized"},
            {"phase": "tool"},
            {"message": SHARED_REJECTION.replace("G7Instance", "other")},
        ]:
            with self.assertRaises(EvidenceError):
                check_diagnostic(INDEX["shared"], [item | edit], {SPEC: 42})

    def test_archive(self):
        if not self.archive:
            self.skipTest("supply the retained sensitivity archive for raw compiler parser checks")
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            load_inputs(self.archive, root)
            for case in CASES:
                with self.subTest(case=case.name):
                    folder = root / "evidence/sensitivity" / case.project / case.name
                    sites = json.loads((folder / "expectation.json").read_bytes())["sites"]
                    record = folder / "link/program/diagnostics.json"
                    if record.is_file():
                        payload = json.loads(record.read_bytes())
                        failure, entries = payload["failure"], payload["diagnostics"]
                        if case.name == "shared" and entries[0]["kind"] == "unrecognized":
                            with self.assertRaises(EvidenceError):
                                check_diagnostic(case, entries, sites)
                            # In-memory phase adapter for the failed calibration run only.
                            entries[0].update(kind="rejectedProof", phase="proof")
                    else:
                        self.assertIn(case.name, ("contradiction", "equality"))
                        failure, entries = raw_premises(folder)
                    check_diagnostic(case, entries, sites, failure["validationFailed"])
                    confirm_transcripts(folder, case, failure, entries)
                    with self.assertRaises(EvidenceError):
                        confirm_transcripts(folder, case, failure | {"transcript": "unrelated"}, entries)
                    if len(entries) == 2:
                        with self.assertRaises(EvidenceError):
                            confirm_transcripts(folder, case, failure | {"validationTranscript": ""}, entries)
                        for altered in (entries[:1], entries[1:], entries[::-1], entries + entries):
                            with self.assertRaises(EvidenceError):
                                check_diagnostic(case, altered, sites, True)
                    for i, item in enumerate(entries):
                        for j in range(len(item["goals"])):
                            altered = deepcopy(entries)
                            target = altered[i]["goals"][j]
                            target["statement"] += " altered"
                            if case.name == "witness-link":
                                altered[i]["message"] = f"this hole needs `{target['statement']}`"
                            if case.name in {"contradiction", "equality", "witness-link"}:
                                with self.assertRaises(EvidenceError):
                                    check_diagnostic(case, altered, sites, True)
                            altered[i]["goals"].pop(j)
                            with self.assertRaises(EvidenceError):
                                check_diagnostic(case, altered, sites, failure["validationFailed"])


if __name__ == "__main__":
    if "--archive" in sys.argv:
        pos = sys.argv.index("--archive")
        Diagnostics.archive = Path(sys.argv[pos + 1]).resolve(strict=True)
        del sys.argv[pos : pos + 2]
    unittest.main()
