"""Recheck parser tests. The optional calibration uses earlier raw HTTP exchanges only."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import EvidenceError
from toolchain.sensitivity.recheck import PROJECTS, compare_exchange, read, recheck, requests, wire
from wire.response import Mismatch


class Checks(unittest.TestCase):
    def test_bad_digest(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root / "checksums.txt").write_text("deliberately invalid")
            with self.assertRaisesRegex(EvidenceError, "unverified archive"):
                recheck(root, dict(repository="hculap/Proven", checksumsSha256="0" * 64))

    def test_no_events(self):
        with tempfile.TemporaryDirectory() as path:
            root = Path(path)
            (root / "wire").mkdir()
            (root / "wire/events.jsonl").write_text("")
            with self.assertRaisesRegex(EvidenceError, "missing session"):
                wire(root, "inventory", "untrusted", "0" * 64, b"")


def calibration(history):
    print("Offline response parser calibration only. This does not execute sensitivity controls.")
    for name in PROJECTS:
        base = history / name
        entries = [json.loads(line) for line in (base / "wire/events.jsonl").read_text().splitlines()]
        byname = {e["case"]: e for e in entries if e["event"] == "exchange"}
        doc = (base / "stage-0/generated/openapi.json").read_bytes()
        count = 0
        for session in requests(name, doc):
            for case in session:
                # Earlier probes exercised an extended schema. Compare only
                # shared requests with unchanged responses in this test.
                if case.name not in byname or case.name in ("10", "schema"):
                    continue
                event = byname[case.name]
                compare_exchange(event, case, name)
                for field in ("requestBase64", "responseBase64"):
                    try:
                        compare_exchange(event | {field: ""}, case, name)
                    except (EvidenceError, Mismatch):
                        continue
                    raise AssertionError(f"missing rejection for {name} {field}")
                count += 1
        if not count:
            raise AssertionError("no matching original exchanges")
        original = read(base / "wire.json")
        with unittest.TestCase().assertRaisesRegex(EvidenceError, "mixed wire events"):
            wire(base, name, original["runId"], original["sha256"], doc)
        print(name, count, "original responses passed,", count * 2, "edited exchanges and mixed suite rejected")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--history":
        calibration(Path(sys.argv[2]))
    else:
        unittest.main()
