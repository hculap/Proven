"""Recheck one real local capture, including in-memory denial controls."""

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run


class Boundaries(unittest.TestCase):
    def setUp(self):
        self.row = self.inputs["list-cap-65"]
        self.result = copy.deepcopy(self.outputs["list-cap-65"])

    def test_exact_capture(self):
        self.assertEqual(list(self.inputs), list(run.CASES))
        self.assertEqual(set(self.meta["cases"]), set(run.CASES))
        for name, row in self.inputs.items():
            folder = self.folder / name
            case = self.meta["cases"][name]
            command = json.loads((folder / "inspect.command.json").read_bytes())
            self.assertEqual(command["argv"][-4:], ["--profile", "general", "--phase", "declaration"])
            self.assertEqual(Path(command["argv"][0]).name, "proven-inspect")
            self.assertEqual(row["sha256"], run.sha(row["apiToml"].encode()))
            self.assertEqual(run.snapshot(folder / "fixture"), {"api.toml": row["sha256"]})
            self.assertEqual(case["input"], row["sha256"])
            self.assertEqual(case["stdout"], run.sha((folder / "inspect.stdout").read_bytes()))
            self.assertEqual(case["codes"], run.check(row, self.outputs[name]))
            self.assertEqual(json.loads((folder / "inspect.exit").read_bytes()), case["exit"])
            self.assertEqual(self.outputs[name]["exit"], case["exit"])
            self.assertEqual((folder / "inspect.stderr").read_bytes(), b"")

    def test_empty_or_wrong_failure(self):
        for other in ({"exit": 2, "diagnostics": []}, {"exit": 6, "diagnostics": []},
                      self.outputs["object-depth-9"], self.outputs["list-cap-64"]):
            with self.assertRaises(ValueError):
                run.check(self.row, other)

    def test_wrong_span(self):
        self.result["diagnostics"][0]["sourceSpan"]["line"] += 1
        with self.assertRaisesRegex(ValueError, "span"):
            run.check(self.row, self.result)

    def test_mixed_diagnostic(self):
        self.result["diagnostics"].append(self.outputs["object-depth-9"]["diagnostics"][0])
        with self.assertRaisesRegex(ValueError, "rejection"):
            run.check(self.row, self.result)

    def test_unchanged_expectations(self):
        with self.assertRaisesRegex(ValueError, "expectation"):
            run.check(self.row | {"accept": True}, self.result)


if __name__ == "__main__":
    _, path, digest = sys.argv
    folder = Path(path).absolute()
    raw = (folder / "result.json").read_bytes()
    run.require(run.sha(raw) == digest, "result digest")
    meta = json.loads(raw)
    run.require(meta["revision"] == run.REVISION and meta["status"] == "PASS"
                and meta["runId"] == folder.name and meta["scope"] == "declaration only"
                and meta["driverSha256"] == run.sha(Path(run.__file__).read_bytes()), "subject")
    run.require(run.snapshot(folder) == meta["logs"] | {"result.json": digest}, "changed logs")
    rows = (folder / "cases.stdout").read_bytes().splitlines()
    run.require(len(rows) == len(run.CASES), "case count")
    Boundaries.inputs = {r["case"]: r for r in map(json.loads, rows)}
    Boundaries.outputs = {k: json.loads((folder / k / "inspect.stdout").read_bytes()) for k in run.CASES}
    Boundaries.folder, Boundaries.meta = folder, meta
    unittest.main(argv=[sys.argv[0], "-v"])
