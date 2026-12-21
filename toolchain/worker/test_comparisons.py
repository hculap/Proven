"""A differing theorem must not hide a second mismatch or lose its inputs."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import records


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestComparison(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.root, self.actual = base / "control", base / "active"
        self.root.mkdir()
        self.actual.mkdir()
        self.p = SimpleNamespace(
            RESULT=base, sha=sha, require=self.assertTrue,
            record=lambda path, value: path.write_text(json.dumps(value))
        )
        self.names = ["a.rtb", "a.rtg", "a.theorem", "a.tests.theorem", "a.verdict", "a"]
        self.rows = {"r": {"listedOutputs": [*self.names, "a.cache"]}}
        for name in self.names:
            for folder in (self.root, self.actual):
                (folder / name).write_bytes(name.encode())

    def test_equal(self):
        self.assertEqual(records.compare(self.p, self.root, self.rows, self.actual), [])
        self.assertFalse((self.p.RESULT / "differences").exists())

    def test_both_theorems(self):
        cases = self.names[2:4]
        for name in cases:
            (self.actual / name).write_text(name + "changed")
        self.assertEqual(records.compare(self.p, self.root, self.rows, self.actual), cases)
        output = json.loads((self.p.RESULT / "active.comparisons.json").read_bytes())
        self.assertEqual(len(output), 6)
        for name in cases:
            for pin, folder in zip(output["r/" + name], (self.actual, self.root), strict=True):
                saved = self.p.RESULT / "differences" / pin
                self.assertEqual(saved.read_bytes(), (folder / name).read_bytes())
                self.assertEqual(sha(saved), pin)
        saved.write_bytes(b"damaged")
        with self.assertRaisesRegex(AssertionError, "changed discrepancy"):
            records.compare(self.p, self.root, self.rows, self.actual)

    def test_omitted_product(self):
        self.rows["r"]["listedOutputs"].pop(2)
        with self.assertRaisesRegex(AssertionError, "incomplete comparison"):
            records.compare(self.p, self.root, self.rows, self.actual)


if __name__ == "__main__":
    unittest.main()
