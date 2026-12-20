"""Mutation controls on a copy of the exact archived resource records."""
import json
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from toolchain import observed_resources as resources


class Measurements(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bootstrap = self.root / "50527820481"
        self.checksum = self.root / "50554364778/review/checksums.txt"
        self.dev = self.checksum.parent / "evidence/m1"
        for name in ("50527820481.lock.json", "50554364778.review.json"):
            (self.root / name).write_bytes((INPUT / name).read_bytes())
        self.dev.mkdir(parents=True)
        self.checksum.write_bytes((INPUT / self.checksum.relative_to(self.root)).read_bytes())
        for batch in resources.PHASES:
            (self.bootstrap / batch).mkdir(parents=True)
        jobs = [(self.bootstrap / phase, phase) for phase in resources.PHASES]
        jobs.extend([(self.dev, "first"), (self.dev, "warm")])
        for parent, key in jobs:
            for suffix in ("time", "log", "command.json", "exit", "metrics.json"):
                path = parent / f"{key}.{suffix}"
                path.write_bytes((INPUT / path.relative_to(self.root)).read_bytes())

    def test_exact(self):
        self.assertEqual(resources.replay(self.root), EXPECTED)
        self.assertGreater(EXPECTED["bootstrapStageSumMs"], EXPECTED["bootstrapMs"])

    def test_changed_lock(self):
        (self.root / "50527820481.lock.json").write_text("{}")
        with self.assertRaises(ValueError):
            resources.replay(self.root)

    def test_unrelated_dev_log(self):
        (self.dev / "warm.log").write_bytes((self.dev / "first.log").read_bytes())
        with self.assertRaises(ValueError):
            resources.replay(self.root)

    def test_edited_index(self):
        with self.checksum.open("ab") as out:
            out.write(b"  extra\n")
        with self.assertRaises(ValueError):
            resources.replay(self.root)

    def test_interrupted(self):
        path = self.bootstrap / "stage2/stage2.metrics.json"
        path.write_text(json.dumps({**json.loads(path.read_bytes()), "timeout": True}))
        with self.assertRaises(ValueError):
            resources.replay(self.root)

    def test_missing_stage(self):
        (self.bootstrap / "mir1/mir1.command.json").unlink()
        with self.assertRaises(ValueError):
            resources.replay(self.root)

    def test_different_positive_time_does_not_match_review(self):
        path = self.bootstrap / "first/first.time"
        path.write_bytes(path.read_bytes().replace(b"7649104", b"7649105"))
        self.assertNotEqual(resources.replay(self.root), EXPECTED)


if __name__ == "__main__":
    INPUT = Path(sys.argv.pop(1)).absolute()
    EXPECTED = json.loads((ROOT / "docs/evidence/foundation/resources.json").read_bytes())
    unittest.main()
