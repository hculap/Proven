"""Check role selection, historical input staging and offline refusal boundaries."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from membernames.compare import FIXTURE, ORIGINAL, PRODUCT, READER, SELECTOR, reader_case
from toolchain.actions import EvidenceError, sha
from toolchain.membernames.reader import selection, stage
from wire.response import Mismatch


class Readers(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.repo = Path(area.name).resolve()
        for name in (SELECTOR, FIXTURE, READER):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, self.repo / name)
        self.module = self.repo / "module"
        self.target = self.module / READER
        self.target.parent.mkdir(parents=True)
        shutil.copyfile(self.repo / READER, self.target)

    def test_exact_input_and_role(self):
        stable = []
        other = "runtime/src/other.rt"
        for role, expected in (("production", PRODUCT), ("historical-control", ORIGINAL)):
            (self.repo / SELECTOR).write_bytes((role + "\n").encode())
            case = stage(self.module, self.repo)
            self.assertEqual(sha(self.repo / READER), PRODUCT)
            self.assertEqual(sha(self.target), expected)
            self.assertEqual(case["role"], role)
            table = {k: sha(self.repo / k) for k in (READER, FIXTURE, SELECTOR)}
            table[other] = "4" * 64
            built = {READER: expected, other: table[other]}
            control = role == "historical-control"
            stable.append(reader_case(table, case, built, control))
            for attempt in (built | {READER: "7" * 64}, built | {other: "1" * 64}):
                with self.assertRaises(Mismatch):
                    reader_case(table, case, attempt, control)
            with self.assertRaises(Mismatch):
                reader_case(table, case, built, not control)
            with self.assertRaises(Mismatch):
                reader_case(table, case | {"controlRevision": "f" * 40}, built, control)
        self.assertEqual(stable[0], stable[1])
        with self.assertRaises(EvidenceError):
            stage(self.module, self.repo)

    def test_extended_and_swapped_selector_refused(self):
        for data in (b"", b"production", b"production\n ", b"read-only\n", b"historical-control\nproduction\n"):
            (self.repo / SELECTOR).write_bytes(data)
            with self.assertRaises(EvidenceError):
                selection(self.repo)
        (self.repo / SELECTOR).write_bytes(b"historical-control\n")
        for name in (READER, FIXTURE):
            saved = (self.repo / name).read_bytes()
            (self.repo / name).write_bytes(saved + b"\n")
            with self.assertRaises(EvidenceError):
                stage(self.module, self.repo)
            (self.repo / name).write_bytes(saved)
        self.assertEqual(sha(self.target), PRODUCT)

    def test_staging_redirects_refused(self):
        (self.repo / SELECTOR).write_bytes(b"historical-control\n")
        with self.assertRaises(EvidenceError):
            stage(self.repo, self.repo)
        for link in (self.target.symlink_to, self.target.hardlink_to):
            self.target.unlink()
            link(self.repo / READER)
            with self.assertRaises(EvidenceError):
                stage(self.module, self.repo)
        self.assertEqual(sha(self.repo / READER), PRODUCT)


if __name__ == "__main__":
    unittest.main()
