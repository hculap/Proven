"""Bound the inputs of the operator archive importer without running a compiler."""

import hashlib
import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from toolchain.actions import EvidenceError, matching_files
from toolchain.m0.library import checked_files, unpack


class TestArchive(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.evidence = self.work / "evidence"
        self.evidence.mkdir()
        (self.evidence / "log").write_bytes(b"fixture")
        (self.work / "checksums.txt").write_text(
            hashlib.sha256(b"fixture").hexdigest() + "  evidence/log\n"
        )
        self.tar = self.work / "test.tar"
        self.dest = self.work / "dest"
        self.archive = self.work / "test.tar.zst"
        self.roots = ["evidence", "checksums.txt"]

    def pack(self, extra=None, kind=tarfile.REGTYPE):
        with tarfile.open(self.tar, mode="w") as archive:
            for path in self.roots:
                archive.add(self.work / path, arcname=path)
            if extra is not None:
                entry = tarfile.TarInfo(extra)
                entry.type = kind
                if kind == tarfile.REGTYPE:
                    entry.size = 6
                else:
                    entry.linkname = "../../untrusted"
                archive.addfile(entry, io.BytesIO(b"attack"))
        subprocess.run(["zstd", "-qf", self.tar], check=True)

    def test_roundtrip(self):
        self.pack()
        unpack(self.archive, self.dest, self.roots)
        self.assertEqual(checked_files(self.work), checked_files(self.dest))
        self.assertEqual((self.dest / "evidence/log").read_bytes(), b"fixture")

    def test_uncontrolled_files(self):
        for name in ("extra", "evidence/../outside", "evidence/log", "/outside"):
            with self.subTest(name=name):
                self.pack(name)
                with self.assertRaisesRegex(
                    EvidenceError, "wrong or duplicate archive path"
                ):
                    unpack(
                        self.archive,
                        self.work / ("d-" + hashlib.sha256(name.encode()).hexdigest()),
                        self.roots,
                    )

    def test_nonregular_files(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE):
            with self.subTest(kind=kind):
                self.pack("evidence/entry", kind)
                with self.assertRaisesRegex(EvidenceError, "nonregular"):
                    unpack(self.archive, self.work / ("d-" + kind.decode()), self.roots)

    def test_unlisted(self):
        self.pack("evidence/extra")
        unpack(self.archive, self.dest, self.roots)
        with self.assertRaisesRegex(EvidenceError, "checksum mismatch"):
            checked_files(self.dest)

    def test_mixed(self):
        (self.evidence / "log").write_bytes(b"unrelated")
        with self.assertRaisesRegex(EvidenceError, "checksum mismatch"):
            checked_files(self.work)

    def test_repeated_record(self):
        path = self.work / "checksums.txt"
        path.write_bytes(path.read_bytes() * 2)
        with self.assertRaisesRegex(EvidenceError, "invalid manifest path"):
            checked_files(self.work)

    def test_missing_or_duplicate_execution_input(self):
        key = "library/core/core.theorem"
        digest = hashlib.sha256(b"some bytes").hexdigest()
        record = {
            "path": key,
            "digest": {"hashFunctionName": "SHA-256", "hash": digest},
        }
        self.assertEqual(matching_files([record], {key}), {key: digest})
        with self.assertRaisesRegex(EvidenceError, "missing inputs"):
            matching_files([], {key})
        with self.assertRaisesRegex(EvidenceError, "duplicate input"):
            matching_files([record, record], {key})


if __name__ == "__main__":
    unittest.main()
