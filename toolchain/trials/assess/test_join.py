"""Data-only denial and missing-evidence controls for the measured comparison."""

import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))

from toolchain.trials.assess import join, stream
from toolchain.trials.channel import digest
from toolchain.trials.judge.records import sha


class Reconciliation(unittest.TestCase):
    def test_comparison_refuses_each_kind_of_drift(self):
        same = {
            "differentGenerated": {},
            "sameSource": True,
            "sameDecisions": True,
            "onlyExpectedAuthorityChanges": True,
            "differentExecutable": False,
        }
        self.assertEqual(join.classify(same), "MATCH")
        for key in ("sameSource", "sameDecisions", "onlyExpectedAuthorityChanges"):
            self.assertEqual(
                join.classify({**same, key: False}), "DIFFERENT_ARTIFACTS_OR_DECISIONS"
            )
        self.assertEqual(
            join.classify({**same, "differentGenerated": {"a": "changed"}}),
            "DIFFERENT_ARTIFACTS_OR_DECISIONS",
        )
        self.assertEqual(
            join.classify({**same, "differentExecutable": True}), "ELF_REVIEW_REQUIRED"
        )

    def test_detect_add_delete_and_mutate(self):
        changed = join.differences(
            {"a": "one", "b": "two", "c": "three"},
            {"a": "one", "c": "THREE", "d": "four"},
        )
        self.assertEqual(
            changed,
            {
                "b": {"measured": "two", "clean": None},
                "c": {"measured": "three", "clean": "THREE"},
                "d": {"measured": None, "clean": "four"},
            },
        )

    def test_empty_creation_is_mandatory(self):
        for events in (
            [],
            [{"operation": "new", "layer": "model-boundary", "exit": 3}],
            [
                {
                    "operation": "new",
                    "layer": "sdk",
                    "exit": 0,
                    "ordinal": i,
                    "response": "x",
                }
                for i in [1, 2]
            ],
        ):
            with self.assertRaises(ValueError):
                join.traces(
                    {"observations": events}, {"task": "G7"}, {"start": "empty"}
                )

    def test_ai10_requires_the_supplied_project(self):
        record = {
            "operation": "new",
            "layer": "sdk",
            "exit": 0,
            "ordinal": 1,
            "response": "x",
        }
        with self.assertRaises(ValueError):
            join.traces(
                {"observations": [record]}, {"task": "AI10"}, {"start": "supplied"}
            )
        with self.assertRaises(ValueError):
            join.traces({"observations": []}, {"task": "AI10"}, {"start": "empty"})

    def test_no_selection_of_unrecorded_or_denied_commands(self):
        records = [
            {"operation": "report", "layer": "sdk", "exit": 4},
            {"operation": "report", "layer": "operator", "exit": 3},
            {
                "operation": "report",
                "layer": "sdk",
                "exit": 0,
                "ordinal": 5,
                "response": "a",
            },
            {
                "operation": "report",
                "layer": "sdk",
                "exit": 0,
                "ordinal": 7,
                "response": "b",
            },
        ]
        result = join.traces(
            {"observations": records}, {"task": "AI10"}, {"start": "supplied"}
        )
        self.assertEqual(result, {"created": [], "reports": [(5, "a"), (7, "b")]})

    def test_no_archive_role_substitution(self):
        rows = {
            "evidence/failure.log": b"failure",
            "state/guest/app/sample.txt": b"unexecuted",
        }
        ledger = b"".join(
            digest(v).encode() + b"  " + k.encode() + b"\n" for k, v in rows.items()
        )
        frozen = {
            "format": "proven.trial.archive.v1",
            "files": len(rows),
            "manifest": digest(ledger),
        }
        content = io.BytesIO()
        with tarfile.open(fileobj=content, mode="w") as archive:
            for name, data in {**rows, "checksums.txt": ledger}.items():
                item = tarfile.TarInfo(name)
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            temp = root / "test.tar.zst"
            temp.write_bytes(
                subprocess.check_output(["zstd", "-qc"], input=content.getvalue())
            )
            self.assertRaises(
                ValueError, stream.inspect, temp, root / "assessment", True
            )
            self.assertRaises(
                ValueError,
                stream.measured,
                temp,
                root / "altered",
                {**frozen, "manifest": "0" * 64},
            )
            self.assertRaises(
                ValueError,
                stream.measured,
                temp,
                root / "count",
                {**frozen, "files": 1},
            )
            self.assertRaises(
                ValueError,
                stream.measured,
                temp,
                root / "role",
                {**frozen, "format": "other"},
            )
            stream.measured(temp, root / "measured", frozen)
            self.assertEqual(sha(root / "measured/checksums.txt"), digest(ledger))


if __name__ == "__main__":
    unittest.main()
