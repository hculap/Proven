"""Fixture and runner integrity checks. No decision binary is launched."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


def command(mode, root, *args):
    return subprocess.run(
        [
            sys.executable,
            "-IB",
            Path(__file__).with_name("protocol.py"),
            mode,
            "--out",
            root,
            "--run-id",
            "self-test",
            *args,
        ],
        capture_output=True,
        timeout=60,
        check=False,
    )


class FixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        private = tempfile.TemporaryDirectory()
        cls.addClassCleanup(private.cleanup)
        cls.root = Path(private.name) / "fixtures"
        result = command("vectors", cls.root)
        if result.returncode:
            raise RuntimeError(result.stderr)
        cls.summary = json.loads(result.stdout)

    def words(self, name):
        return list(map(int, (self.root / name / "stdin").read_bytes().split()))

    def test_records(self):
        self.assertEqual(self.summary["result"], "NOT_RUN")
        self.assertIsNone(self.summary["checkerSha256"])
        table = (self.root / "cases.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(table).hexdigest(), self.summary["recordsSha256"])
        rows = [json.loads(line) for line in table.splitlines()]
        self.assertEqual(len(rows), len({r["name"] for r in rows}))
        self.assertEqual(len(rows), self.summary["cases"])
        for row in rows:
            path = self.root / row["name"]
            data = (path / "stdin").read_bytes()
            self.assertEqual(row["inputBytes"], len(data))
            self.assertEqual(row["inputSha256"], hashlib.sha256(data).hexdigest())
            self.assertIsNone(row["actual"])
            want = (path / "expected").read_bytes()
            self.assertEqual(want, row["expectedStdout"].encode())
            if row["category"] == "framing":
                self.assertEqual((row["expectedExit"], want), (2, b""))
            else:
                reason = "0" if row["category"] == "host" else row["category"][-1]
                self.assertEqual(row["expectedExit"], 0)
                self.assertEqual(
                    want, b" ".join(data.split(b" ", 4)[:4]) + b" " + reason.encode() + b"\n"
                )

    def test_fixed_widths_and_columns(self):
        # Hand offsets in the six unmodified examples from the v1 record layout.
        for stage, width in enumerate((164, 164, 297, 735, 978, 1518), 1):
            words = self.words(f"stage-{stage}")
            self.assertEqual(len(words), width)
            self.assertEqual(words[:4], [1, stage, 3901, 4801])
            self.assertEqual(words[4:64], words[103:163])
            self.assertEqual(words[86:91], words[98:103])
            self.assertEqual(words[91], stage)
            self.assertEqual(words[163], 0 if stage < 3 else 1 if stage == 3 else 2)
        proof = self.words("stage-3")
        self.assertEqual(proof[200], 4)
        self.assertEqual(proof[220::24], [1, 2, 1, 1])
        self.assertEqual(self.words("unreviewed-display")[79:86], [0, 0, 0, 0, 0, 1, 0])
        self.assertEqual(self.words("u64-nonce")[2], 18446744073709551615)
        self.assertEqual(self.words("consistent-seal-published-7133").count(7133), 7)

    def test_independent_public_roster(self):
        roles = [
            *range(1, 15),
            114,
            *range(101, 110),
            *range(201, 207),
            *range(301, 307),
            *range(401, 406),
            1001,
            9999,
        ]
        words = self.words("stage-6")
        self.assertEqual(words[210], len(roles))
        self.assertEqual(words[399], len(roles))
        self.assertEqual(words[400::26], roles)
        self.assertEqual(words[211:254], words[425::26])
        for i, key in enumerate(roles):
            start = 400 + i * 26
            want = words[: 211 + i] + words[212 + i : start] + words[start + 26 :]
            want[210] -= 1
            want[398] -= 1
            self.assertEqual(self.words(f"omit-role-{key}"), want)
            self.assertEqual(
                (self.root / f"omit-role-{key}" / "expected").read_bytes(), b"1 6 3901 4801 4\n"
            )

    def test_ceiling(self):
        for name, delta in (("below-max", -1), ("at-max", 0), ("above-max", 1)):
            data = (self.root / name / "stdin").read_bytes()
            self.assertEqual(len(data), 16777216 + delta)
            self.assertTrue(data.endswith(b" 0\n"))
            self.assertEqual(data.count(b"\n"), 1)
            first = data.split(b" ", 52)
            classes = int(first[51])
            self.assertEqual(data.count(b" "), 163 + 2 * (classes - 8))
            self.assertEqual(data.count(b" " + first[51] + b" "), 2)

    def test_no_reuse_or_credit_for_dry_records(self):
        self.assertEqual(command("vectors", self.root).returncode, 6)
        failed = command("replay", self.root, "--sha256", "a" * 64)
        self.assertEqual(failed.returncode, 6)
        self.assertIn(b"unexpected case files", failed.stderr)
        self.assertEqual(command("vectors", self.root, "--sha256", "a" * 64).returncode, 2)
        self.assertEqual(command("run", self.root).returncode, 2)
        self.assertEqual(command("replay", self.root).returncode, 2)


if __name__ == "__main__":
    unittest.main()
