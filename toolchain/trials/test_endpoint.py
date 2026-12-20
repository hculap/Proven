"""T13 flow controls. No executable application, SDK, model, or positive grant."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT))

from toolchain.trials import endpoint
from toolchain.trials.channel import Refusal, digest
from toolchain.trials.limits import WORDS


class Control(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.target = root / "docs/trials/fixture"
        fake = {}
        for file in (
            "prerequisites/subject.json",
            "policy/policy.json",
            "review/review.json",
        ):
            path = self.target / file
            path.parent.mkdir(parents=True)
            data = ("unapproved " + file).encode()
            path.write_bytes(data)
            fake[path.stem + "Sha256"] = digest(data)
        self.conf = {
            "arm": "T13",
            "task": "T13",
            "project": "inventory",
            "profile": "t13",
            "start": "supplied",
            "budget": {"iterations": 30, "activeSeconds": 7200},
            "approvalPath": str(self.target.relative_to(root)),
            **fake,
        }
        self.enterContext(patch.object(endpoint, "ROOT", root))

    def test_exact_input(self):
        self.assertEqual(self.target, endpoint.fixed(self.conf))
        for key in (
            "subjectSha256",
            "policySha256",
            "reviewSha256",
            "project",
            "task",
            "arm",
            "profile",
            "start",
        ):
            with self.subTest(key), self.assertRaises(Refusal):
                endpoint.fixed(self.conf | {key: "0" * 64})
        for limit in ("iterations", "activeSeconds"):
            with self.subTest(limit), self.assertRaises(Refusal):
                endpoint.fixed(
                    self.conf | {"budget": self.conf["budget"] | {limit: 7777}}
                )

    def test_refuse_mutated_review(self):
        (self.target / "review/review.json").write_bytes(b"other")
        with self.assertRaises(Refusal):
            endpoint.fixed(self.conf)
        # Freeze is deliberately incapable of providing any grant.
        self.assertEqual(
            endpoint.fixed(self.conf | {"profile": "t13-freeze"}), self.target
        )

    def test_refuse_foreign_files(self):
        bad = self.target.with_name("elsewhere")
        bad.symlink_to(self.target)
        with self.assertRaises(Refusal):
            endpoint.fixed(self.conf | {"approvalPath": str(bad)})

    def test_unchanged_application(self):
        for op in WORDS:
            packet = {"request": {"argv": [op, "--json"]}}
            if op in ("describe", "contracts", "goals", "read-report", "explain"):
                endpoint.permit(packet, op, True)
            else:
                with self.subTest(op), self.assertRaises(Refusal):
                    endpoint.permit(packet, op, True)
            if op in ("new", "dev", "build"):
                with self.subTest(op), self.assertRaises(Refusal):
                    endpoint.permit(packet, op, False)
            else:
                endpoint.permit(packet, op, False)

    def test_no_alternate_endpoint(self):
        for base in (True, False):
            with self.assertRaises(Refusal):
                endpoint.permit({"request": {"mcp": "{}"}}, "describe", base)


if __name__ == "__main__":
    unittest.main()
