"""Independent grant joins. Synthetic documents stay in temporary test directories."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from toolchain.iteration.loopback import commission_review as observer
from toolchain.worker.companion import assembly, restoration, stage, test_restore


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Handoff(unittest.TestCase):
    def test_revision(self):
        image = "test-host"
        revision = "e" * 40
        data = {"image": image, "revision": assembly.SOURCE, "starter": "examples/hello", "policies": [
            "reviews/hello.json", "reviews/hello-edited.json", "reviews/iteration-baseline.json",
            "reviews/iteration-edited.json", "reviews/iteration-repair.json",
        ]}
        with tempfile.TemporaryDirectory() as home, patch.object(assembly, "BASE", Path(home)):
            path = Path(home) / assembly.REGISTRY
            path.parent.mkdir()
            path.write_bytes(json.dumps(data, sort_keys=True).encode() + b"\n")
            before = path.read_bytes()
            lock = {"entries": {assembly.REGISTRY: {"sha256": digest(before)}}}
            self.assertEqual(digest(before), observer.registry_digest(image, assembly.SOURCE))
            revised = assembly.registry(lock, revision)
            self.assertEqual(digest(revised), observer.registry_digest(image, revision))
            self.assertEqual(json.loads(revised), dict(data, revision=revision))
            self.assertEqual(path.read_bytes(), before)
            path.write_bytes(revised)
            with self.assertRaises(ValueError):
                assembly.registry(lock, revision)

    def test_paired_documents(self):
        with tempfile.TemporaryDirectory() as home, patch.multiple(restoration, HERE=Path(home), RECORDS=Path(home)):
            root = Path(home)
            args, _ = test_restore.fixture(root)
            record = json.loads(args[0].read_bytes())
            common = {k: v for k, v in record.items() if k != "assessmentSha256"}
            assessment = dict(common, format="proven.cold-replay.v1", result="MATCH")
            selector = root / "restore-trial.txt"

            def join(doc, suffix=b"\n"):
                raw = stage.encode(doc) + suffix
                key = digest(raw)
                (root / f"{key}.json").write_bytes(raw)
                authorization = stage.encode(dict(record, assessmentSha256=key)) + b"\n"
                pin = digest(authorization)
                (root / f"{pin}.json").write_bytes(authorization)
                selector.write_text(pin + "\n")
                return pin

            pin = join(assessment)
            self.assertEqual(restoration.authorization()[1], pin)
            for name, value in (("attempt", True), ("run", 9), ("releaseCredit", True), ("signed", True),
                                ("result", "INCOMPLETE"), ("cold", common["commission"]),
                                ("inventorySha256", common["commandSha256"])):
                with self.subTest(field=name), self.assertRaises(ValueError):
                    join(dict(assessment, **{name: value}))
                    restoration.authorization()
            with self.assertRaises(ValueError):
                join(assessment, b"\n\n")
                restoration.authorization()
            with self.assertRaises(ValueError):
                join(assessment)
                selector.write_text(pin)
                restoration.authorization()


if __name__ == "__main__":
    unittest.main()
