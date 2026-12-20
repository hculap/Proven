"""Replay and tamper the recorded trial ledger in memory. Never edits the archive."""

import copy
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import archive as audit
from toolchain.trials.channel import Refusal


class Controls(unittest.TestCase):
    def test_manifest(self):
        value = "a" * 64
        valid = value + "  state/project/a\n"
        self.assertEqual(audit.entries(valid.encode()), {"state/project/a": value})
        for altered in (
            "",
            "b",
            "A" * 64,
            value + "0",
            " /",
            value + "  a/..",
            value + "  /tmp/name",
            value + "  ./a",
        ):
            with self.assertRaises(ValueError):
                audit.entries((valid + altered + "\n").encode())
        with self.assertRaises(ValueError):
            audit.entries((valid * 2).encode())

    @unittest.skipUnless(
        os.getenv("PROVEN_STUDY_CAPTURE"), "requires actual signed trial calibration"
    )
    def test_live_archive(self):
        target = Path(os.environ["PROVEN_STUDY_CAPTURE"]).absolute()
        review = target / "review"
        receipt = audit.read(target / "authenticated.json")
        self.assertEqual(audit.identity(receipt), os.environ["PROVEN_STUDY_RECEIPT"])
        ticket = audit.read(target.with_suffix(".json"))
        acquisition = audit.read(target / "acquisition.json")
        cfg = ticket["assignment"]["trials"][receipt["candidate"]["trial"]]

        def fresh():
            result = audit.check(review, ticket, cfg, acquisition, target)
            result["archiveSha256"] = audit.artifacts.digest(
                target / "host/session.tar.zst"
            )
            self.assertEqual(result, receipt)

        fresh()
        real = audit.read
        for path, fields in (
            ("receipt.json", {"attempted": 55}),
            ("end.json", {"trial": "0" * 32}),
            ("start.json", {"deadline": 100}),
            ("submission.json", {"finish": "timeout"}),
            ("ready.json", {"ready": "0" * 64}),
            ("observation-0001/clock.json", {"iterations": 4}),
            ("evidence/counts/1.json", {"request": "c" * 64}),
            ("evidence/calls/1/client.command.json", {"image": "1" * 64}),
            ("evidence/calls/1/isolation.json", {"uid": 0}),
            ("evidence/calls/2/isolation.json", {"denied": {}}),
            ("evidence/calls/3/isolation.json", {"writable": ["/work"]}),
            ("evidence/calls/4/handoff.json", {"messageSha256": "c" * 64}),
            ("evidence/calls/2/client.metrics.json", {"exit": 6}),
            ("evidence/frames/0000.clock", {"frame": "1" * 64}),
            ("evidence/calls/3/result.json", {"layer": "unrelated"}),
        ):

            def altered(file, path=path, fields=fields):
                doc = real(file)
                if file.relative_to(target).as_posix() in (path, "review/" + path):
                    return copy.deepcopy(doc) | fields
                return doc

            with (
                self.subTest(path=path),
                patch.object(audit, "read", altered),
                self.assertRaises(Refusal),
            ):
                audit.bind(cfg, review / "evidence", target, acquisition["run"])
        fresh()


if __name__ == "__main__":
    unittest.main()
