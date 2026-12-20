"""Recheck real SDK calibration evidence. Never edit the original receipts."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import archive, warm
from toolchain.trials.channel import Refusal, canonical, decode, identity


class Warmup(unittest.TestCase):
    def test_scope(self):
        config = {
            "task": "T13",
            "profile": "t13",
            "sdk": {"signed": True},
            "trial": "0" * 32,
            "source": "a" * 40,
            "arm": "T13",
        }
        self.assertEqual(warm.subject(config)["profile"], "starter")
        for diff in (
            {"sdk": {"signed": False}},
            {"task": "G7"},
            {"profile": "t13-replay"},
            {"profile": "t13-freeze"},
        ):
            with self.subTest(diff=diff), self.assertRaises(Refusal):
                warm.subject(config | diff)

    @unittest.skipUnless(
        os.getenv("PROVEN_STUDY_CAPTURE"), "requires actual signed trial calibration"
    )
    def test_prepared(self):
        base = Path(os.environ["PROVEN_STUDY_CAPTURE"]).absolute()
        review = base / "review"
        receipt = archive.read(base / "authenticated.json")
        self.assertEqual(identity(receipt), os.environ["PROVEN_STUDY_RECEIPT"])
        cfg = archive.read(base.with_suffix(".json"))["assignment"]["trials"][
            receipt["candidate"]["trial"]
        ]
        self.assertTrue(cfg["warmup"])
        ready = archive.read(base / "ready.json")["time"]
        self.assertEqual(
            warm.verify(cfg, review, ready, archive.command), receipt["preparation"]
        )
        with self.assertRaises(Refusal):
            warm.verify(
                cfg, review, receipt["preparation"]["start"] - 1, archive.command
            )
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            p = root / "evidence/warmup"
            shutil.copytree(review / "evidence/warmup", p)
            shutil.copyfile(
                review / "evidence/sdk.lock.json", p.parent / "sdk.lock.json"
            )
            result = archive.read(p / "calls/1/result.json")
            answer = result["answer"]
            original_response = decode(answer["stdout"].encode())
            bound = warm.subject(cfg)["commandSeconds"]
            self.assertEqual(bound, 1200)
            warm.check_preparation(p, result, bound)
            for key, wrong in (
                ("result", "REJECTED"),
                ("freshness", "STALE"),
                ("proof", "PROVED"),
                ("elf", "not-a-program"),
                ("sha256", "0" * 64),
                ("decision", "FULL"),
                ("exit", False),
                ("data", {"development": {"only": "filtered"}}),
                ("elapsedMs", 1),
                ("elapsedMs", 1_200_001),
            ):
                body = canonical(original_response | {key: wrong}).decode()
                forged = result | {"answer": answer | {"stdout": body}}
                with self.subTest(field=key), self.assertRaises(Refusal):
                    warm.check_preparation(p, forged, bound)
            for filename, correction in (
                ("calls/1/cost.json", {"elapsedNs": 1}),
                ("calls/1/client.metrics.json", {"elapsedNs": 1_200_000_000_001}),
                ("calls/1/client.metrics.json", {"elapsedNs": 1}),
                ("link/dev/0/launch.metrics.json", {"elapsedSeconds": 1201}),
                ("link/dev/1/launch.metrics.json", {"stdoutSha256": "a" * 64}),
            ):
                target = p / filename
                original = target.read_bytes()
                target.write_bytes(canonical(decode(original) | correction))
                with self.subTest(file=filename, change=correction), self.assertRaises(Refusal):
                    warm.check_preparation(p, result, bound)
                target.write_bytes(original)
            top = p / "link/development.json"
            original = top.read_bytes()
            for key, wrong in (("truncated", True), ("emitted", 1), ("reported", 1)):
                summary = decode(original)
                summary["validationAttempts"][0][key] = wrong
                top.write_bytes(canonical(summary))
                data = original_response["data"] | {"development": summary}
                body = canonical(original_response | {"data": data}).decode()
                forged = result | {"answer": answer | {"stdout": body}}
                with self.subTest(attempt=key), self.assertRaises(Refusal):
                    warm.check_preparation(p, forged, bound)
                top.write_bytes(original)
            warm.check_preparation(p, result, bound)
            for filename, correction in (
                ("receipt.json", {"sharedOutputs": ["cache"]}),
                ("calls/1/message.json", {"files": {"api.toml": "x"}}),
                ("calls/1/result.json", {"source": "a" * 64}),
                ("calls/1/client.command.json", {"image": "1" * 64}),
                ("link/dev/0/launch.metrics.json", {"exitCode": 6}),
                ("link/development.json", {"only": "one"}),
                ("link/dev/0/attempt.json", {"invocationId": ""}),
            ):
                target = p / filename
                original = target.read_bytes()
                target.write_bytes(canonical(decode(original) | correction))
                with self.subTest(file=filename), self.assertRaises(Refusal):
                    warm.verify(cfg, root, ready, archive.command)
                target.write_bytes(original)
            self.assertEqual(
                warm.verify(cfg, root, ready, archive.command), receipt["preparation"]
            )


if __name__ == "__main__":
    unittest.main()
