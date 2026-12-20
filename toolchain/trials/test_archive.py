"""Replay and tamper the recorded trial ledger in memory. Never edits the archive."""

import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import archive as audit
from toolchain.trials.channel import Refusal, canonical, digest
from toolchain.trials.t13 import adapter


class Controls(unittest.TestCase):
    def test_t13_receipt_preserves_issuer_bytes_and_original_digest(self):
        # Exercise the actual serializer with inert data. No executable
        # authority, accepted application or artificial reviewer is involved.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "receipt.json"
            for mode in ("issue", "replay"):
                args = SimpleNamespace(
                    mode=mode,
                    trial_id="0" * 32,
                    start_ns=1,
                    original_sha256="1" * 64,
                )
                raw = adapter.issuance(
                    args, {"readOnlyBase": False}, "2" * 64, b"inert, no authority"
                )
                path.write_bytes(raw)
                self.assertNotEqual(raw, canonical(audit.decode(raw)))
                with self.assertRaises(Refusal):
                    audit.read(path)
                receipt = audit.t13_receipt(path, digest(raw))
                self.assertEqual(receipt["mode"], mode)
                self.assertEqual(path.read_bytes(), raw)
                with self.assertRaises(Refusal):
                    audit.t13_receipt(path, "a" * 64)
                for damaged in (
                    raw.rstrip(),
                    canonical(receipt),
                    raw + b"\n",
                    raw.replace(b"  ", b" ", 1),
                    raw.replace(b"{", b'{\n  "mode": "issue",', 1),
                    raw.replace(b"proven.t13.receipt.v1", b"proven.t13.receipt.v2"),
                ):
                    path.write_bytes(damaged)
                    with self.assertRaises(Refusal):
                        audit.t13_receipt(path, digest(damaged))

    def test_t13_projection_binds_issuer_before_opening_grant(self):
        trial, source, scope = "0" * 32, "1" * 64, "2" * 64
        cfg = {
            "profile": "t13",
            "trial": trial,
            "project": "demo",
            "policySha256": "3" * 64,
            "reviewSha256": "4" * 64,
        }
        stable = {
            "scopeSha256": scope,
            "readOnlyBase": True,
            "policySha256": cfg["policySha256"],
            "reviewSha256": cfg["reviewSha256"],
        }
        control = b"inert, no authority"
        receipt = adapter.issuance(
            SimpleNamespace(mode="issue", trial_id=trial, start_ns=1),
            stable,
            "5" * 64,
            control,
        )
        reply = {
            "decision": "ISSUED",
            "exit": 0,
            "scopeSha256": scope,
            "readOnlyBase": True,
            "receiptSha256": digest(receipt),
            "grant": {"authoritySha256": digest(control)},
        }
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            slot = root / "state/operator/issued" / source
            remote = root / "evidence/calls/1"
            remote.mkdir(parents=True)
            slot.mkdir(parents=True)
            (slot / "receipt.json").write_bytes(receipt)
            for name, value in {
                "isolation": {},
                "handoff": {},
                "message": {"call": {"request": {"argv": ["describe"]}}},
                "result": {"source": source},
            }.items():
                (remote / (name + ".json")).write_bytes(canonical(value))
            for change in (
                {"decision": "OTHER"},
                {"exit": False},
                {"scopeSha256": "6" * 64},
                {"receiptSha256": "7" * 64},
                {"readOnlyBase": False},
                {"grant": {"authoritySha256": "8" * 64}},
            ):
                (remote / "issue.stdout").write_bytes(canonical(reply | change))
                with (
                    self.subTest(change=change),
                    self.assertRaisesRegex(
                        Refusal, "unrelated projection|different T13 receipt digest"
                    ),
                ):
                    audit.isolation(cfg, remote, {"authority": digest(control)})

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
