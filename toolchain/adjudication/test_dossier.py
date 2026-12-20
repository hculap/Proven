"""Inert packaging fixtures. No signed observations or release authority."""

import sys
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials.channel import Refusal, canonical, digest, identity, write_once
from toolchain.trials.judge.records import decode

from . import dossier as d
from . import sources
from .test_offline import PIN, role


class Packaging(unittest.TestCase):
    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.root = Path(cache.name).resolve()
        self.audit = {
            "mode": "audit",
            "status": "PASS",
            "operatorSha256": PIN,
            "checkerSha256": sources.BINDING,
            "origin": {},
            "inventories": {k: identity(k) for k in sources.ROLES},
        }
        self.rows = {k: role(k) for k in sources.ROLES}
        self.ticket = {
            "mode": "audit",
            "operator": {"operatorSha256": PIN},
            "roles": self.rows,
        }
        self.review = {
            "format": "proven.external.review.v1",
            "scope": "native",
            "reviewer": "fixture",
            "auditSha256": identity(self.audit),
            "records": {},
            "bootstrapMs": 1,
            "recheckMs": 2,
            "differences": {},
        }
        self.note = self.root / "support/test.txt"
        write_once(self.note, b"inert")
        self.add_rows("native")

    def add_rows(self, mode):
        self.review["scope"] = mode
        for key in d.roster(mode):
            if key in self.review["records"]:
                continue
            row = self.rows[d.TRIALS.get(key, "base")]
            record = {
                "id": key,
                "status": "VERIFIED",
                "reason": "inert",
                "reviewer": "fixture",
                "revision": row["commit"],
                "runId": row["runId"],
                "command": ["fixture"],
                "locations": ["inert"],
                "evidence": {"test.txt": PIN},
                "gaps": [],
            }
            write_once(self.root / f"records/{key}.json", canonical(record))
            self.review["records"][key] = identity(record)

    def check(self):
        return d.assemble(self.review, self.audit, self.ticket, self.root)

    def test_scopes_and_round_trip(self):
        for mode, count in (("native", 78), ("public", 118)):
            self.add_rows(mode)
            payload = self.check()
            raw = payload["files"]["docket.json"].encode()
            self.assertEqual(payload["sha256"], digest(raw))
            self.assertEqual(len(decode(raw)["records"]), count)
            self.assertEqual(len(payload["files"]), count + 6)
            self.assertEqual(self.check(), payload)

    def test_report_id_boundaries(self):
        row = decode((self.root / "records/G2.json").read_bytes())
        for value in ("0", "7._-" + "x" * 124):
            d.validate(row | {"runId": value}, "G2", self.rows)
        for value in ("", "-", ".invalid", "_test", "x" * 129, "x/1", "ê"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                d.validate(row | {"runId": value}, "G2", self.rows)

    def test_wrong_criterion(self):
        altered = [
            ("id", "T14"),
            ("status", "PENDING"),
            ("gaps", ["incomplete"]),
            ("runId", self.rows["replay"]["runId"]),
            ("revision", "other"),
            ("reason", " "),
            ("command", []),
            ("locations", [""]),
            ("evidence", {}),
            ("evidence", {"../test.txt": PIN}),
            ("evidence", {"acquisition/extension.json": PIN}),
        ]
        path = self.root / "records/T13.json"
        original = decode(path.read_bytes())
        for field, value in altered:
            with self.subTest(field=field), self.assertRaises(ValueError):
                data = original | {field: value}
                path.write_bytes(canonical(data))
                self.review["records"]["T13"] = identity(data)
                self.check()

    def test_gaps_and_profile(self):
        base = self.review
        for field, value in [
            ("scope", "public"),
            ("reviewer", ""),
            ("bootstrapMs", 0),
            ("recheckMs", True),
            ("differences", {"extension": "wrong"}),
            ("auditSha256", PIN),
            ("records", dict(list(base["records"].items())[1:])),
        ]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.review = base | {field: value}
                self.check()
        self.review = base
        self.audit["status"] = "DENIED"
        self.review["auditSha256"] = identity(self.audit)
        with self.assertRaises(ValueError):
            self.check()

    def test_unauthored_and_changed(self):
        extra = self.root / "support/private.txt"
        write_once(extra, b"inert")
        with self.assertRaises(ValueError):
            self.check()
        extra.unlink()
        self.note.write_bytes(b"edited")
        with self.assertRaises(ValueError):
            self.check()
        self.note.unlink()
        self.note.symlink_to(self.root / "records/M1.json")
        with self.assertRaises(ValueError):
            self.check()

    def test_newline_and_public_filter(self):
        raw = b"authorization: fixture"
        self.note.write_bytes(raw)
        for key in self.review["records"]:
            path = self.root / f"records/{key}.json"
            record = decode(path.read_bytes())
            record["evidence"]["test.txt"] = digest(raw)
            path.write_bytes(canonical(record))
            self.review["records"][key] = identity(record)
        with self.assertRaises(Refusal):
            self.check()
        target = self.root / "records/B06.json"
        target.write_bytes(target.read_bytes().rstrip())
        self.review["records"]["B06"] = digest(target.read_bytes())
        with self.assertRaisesRegex(ValueError, "changed"):
            self.check()


if __name__ == "__main__":
    unittest.main()
