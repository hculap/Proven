"""Inert review catalogue controls. No model, network, grants or executed archive code."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials.channel import digest, identity, write_once
from toolchain.trials.judge.records import decode

from . import catalogue as c
from . import dossier as d
from .test_offline import PIN, role


class Catalogue(unittest.TestCase):
    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.root = Path(cache.name).resolve()
        self.audit = {
            "mode": "audit",
            "status": "PASS",
            "operatorSha256": PIN,
            "checkerSha256": c.sources.BINDING,
            "origin": {},
            "inventories": {k: identity(k) for k in c.sources.ROLES},
        }
        self.rows = {k: role(k) for k in c.sources.ROLES}
        self.ticket = {
            "mode": "audit",
            "operator": {"operatorSha256": PIN},
            "roles": self.rows,
        }
        self.inputs, _ = c.queue.subjects(self.audit, self.rows)
        self.support = {
            "audit/notice.txt": b"inert approval fixture",
            "assumption.txt": b"disclosure",
        }

    def fixtures(self, scope="public"):
        doc = {
            "format": "proven.external.findings.v1",
            "auditSha256": identity(self.audit),
            "scope": scope,
            "records": {},
        }
        for key in [*d.roster(scope), *c.detail(scope)]:
            arm = d.TRIALS.get(key, "base")
            inp = self.inputs[arm]
            ref = "assumption.txt" if key == "A01" else "audit/notice.txt"
            doc["records"][key] = {
                "id": key,
                "reason": "inert " + key,
                "status": "VERIFIED",
                "reviewer": "test",
                "command": ["fixture"],
                "locations": ["tests"],
                "revision": self.rows[arm]["commit"],
                "runId": self.rows[arm]["runId"],
                "gaps": [],
                "evidence": {
                    ref: digest(self.support[ref]),
                    inp["acquisition"]: inp["acquisitionSha256"],
                },
            }
        return doc

    def result(self, findings):
        return c.prepare(findings, self.audit, self.ticket, self.support)

    def test_round_trip(self):
        for scope, count in (("native", 84), ("public", 128)):
            doc = self.fixtures(scope)
            old = copy.deepcopy(doc)
            files = self.result(doc)
            self.assertEqual(doc, old)
            self.assertEqual(files, self.result(doc))
            summary = decode(files["support/catalogue.json"].encode())
            self.assertEqual(summary["findings"], doc["records"])
            self.assertEqual(len(summary["findings"]), count)
            self.assertEqual(summary["alsoCoveredBy"]["T14-replay"], "T14")
            self.assertEqual(summary["alsoCoveredBy"]["A01"], "F15")
            self.assertEqual(files["support/catalogue.md"].encode(), c.render(summary))
            for key, row in doc["records"].items():
                self.assertIn(f"### {key}", files["support/catalogue.md"])
                self.assertIn(row["runId"], files["support/catalogue.md"])
            base = self.root / scope
            pins = {}
            for name, value in files.items():
                write_once(base / name, value.encode())
                if name.startswith("records/"):
                    pins[Path(name).stem] = digest(value.encode())
            self.assertEqual(set(pins), set(d.roster(scope)))
            approval = {
                "format": "proven.external.review.v1",
                "scope": scope,
                "reviewer": "fixture",
                "records": pins,
                "auditSha256": identity(self.audit),
                "bootstrapMs": 1,
                "recheckMs": 1,
                "differences": {},
            }
            data = d.assemble(approval, self.audit, self.ticket, base)["files"]
            self.assertIn(
                "assumption.txt", decode(data["records/F15.json"].encode())["evidence"]
            )
            g = decode(data["records/G6.json"].encode())
            for view in c.VIEWS:
                self.assertEqual(
                    g["evidence"][view], digest(data["support/" + view].encode())
                )
            with (base / "support/catalogue.md").open("a") as out:
                out.write("changed")
            with self.assertRaises(ValueError):
                d.assemble(approval, self.audit, self.ticket, base)

    def test_incomplete(self):
        for name in (
            "F15",
            "A06",
            "G7 trial",
            "G7 binding",
            "T14-replay",
            "SI04",
            "AG01",
        ):
            for action in ("drop", "pending", "gaps", "mix"):
                with self.subTest(key=name, action=action):
                    doc = self.fixtures()
                    item = doc["records"][name]
                    if action == "drop":
                        doc["records"].pop(name)
                    elif action == "pending":
                        item["status"] = "IMPLEMENTED_UNVERIFIED"
                    elif action == "gaps":
                        item["gaps"] = ["untested"]
                    else:
                        item["evidence"]["audit/notice.txt"] = identity("changed")
                    with self.assertRaises(ValueError):
                        self.result(doc)

    def test_mixed(self):
        for key, arm in d.TRIALS.items():
            doc = self.fixtures()
            item = doc["records"][key]
            del item["evidence"][self.inputs[arm]["acquisition"]]
            with self.assertRaises(ValueError):
                self.result(doc)
            doc = self.fixtures()
            doc["records"][key]["runId"] = "different"
            with self.assertRaises(ValueError):
                self.result(doc)
        other = self.fixtures()
        other["auditSha256"] = identity("other")
        with self.assertRaises(ValueError):
            self.result(other)

    def test_unsafe(self):
        doc = self.fixtures()
        for name in (
            "catalogue.md",
            "catalogue.json",
            "/bad.txt",
            "../a.md",
            "a//b.json",
            "link?.txt",
            "foo.py",
            "acquisition/base.json",
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                altered = copy.deepcopy(doc)
                altered["records"]["G6"]["evidence"][name] = digest(b"inert")
                c.prepare(
                    altered, self.audit, self.ticket, {**self.support, name: b"inert"}
                )
        with self.assertRaises(ValueError):
            c.prepare(
                doc, self.audit, self.ticket, {**self.support, "extra.txt": b"inert"}
            )
        doc["records"]["G6"]["command"] = ["a\n## fake"]
        with self.assertRaises(ValueError):
            self.result(doc)

    def test_indirect(self):
        write_once(self.root / "file.txt", b"sample")
        self.assertEqual(c.snapshot(self.root), {"file.txt": b"sample"})
        (self.root / "link.txt").symlink_to(self.root / "file.txt")
        with self.assertRaises(ValueError):
            c.snapshot(self.root)

    def test_literal_body(self):
        import html

        raw = "test q_a '\" <script> ** [open](file) | #1"
        literal = c.plain(raw)
        self.assertEqual(html.unescape(literal), raw)
        for token in ("[open]", "<script>", "**", "|", "#1 "):
            self.assertNotIn(token, literal)
        with self.assertRaises(ValueError):
            c.code("left\u202eright")


if __name__ == "__main__":
    unittest.main()
