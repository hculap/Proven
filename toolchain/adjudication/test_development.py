"""Inert tests of the additional public condition. No signing or issuance."""

import copy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials import enrollment
from toolchain.trials.channel import Refusal, decode, digest, identity, public

from . import catalogue as c
from . import development as gate
from . import publication, test_catalogue


class PublicCondition(unittest.TestCase):
    def setUp(self):
        fixture = test_catalogue.Catalogue()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.rows = fixture.rows
        self.audit = fixture.audit
        self.ticket = fixture.ticket
        revision = self.rows["base"]["commit"]
        self.sdk = {"identity": {"revision": revision}}
        eligibility = {
            "format": gate.APPROVAL,
            "revision": revision,
            "sdkSha256": identity(self.sdk),
            "observationsSha256": digest(b"observations"),
            "reviewSha256": digest(b"review"),
            "reviewer": "inert",
            "developerWorkflow": "VERIFIED",
            "releaseCredit": False,
        }
        self.decision = {
            "developer": eligibility,
            "candidate": {
                "release": "r9",
                "revision": revision,
                "sdkSha256": identity(self.sdk),
            },
            "baseline": {
                "subjectSha256": digest(b"baseline"),
                "controllerRun": f"gh-{self.rows['base']['run']}-1",
            },
        }
        self.expected = {
            gate.OFFER: public(eligibility),
            "developer/warm_latency.txt": b"synthetic timing\n",
            "developer/requirement.md": b"synthetic requirement",
            "developer/review.json": public({"fixture": 1}),
            "developer/observations.json": public({"fixture": 2}),
        }
        self.expected.update({"sdk-r9/" + n: public({"test": n}) for n in gate.SDK})
        fixture.support.update(self.expected)
        doc = fixture.fixtures()
        refs = {
            "G9": [p for p in self.expected if p.startswith("developer/")],
            "SI04": ["sdk-r9/" + n for n in gate.SDK if n != "timings.json"],
            "SI05": [
                "sdk-r9/" + n
                for n in gate.SDK
                if n in ("timings.json", "qualification.json", "REVIEW.md")
            ],
        }
        for key, names in refs.items():
            doc["records"][key]["evidence"].update(
                {k: digest(self.expected[k]) for k in names}
            )
        self.files = fixture.result(doc)

    def verify(self, files):
        gate.verify(self.rows, files, self.decision, self.expected, c)

    def test_both_views_and_preserved_roster(self):
        self.verify(self.files)
        view = decode(self.files["support/catalogue.json"].encode())
        self.assertEqual(len(view["findings"]), 128)
        self.assertIn("## Developer workflow", self.files["support/catalogue.md"])
        self.assertEqual(view["developer"], self.decision["developer"])

    def test_omissions_and_substitutions(self):
        for name in [
            *("support/" + k for k in self.expected),
            "support/catalogue.md",
            "support/catalogue.json",
            "records/G6.json",
            "records/G9.json",
            "records/SI04.json",
            "records/SI05.json",
        ]:
            bad = self.files.copy()
            del bad[name]
            with self.subTest(name=name), self.assertRaises((KeyError, ValueError)):
                self.verify(bad)
            with self.subTest(changed=name), self.assertRaises((KeyError, ValueError)):
                self.verify(bad | {name: "{}"})

    def test_no_self_approval(self):
        good = self.decision["developer"]
        for change in (
            {"releaseCredit": True},
            {"developerWorkflow": "UNVERIFIED"},
            {"unexpected": True},
        ):
            with self.assertRaises(Refusal):
                gate.summary(public(good | change))
        with (
            patch.object(
                gate.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 1, b""),
            ),
            self.assertRaises(Refusal),
        ):
            gate.confirm(self.ticket, self.audit, self.files, assembled=False)

    def test_complete_reconstruction_before_and_after_packaging(self):
        gate.reconstruct(self.ticket, self.audit, self.files, assembled=False)
        _, grants = c.queue.subjects(self.audit, self.rows)
        assembled = self.files | grants | {"docket.json": "{}\n"}
        gate.reconstruct(self.ticket, self.audit, assembled, assembled=True)
        for name in (
            *grants,
            "records/F15.json",
            "records/G7.json",
            "records/T14.json",
        ):
            with self.subTest(name=name), self.assertRaises(Refusal):
                gate.reconstruct(
                    self.ticket, self.audit, assembled | {name: "{}\n"}, assembled=True
                )
        with self.assertRaises(Refusal):
            gate.reconstruct(self.ticket, self.audit, assembled, assembled=False)

    def test_reject_consistently_rerendered_drift(self):
        for kind in ("missing", "extra", "reference", "audit", "role", "parent"):
            with self.subTest(kind=kind):
                changed = self.files.copy()
                index = decode(changed["support/catalogue.json"].encode())
                if kind == "missing":
                    del index["findings"]["A01"]
                elif kind == "extra":
                    index["findings"]["A07"] = index["findings"]["A02"].copy()
                elif kind == "reference":
                    index["findings"]["T14"]["evidence"] = {}
                elif kind == "audit":
                    index["auditSha256"] = identity("unrelated")
                elif kind == "role":
                    index["acquisitions"]["base"]["reportSha256"] = identity("other")
                else:
                    index["alsoCoveredBy"]["A01"] = "G7"
                views = {
                    "catalogue.json": public(index),
                    "catalogue.md": c.render(index),
                }
                g6 = decode(changed["records/G6.json"].encode())
                for name, data in views.items():
                    changed["support/" + name] = data.decode()
                    g6["evidence"][name] = digest(data)
                changed["records/G6.json"] = public(g6).decode()
                if kind in ("missing", "extra"):
                    reason = "wrong audit, scope or criterion roster"
                elif kind == "reference":
                    reason = "missing review or unresolved finding for T14"
                else:
                    reason = "public package differs from the audited findings"
                with self.assertRaisesRegex(ValueError, "^" + reason + "$"):
                    gate.reconstruct(self.ticket, self.audit, changed, assembled=False)

    def test_other_scope_or_qualification_cannot_supply_a_public_role(self):
        for name in self.rows:
            altered = copy.deepcopy(self.rows)
            altered[name]["commit"] = "f" * 40
            with self.subTest(name=name), self.assertRaises(Refusal):
                gate.bind_roles(altered, self.decision)
        with self.assertRaises(Refusal):
            gate.bind_roles(
                self.rows, self.decision | {"baseline": {"controllerRun": "unknown"}}
            )

    def test_substituted_replay_descriptor_or_original(self):
        rows = copy.deepcopy(self.rows)
        original = {}
        tickets = {}
        for i, (name, profile) in enumerate(
            (("extension", "t13"), ("replay", "t13-replay"))
        ):
            key = str(i) * 32
            control = str(i) * 40
            row = rows[name]
            row.update(
                trial=key,
                control=control,
                commit=self.decision["candidate"]["revision"],
            )
            cfg = {
                "task": "T13",
                "trial": key,
                "profile": profile,
                "sdk": self.sdk,
                "subjectSha256": self.decision["baseline"]["subjectSha256"],
            }
            tickets[control] = ("parent", {"trials": {key: cfg}})
            row["assignmentSha256"] = identity(cfg)
            if not i:
                original = cfg
        with (
            patch.object(enrollment, "read_ticket", side_effect=tickets.__getitem__),
            patch.object(enrollment, "history", return_value=[]),
            patch.object(enrollment, "retained", return_value=set()),
            patch.object(enrollment, "audit", return_value=[{}, original]),
            patch.object(enrollment, "extension") as extension,
            patch.object(gate, "git", return_value=b"parent"),
        ):
            gate.bind_roles(rows, self.decision)
            extension.assert_called_once()
            for field, value in (
                ("subjectSha256", "f" * 64),
                ("sdk", self.sdk | {"extra": "new"}),
            ):
                sample = tickets["1" * 40][1]["trials"]
                old = sample["1" * 32]
                sample["1" * 32] = old | {field: value}
                rows["replay"]["assignmentSha256"] = identity(sample["1" * 32])
                with self.assertRaises(Refusal):
                    gate.bind_roles(rows, self.decision)
                sample["1" * 32] = old

    def test_disallow_unrelated_authority_and_nested_docket(self):
        data = {
            "mode": "public",
            "source": publication.SUBJECT,
            "operator": {"operatorSha256": publication.BINARY},
            "previous": "b" * 40,
            "docket": {"sha256": "c" * 64},
        }
        receipt = patch.object(publication, "RECEIPT", identity(data["operator"]))
        receipt.start()
        self.addCleanup(receipt.stop)
        with (
            patch.object(c.queue, "check_commit") as commit,
            patch.object(c.queue, "validate") as verify,
        ):
            original = c.queue.ticket("a" * 40, data)
            valid = publication.bound(original, "a" * 40, "c" * 64, "b" * 40)
            self.assertEqual(valid["ticketSha256"], identity(original))
            commit.assert_called_once_with("a" * 40, data)
            verify.assert_called_once_with(data)
        for k, v in (
            ("mode", "native"),
            ("source", "0" * 40),
            ("operator", {"operatorSha256": "a" * 64}),
            ("previous", "e" * 40),
            ("docket", {"sha256": "d" * 64}),
        ):
            with self.subTest(key=k), self.assertRaises(Refusal):
                publication.bound(
                    c.queue.ticket("a" * 40, data | {k: v}),
                    "a" * 40,
                    "c" * 64,
                    "b" * 40,
                )


if __name__ == "__main__":
    unittest.main()
