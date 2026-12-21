"""Inert release catalogue controls. No grants, trials, hosted jobs or checker invocations."""

import copy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/release_views")]
if not __package__:
    __package__ = "toolchain.adjudication"

from iteration_fixtures import REVISION, TOOLS, Packet

from toolchain.iteration import eligibility as lat
from toolchain.trials.channel import (
    Refusal,
    decode,
    digest,
    identity,
    public,
    write_once,
)

from . import catalogue, development, iteration, publication, queue, test_catalogue


class Iteration(unittest.TestCase):
    def setUp(self):
        self.fixture = example = test_catalogue.Catalogue()
        example.setUp()
        self.addCleanup(example.doCleanups)
        packet = Packet()
        self.expected = packet.seal()
        name = "sdk-r10/descriptor.json"
        self.expected[name] = public(packet.sdk)
        self.permit = {
            "format": "proven.study.permit.v1",
            "transferSha256": identity("fixture"),
            "candidate": {
                "release": "r10",
                "revision": REVISION,
                "sdkSha256": identity(packet.sdk),
            },
            "iterationReview": packet.approved,
            "baseline": {"revision": REVISION},
            "developer": {
                "format": development.APPROVAL,
                "developerWorkflow": "VERIFIED",
                "reviewer": "test",
                "reviewSha256": identity("review"),
                "observationsSha256": identity("obs"),
                "releaseCredit": False,
                "revision": REVISION,
                "sdkSha256": identity(packet.sdk),
            },
        }
        self.extra = {
            "sdk-r10/" + k: public({"test": k})
            for k in development.SDK
            if k != "descriptor.json"
        }
        self.extra[development.OFFER] = public(self.permit["developer"])
        for path, data in self.expected.items():
            if path not in (lat.OFFER, "iteration/requirement.md"):
                rel = path.replace("iteration/", "iteration-r10/")
                write_once(example.root / "docs/evidence" / rel, data)
        for mocked in (
            patch.object(lat, "trusted_tools", return_value=TOOLS),
            patch.object(iteration, "ROOT", example.root),
        ):
            mocked.start()
            self.addCleanup(mocked.stop)

    def inputs(self, scope):
        fixture = self.fixture
        materials = self.expected if scope == "native" else self.expected | self.extra
        fixture.support.update(materials)
        findings = fixture.fixtures(scope)
        gate = iteration.HOLDER[scope]
        findings["records"][gate]["reason"] = "Inert LAT01, LAT02, LAT03 and LAT04"
        refs = {k: digest(v) for k, v in self.expected.items()}
        findings["records"][gate]["evidence"].update(refs)
        if scope == "public":
            findings["records"][gate]["evidence"][development.OFFER] = digest(
                self.extra[development.OFFER]
            )
            for key, names in (
                (
                    "SI04",
                    (
                        "descriptor.json",
                        "qualification.json",
                        "differences.json",
                        "REVIEW.md",
                    ),
                ),
                ("SI05", ("timings.json", "qualification.json", "REVIEW.md")),
            ):
                for name in names:
                    path = "sdk-r10/" + name
                    findings["records"][key]["evidence"][path] = digest(materials[path])
        return findings

    def confirm(self, scope, files):
        iteration.confirm(scope, self.fixture.rows, files, self.permit, catalogue)

    def test_both_scopes_recheck_both_views_and_every_approval_byte(self):
        for scope in ("native", "public"):
            source = self.inputs(scope)
            files = self.fixture.result(source)
            self.confirm(scope, files)
            doc = decode(files["support/catalogue.json"].encode())
            self.assertEqual(doc["iterationReview"], self.permit["iterationReview"])
            self.assertEqual(
                list(doc["iteration"]["criteria"]), ["LAT01", "LAT02", "LAT03", "LAT04"]
            )
            self.assertEqual(files["support/catalogue.md"].count("### LAT04"), 2)
            self.assertIn("RELOAD_FAILED", files["support/catalogue.md"])
            with (
                patch.object(development, "reviewed", return_value=self.permit),
                patch.object(development, "bind_roles"),
                patch.object(
                    development, "attachments", return_value=self.expected | self.extra
                ),
            ):
                development.confirm(
                    self.fixture.ticket,
                    self.fixture.audit,
                    files,
                    assembled=False,
                    scope=scope,
                )
                _, grants = queue.subjects(self.fixture.audit, self.fixture.rows)
                assembled = files | grants | {"docket.json": "{}\n"}
                development.confirm(
                    self.fixture.ticket,
                    self.fixture.audit,
                    assembled,
                    assembled=True,
                    scope=scope,
                )
            for path in (
                *("support/" + k for k in self.expected),
                "support/catalogue.json",
                "support/catalogue.md",
                "records/G6.json",
                f"records/{iteration.HOLDER[scope]}.json",
            ):
                for omit in (True, False):
                    copy_files = files.copy()
                    if omit:
                        del copy_files[path]
                    else:
                        copy_files[path] = "{}\n"
                    with (
                        self.subTest(scope=scope, path=path, omit=omit),
                        self.assertRaises((ValueError, KeyError)),
                    ):
                        self.confirm(scope, copy_files)

    def test_moving_direct_links_to_other_gate_is_not_equivalent(self):
        for scope in ("native", "public"):
            findings = self.inputs(scope)
            holder = iteration.HOLDER[scope]
            missing = copy.deepcopy(findings)
            missing["records"][holder]["reason"] = (
                "Inert LAT01, LAT02, LAT03 and LAT040"
            )
            with self.assertRaisesRegex(ValueError, "must name LAT01"):
                self.confirm(scope, self.fixture.result(missing))
            for key in (
                "iteration/eligibility.json",
                "sdk-r10/descriptor.json",
                "iteration/build/replay.json",
            ):
                doc = copy.deepcopy(findings)
                moved = doc["records"][holder]["evidence"].pop(key)
                doc["records"]["G1"]["evidence"][key] = moved
                files = self.fixture.result(doc)
                with self.subTest(scope=scope, key=key), self.assertRaises(ValueError):
                    self.confirm(scope, files)

    def test_consistent_but_wrong_timing_and_both_recomputed_links(self):
        files = self.fixture.result(self.inputs("native"))
        doc = decode(files["support/catalogue.json"].encode())
        doc["iteration"]["suites"]["build"]["windows"][3]["stopNs"] += 1
        files["support/catalogue.json"] = public(doc).decode()
        files["support/catalogue.md"] = catalogue.render(doc).decode()
        g6 = decode(files["records/G6.json"].encode())
        for key in catalogue.VIEWS:
            g6["evidence"][key] = digest(files["support/" + key].encode())
        files["records/G6.json"] = public(g6).decode()
        with self.assertRaisesRegex(ValueError, "approved findings"):
            self.confirm("native", files)

    def test_missing_lat_is_blocked_even_if_earlier_developer_review_passed(self):
        for scope in ("native", "public"):
            files = self.fixture.result(self.fixture.fixtures(scope))
            doc = decode(files["support/catalogue.json"].encode())
            self.assertEqual(doc["iteration"]["status"], "BLOCKED")
            self.assertNotIn("iterationReview", doc)
            self.assertIn("**BLOCKED**", files["support/catalogue.md"])
            with self.assertRaises(ValueError):
                self.confirm(scope, files)
        prior = self.permit.copy()
        del prior["iterationReview"]
        with (
            patch.object(
                development.subprocess,
                "run",
                return_value=subprocess.CompletedProcess([], 0, public(prior)),
            ),
            self.assertRaises(Refusal),
        ):
            development.reviewed()

    def test_native_export_includes_all_iteration_bytes_and_descriptor(self):
        with patch.object(development, "reviewed", return_value=self.permit):
            result = publication.export(self.fixture.root / "native", scope="native")
        self.assertEqual(result, {k: digest(v) for k, v in self.expected.items()})

    def test_release_queue_always_calls_external_review(self):
        for mode in ("native", "public"):
            source = "2" * 40
            operator = {
                "status": "PASS",
                "mode": "build",
                "source": source,
                "operatorSha256": identity(1),
            }
            audit = {
                "status": "PASS",
                "mode": "audit",
                "source": source,
                "operatorSha256": identity(1),
            }
            ticket = {
                "format": "proven.adjudication.ticket.v1",
                "source": source,
                "mode": mode,
                "previous": "3" * 40,
                "prior": None,
                "audit": audit,
                "operator": operator,
                "workflowSha256": queue.sha(queue.s.REPO / queue.s.WORKFLOW),
                "checkerLockSha256": queue.sha(queue.s.LOCK),
                "roles": self.fixture.rows,
                "docket": {"files": {}},
            }
            prior = {"operator": operator, "roles": self.fixture.rows}
            with (
                patch.object(
                    queue, "committed", return_value={"mode": "build", "prior": None}
                ),
                patch.object(queue, "check_commit"),
                patch.object(queue, "check_docket"),
                patch.object(queue, "receipt", return_value=prior),
                patch.object(queue.s, "roster"),
                patch.object(
                    development, "confirm", side_effect=Refusal("iteration hold")
                ) as verify,
                self.assertRaisesRegex(Refusal, "iteration hold"),
            ):
                queue.validate(ticket)
            verify.assert_called_once_with(prior, audit, {}, assembled=True, scope=mode)


if __name__ == "__main__":
    unittest.main()
