"""Offline rejection controls using inert records. No SDK, award or real review."""

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/release_views")]

from iteration_fixtures import REVISION, SUITES, TOOLS, Packet, encode, sha

from toolchain.iteration import eligibility as gate


class Eligibility(unittest.TestCase):
    def test_self_consistent_packets_still_need_distinct_measured_inputs(self):
        from iteration_fixtures import conflicting_observations

        for name, packet in conflicting_observations():
            with self.subTest(case=name), self.assertRaises(ValueError):
                self.verify(packet)

    def setUp(self):
        mocked = patch.object(gate, "trusted_tools", return_value=TOOLS)
        mocked.start()
        self.addCleanup(mocked.stop)

    def verify(self, fixture, files=None, **edits):
        if files is None:
            files = fixture.seal()
        kw = {
            "sdk": encode(fixture.sdk),
            "revision": REVISION,
            "reviewer": fixture.review["reviewer"],
            "approval": sha(fixture.review),
        }
        return gate.verify(files, **(kw | edits))

    def test_exact_pins_required_even_for_coherent_packets(self):
        p = Packet()
        raw = p.seal()
        self.assertEqual(self.verify(p, raw), p.approved)
        for key in ("reviewer", "approval", "sdk", "revision"):
            value = {
                "sdk": encode({"signed": True}),
                "reviewer": "self",
                "approval": sha("different review"),
                "revision": "a" * 40,
            }[key]
            with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                self.verify(p, raw, **{key: value})
        for key in raw:
            if key != gate.OFFER:
                with self.subTest(missing=key), self.assertRaises(ValueError):
                    self.verify(p, {k: v for k, v in raw.items() if k != key})
            with self.subTest(changed=key), self.assertRaises(ValueError):
                self.verify(p, raw | {key: raw[key] + b"\n"})
        with self.assertRaises(ValueError):
            self.verify(p, raw | {"iteration/spare.json": b"{}\n"})
        with self.assertRaises(ValueError):
            self.verify(p, raw | {"iteration/review.json": b'{"a":1,"a":2}\n'})

    def test_held_rejects_indirect_record(self):
        p = Packet()
        raw = p.seal()
        with tempfile.TemporaryDirectory() as work:
            root = Path(work).resolve()
            evidence = root / "iteration"
            for name, value in raw.items():
                if name in (gate.OFFER, "iteration/requirement.md"):
                    continue
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(value)
            (root / "descriptor.json").write_bytes(encode(p.sdk))

            def read():
                return gate.held(
                    evidence,
                    root,
                    revision=REVISION,
                    reviewer=p.review["reviewer"],
                    approval=sha(p.review),
                )

            self.assertEqual(read(), p.approved)
            (root / "alias").hardlink_to(evidence / "review.json")
            with self.assertRaises(ValueError):
                read()

    def test_each_strict_ceiling_broken_case_and_repair(self):
        for suite in SUITES:
            limit = 3_000_000_000 if suite == "endpoint" else 10_000_000_000
            for index in (1, 2, 3):
                for elapsed, upper, accepted in (
                    (limit - 2, limit - 1, True),
                    (limit - 1, limit, False),
                    (limit, limit, False),
                    (limit + 1, limit + 1, False),
                    (limit - 1, limit - 2, False),
                ):
                    p = Packet()
                    row = p.rows(suite)[index]
                    row.update(
                        elapsedNs=elapsed,
                        upperNs=upper,
                        stopNs=row["startNs"] + elapsed,
                    )
                    with self.subTest(
                        suite=suite, index=index, elapsed=elapsed, upper=upper
                    ):
                        if accepted:
                            self.verify(p)
                        else:
                            with self.assertRaises(ValueError):
                                self.verify(p)

    def test_freshness_and_terminal_states(self):
        for suite in SUITES:
            for index, key, value in (
                (0, "warm", True),
                (0, "upperNs", 50),
                (1, "warm", False),
                (1, "startNs", False),
                (1, "elapsedNs", 0),
                (1, "stopNs", 9),
                (1, "ceilingExclusiveNs", 100_000_000_000),
                (2, "missed", 0),
                (2, "result", "STARTED"),
                (2, "proofSha256", sha("stale")),
                (2, "wireSha256", sha("old response")),
                (2, "elfSha256", sha("old binary")),
                (2, "servicePid", 7),
                (2, "dependenciesSha256", None),
                (3, "result", "QUEUED"),
                (3, "verdictSha256", sha("wrong bin")),
                (3, "publicationSha256", None),
                (3, "wireSha256", None),
                (3, "actionsSha256", sha("unbound")[:60]),
                (3, "proofSha256", None),
                (3, "servicePid", True),
                (3, "runId", "not-a-run"),
            ):
                p = Packet()
                p.rows(suite)[index][key] = value
                with (
                    self.subTest(suite=suite, key=key, index=index),
                    self.assertRaises(ValueError),
                ):
                    self.verify(p)
            p = Packet()
            p.rows(suite).pop()
            with self.assertRaises(ValueError):
                self.verify(p)
            p = Packet()
            p.rows(suite).reverse()
            with self.assertRaises(ValueError):
                self.verify(p)

    def test_repeated_or_mixed_runs_and_guest_outputs(self):
        for name in ("runId", "stateSha256", "actionsSha256", "proofSha256"):
            p = Packet()
            p.rows("prove")[1][name] = p.rows("background")[1][name]
            with self.subTest(key=name), self.assertRaises(ValueError):
                self.verify(p)
        for name in ("snapshot", "inputsSha256", "dependenciesSha256", "wireSha256"):
            p = Packet()
            p.rows("build")[1][name] = sha("other project")
            with self.subTest(key=name), self.assertRaises(ValueError):
                self.verify(p)
        for key in (
            "sessionSha256",
            "eventsSha256",
            "measuredSha256",
            "checkerRecords",
        ):
            p = Packet()
            p.replays["prove"]["suites"]["prove"][key] = p.replays["domain"]["suites"][
                "domain"
            ][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)
        for key in ("servicePid", "wireSha256", "elfSha256"):
            p = Packet()
            row = p.rows("endpoint")[1]
            row[key] = p.rows("endpoint")[0][key]
            if key == "elfSha256":
                row["publicationSha256"] = row["verdictSha256"] = row[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)

    def test_external_review_and_replayed_installed_release(self):
        for section, key, value in (
            ("sdk", "signed", False),
            ("review", "participantsExcluded", False),
            ("review", "independent", 1),
            ("review", "reviewer", "codex-coordinator"),
            ("review", "author", "unknown"),
            ("review", "decision", "HOLD"),
            ("observed", "releaseCredit", True),
            ("observed", "run", True),
            ("request", "workflowSha256", sha("another workflow")),
            ("request", "suites", list(SUITES[:-1])),
            ("plan", "session", "gh-11-1"),
            ("plan", "oracleSha256", sha("unapproved")),
            ("plan", "projects", {}),
        ):
            p = Packet()
            getattr(p, section)[key] = value
            with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                self.verify(p)
        p = Packet()
        p.sdk["release"]["tag"] = "sdk-v0.0.0-r9"
        p.sdk["identity"]["ref"] = "refs/tags/sdk-v0.0.0-r9"
        with self.assertRaises(ValueError):
            self.verify(p)
        for key in (
            "manifestSha256",
            "session",
            "sdkLockSha256",
            "compilerSha256",
            "cliSha256",
            "revision",
            "status",
            "requirementsSha256",
        ):
            p = Packet()
            p.replays["background"][key] = None
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)
        for key in Packet().review["findings"]:
            p = Packet()
            p.review["findings"][key] = " "
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)

    def test_resealed_unrelated_receipts(self):
        for key, value in (
            ("job", 100),
            ("jobConclusion", "cancelled"),
            ("attempt", True),
            ("attempt", 2),
            ("failures", ["failed"]),
            ("guestSha256", sha("untrusted")),
            ("observerSha256", sha("new")),
            ("metadataSha256", {}),
            ("parents", ["a" * 40]),
            ("tree", "3" * 40),
            ("releaseCredit", True),
            ("run", 9),
            ("closedBackgroundJobs", 3),
            ("closedCheckerRecords", 1),
            ("installedVerificationSha256", None),
            ("workerSha256", ""),
            ("archiveSha256", sha([0, "raw"])),
        ):
            p = Packet()
            p.acquisitions["background"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)
        for key in ("digest", "id", "name"):
            p = Packet()
            p.acquisitions["prove"]["artifact"][key] = p.acquisitions["domain"][
                "artifact"
            ][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)

    def test_plans_need_domain_and_proof_dependency_changes(self):
        for key in ("bodies/Lib.rt", "specs/Lib.antt", "proofs/Lib.antt"):
            p = Packet()
            rows = p.plan["projects"]["domain"]["snapshots"]
            if key.startswith("proofs"):
                rows["broken"]["files"][key] = rows["repair"]["files"][key]
            else:
                rows["edited"]["files"][key] = rows["baseline"]["files"][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.verify(p)

    def test_partial_action_graph_even_when_replay_and_transport_agree(self):
        for name, count in (
            ("domain", 10),
            ("build", 12),
            ("background", 21),
            ("background", 40_019),
        ):
            p = Packet()
            p.acquisitions[name]["closedCheckerRecords"] = count
            p.replays[name]["suites"][name]["checkerRecords"]["count"] = count
            with self.subTest(suite=name, count=count), self.assertRaises(ValueError):
                self.verify(p)


if __name__ == "__main__":
    unittest.main()
