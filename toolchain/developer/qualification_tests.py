"""Inert negative release controls. Synthetic rows never leave this process."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import eligibility
import qualification as q

SDK = q.REPO / "docs/evidence/sdk-r8"
PIN = "a" * 64
CONTROL = "a" * 40


class Qualification(unittest.TestCase):
    def test_external_review_must_bind_all_conditions_and_evidence(self):
        test = {
            "format": "proven.developer.review.v1",
            "decision": "VERIFIED",
            "reviewer": "test-reviewer",
            "observationsSha256": PIN,
            "findings": dict.fromkeys(eligibility.SECTIONS, "inert fixture"),
        }
        eligibility.review(test, "test-reviewer", PIN)
        for field in ("format", "decision", "reviewer", "observationsSha256"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                eligibility.review(test | {field: "different"}, "test-reviewer", PIN)
        for condition in eligibility.SECTIONS:
            missing = copy.deepcopy(test)
            del missing["findings"][condition]
            with self.subTest(condition=condition), self.assertRaises(ValueError):
                eligibility.review(missing, "test-reviewer", PIN)
        with self.assertRaises(ValueError):
            eligibility.review(test | {"reviewer": "coordinator"}, "coordinator", PIN)

    def setUp(self):
        self.sdk = q.record(SDK / "descriptor.json")
        self.timing = q.record(SDK / "timings.json")
        self.result = q.record(SDK / "qualification.json")
        self.pin = self.result["timingsSha256"]
        self.revision = self.sdk["identity"]["revision"]

    def bind(self):
        return q.bind_release(self.sdk, self.timing, self.result, self.pin)

    def test_guest_must_use_the_planned_session_and_exact_sdk(self):
        manifest = {
            "archive": {"members": 1, "sha256": self.sdk["archiveSha256"]},
            "source": {"revision": self.revision},
        }
        sdk = copy.deepcopy(self.sdk)
        sdk["release"]["manifestSha256"] = q.digest(q.canonical(manifest))
        before = {
            "sourceRevision": self.revision,
            "members": 1,
            **{k: sdk[k] for k in ("cliSha256", "compilerSha256", "sdkLockSha256")},
        }
        process = {
            "exit": 0,
            "startNs": 100,
            "endNs": 200,
            "elapsedNs": 100,
            "stdoutSha256": q.digest(b"example"),
            "stderrSha256": q.digest(b""),
        }
        plan = {"session": "local"}
        observed = {
            "worker": {"runId": "local"},
            "planSha256": q.digest(q.canonical(plan)),
            "guest": process,
        }
        files = {
            "guest/stdout": b"example",
            "guest/stderr": b"",
            "guest/process.json": q.canonical(process),
            "controls/plan.json": q.canonical(plan),
            "manifest.json": q.canonical(manifest),
            "before.json": q.canonical(before),
            "after.json": q.canonical(before),
        }
        with tempfile.TemporaryDirectory() as work:
            ev = Path(work).resolve()
            for name, raw in files.items():
                q.write_once(ev / name, raw)
            q.installed(ev, sdk, observed)
            for name, raw in files.items():
                with self.subTest(name=name):
                    (ev / name).write_bytes(b"{}")
                    with self.assertRaises((KeyError, ValueError)):
                        q.installed(ev, sdk, observed)
                    (ev / name).write_bytes(raw)
            for replacement in [
                {"worker": {"runId": "foreign"}},
                {"guest": process | {"elapsedNs": 50}},
                {"guest": process | {"exit": False}},
            ]:
                with self.subTest(change=replacement), self.assertRaises(ValueError):
                    q.installed(ev, sdk, observed | replacement)
            for name in ("before.json", "after.json"):
                (ev / name).write_bytes(q.canonical(before | {"cliSha256": PIN}))
            with self.assertRaises(ValueError):
                q.installed(ev, sdk, observed)

    def test_historical_refusal_joins_all_actual_release_pins(self):
        self.assertEqual(self.pin, q.collect.sha(SDK / "timings.json"))
        self.assertEqual(
            self.pin, "11ee2b993669ff74bc1cb1b2fa3e5135128ef324fbeb42111aab9799ee8b4711"
        )
        with self.assertRaisesRegex(ValueError, "excessive warm latency"):
            self.bind()
        screen = q.execute("tests/sdk/warm_latency.py", SDK / "timings.json")
        self.assertEqual(screen.returncode, 1)
        self.assertEqual(screen.stdout.count(b"OVER"), 4)
        self.assertFalse(screen.stderr)

    def test_mixed_qualification_rejected_before_timing(self):
        for doc, field in (
            (self.result, "archiveSha256"),
            (self.result, "timingsSha256"),
            (self.timing, "sdkLockSha256"),
            (self.timing, "revision"),
            (self.sdk, "cliSha256"),
            (self.result["source"], "ref"),
        ):
            before = doc[field]
            doc[field] = PIN
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ValueError, "foreign"),
            ):
                self.bind()
            doc[field] = before
        self.sdk["signed"] = False
        with self.assertRaisesRegex(ValueError, "foreign"):
            self.bind()

    def test_exact_ns_boundaries_and_roster(self):
        self.assertEqual(len(q.WARM), 16)
        sample = dict.fromkeys(q.WARM, 5_000_000_000)
        self.assertEqual(q.budget(sample, q.WARM), sample)
        for key in q.WARM:
            with self.assertRaises(KeyError):
                q.budget({k: v for k, v in sample.items() if k != key}, q.WARM)
            for value in (5_000_000_001, 0, 3.14, True):
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    q.budget(sample | {key: value}, q.WARM)

    def test_only_exact_signed_workers(self):
        for lane in q.SUITES:
            receipt = {
                "format": "proven.developer.transport.v1",
                "scope": "signed-suite-transport",
                "releaseCredit": False,
                "lane": lane,
                "suite": lane,
                "requestSha256": PIN,
                "sdkSha256": PIN,
                "sdkRevision": self.revision,
                "run": 11,
                "job": 7,
                "control": CONTROL,
                "attempt": 1,
                "jobConclusion": "success",
                "runConclusion": "success",
                "failures": [],
                "artifact": {"name": f"developer-{lane}-1"},
                "observerSha256": q.collect.sha(q.HERE / "collect.py"),
            }

            def check(doc, role=lane):
                q.worker(doc, role, 7, PIN, CONTROL, 11, PIN, self.revision)

            check(receipt)
            for field, value in (
                ("jobConclusion", "failure"),
                ("runConclusion", "failure"),
                ("failures", ["failed"]),
                ("releaseCredit", True),
                ("scope", "engineering-only"),
                ("attempt", 2),
                ("attempt", True),
                ("run", 12),
                ("control", self.revision),
                ("suite", "full"),
                ("sdkRevision", CONTROL),
                ("requestSha256", "b" * 64),
                ("observerSha256", PIN),
            ):
                with (
                    self.subTest(lane=lane, field=field),
                    self.assertRaises(ValueError),
                ):
                    check(receipt | {field: value})

    def test_replay_drift_and_contamination(self):
        release = self.sdk["identity"]
        ledger = {
            "intervalsNs": dict.fromkeys(q.WARM | {"cold", "baseline", "new"}, 1),
            "status": "OBSERVED",
            "overBudget": [],
            "runs": {"p-" + "a" * 32: {}},
        }
        replay = {
            "format": "proven.developer.replay.v1",
            "suites": {"checks": ledger},
            "planSha256": PIN,
            "manifestSha256": self.sdk["release"]["manifestSha256"],
            "sdkLockSha256": self.sdk["sdkLockSha256"],
            "cliSha256": self.sdk["cliSha256"],
            "release": release | {"repository": "hculap/Proven"},
        }

        def check(doc, used=None):
            return q.reconcile(
                "checks", doc, self.sdk, PIN, set() if used is None else used
            )

        seen = set()
        check(replay, seen)
        with self.assertRaisesRegex(ValueError, "repeated"):
            check(replay, seen)
        for key in ("manifestSha256", "cliSha256", "sdkLockSha256"):
            with self.assertRaises(ValueError):
                check(replay | {key: PIN})
        for key, value in (
            ("status", "ERROR"),
            ("overBudget", ["restored-cli"]),
            ("runs", {}),
        ):
            with self.assertRaises(ValueError):
                check(replay | {"suites": {"checks": ledger | {key: value}}})
        for key in ledger["intervalsNs"]:
            partial = copy.deepcopy(replay)
            del partial["suites"]["checks"]["intervalsNs"][key]
            with self.assertRaises(ValueError):
                check(partial)


if __name__ == "__main__":
    unittest.main()
