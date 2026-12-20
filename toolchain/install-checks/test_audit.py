"""Adversarial data-only tests. Synthetic records are never acceptance evidence."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))

import audit
import reproduce
import times
from common import REPO, canonical, digest, sha, write

ELF = "e" * 64
THEOREM = "f" * 64


def fixture():
    source = REPO / "toolchain/cli/inputs/clauses/hello.txt"
    inputs = {"authority/clauses/hello.txt": sha(source)}
    state = {
        "revision": "e" * 40,
        "runId": "fixture",
        "profile": "general-v1",
        "inputs": inputs,
        "after": inputs,
        "checkerReceipts": ["acceptance/1/receipt.json"],
    }
    http = {
        "propertyId": "HTTP_CONTENT",
        "required": False,
        "proofStatus": "UNVERIFIED",
        "actionId": None,
        "testStatus": "PASS",
        "evidence": ["fixture"],
        "clauseSha256": None,
    }
    typed = {
        "operationId": "hello",
        "propertyId": "ExactResponse",
        "required": True,
        "proofStatus": "PROVED",
        "testStatus": "PASS",
        "clause": "result",
        "symbol": "hello::hello",
        "automatic": True,
        "actionId": THEOREM,
        "clauseSha256": digest(source.read_text().rstrip().encode()),
        "assumptions": ["A01"],
        "dependencies": dict(inputs),
        "evidence": ["fixture"],
        "checkedBody": "fixture",
        "formulaSource": "authority/clauses/hello.txt:1:1",
        "dialect": "Rattle",
        "operatorSemantics": "fixture",
    }
    report = {
        "run": {
            "schemaVersion": 1,
            "commit": state["revision"],
            "runId": state["runId"],
            "profile": "general-v1",
            "transport": "native",
            "scope": "STANDALONE",
            "target": "//app:hello",
            "status": "PASS",
        },
        "diagnostics": [],
        "build": {
            "labels": ["//app:hello"],
            "typeStatus": "PROVED",
            "safetyStatus": "PROVED",
            "exit": 0,
            "axioms": [],
            "exclusions": ["fixture"],
            "verdictSha256": ELF,
            "publishedSha256": ELF,
            "executedSha256": ELF,
        },
        "inputs": {
            "files": dict(inputs),
            "after": dict(inputs),
            "sha256": canonical(inputs),
            "afterSha256": canonical(inputs),
        },
        "operations": [
            {"operationId": "hello", "properties": ["ExactResponse"]},
            {"operationId": "openapi", "properties": []},
        ],
        "properties": [typed, {**http, "operationId": "hello"}, {**http, "operationId": "openapi"}],
        "checks": {
            "required": ["ExactResponse"],
            "present": ["ExactResponse"],
            "missing": [],
            "unexpected": [],
            "bridge": None,
            "limitations": ["fixture"],
            "checkerReceipt": state["checkerReceipts"][-1],
            "assumptions": [{"id": f"A{n:02}"} for n in range(1, 7)],
            "requiredTests": ["response", "quickstart", "mutation"],
            "tests": [
                {
                    "id": name,
                    "status": "PASS",
                    "evidence": ["fixture"],
                    "probeSha256": None,
                    "executedSha256": ELF if name == "quickstart" else None,
                }
                for name in ("response", "quickstart", "mutation")
            ],
            "requiredMutations": ["M-UNCHANGED", "M-SYNTAX", "M-DEADLINE"],
            "mutations": [
                {
                    "id": key,
                    "kind": kind,
                    "status": status,
                    "propertyId": None,
                    "witness": None,
                    "goal": None,
                    "evidence": ["fixture"],
                }
                for key, kind, status in [
                    ("M-UNCHANGED", "UNCHANGED", "PASSED"),
                    ("M-SYNTAX", "SYNTAX", "INVALID"),
                    ("M-DEADLINE", "INFRASTRUCTURE", "ERROR"),
                ]
            ],
        },
    }
    return report, state


class Replay(unittest.TestCase):
    def test_signed_sessions_share_workflow_only(self):
        source = {"runId": "gh-7-2", "revision": "e" * 40, "ref": "refs/tags/sdk-v1.2.3-r9"}
        core = {"controller": source["revision"], "runId": source["runId"]}
        release = {"format": "proven.release.v1"}

        def capture(name, role, builder, installer, observation):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                lane = {
                    "format": "proven.release.build.v1",
                    "source": source,
                    "buildReceiptSha256": digest(name.encode()),
                    "job": dict(core, job=role),
                    "runnerBootSha256": builder * 64,
                }
                host = {"source": source, "job": dict(core, job=name), "runnerBootSha256": installer * 64}
                write(root / "host.json", host)
                write(root / "lane.json", lane)
                result = {
                    "session": "gh-7-2-" + name,
                    "job": host["job"],
                    "buildReceiptSha256": lane["buildReceiptSha256"],
                    "observationId": observation * 64,
                }
                identity = reproduce.attribution(root, result, source, release)
                with self.assertRaises(ValueError):
                    reproduce.attribution(root, dict(result, session="gh-7-2"), source, release)
                with self.assertRaises(ValueError):
                    reproduce.attribution(root, dict(result, buildReceiptSha256="0" * 64), source, release)
                return dict(
                    identity, proofRunId="proof-" + name, sourceRevision=source["revision"], **release
                )

        a = capture("installed", "build", "a", "b", "c")
        b = capture("second", "repeat", "d", "e", "f")
        self.assertEqual(a["buildRunId"], b["buildRunId"])
        self.assertNotEqual(a["runId"], b["runId"])
        reproduce.independence(a, b)
        for field in (
            "runId",
            "proofRunId",
            "observationId",
            "laneSha256",
            "buildJob",
            "builderBootSha256",
            "installerBootSha256",
        ):
            with self.subTest(field), self.assertRaises(ValueError):
                reproduce.independence(a, dict(b, **{field: a[field]}))
        with self.assertRaises(ValueError):
            reproduce.independence(a, dict(b, installerBootSha256=a["builderBootSha256"]))
        with self.assertRaises(ValueError):
            capture("installed", "repeat", "a", "d", "f")
        with self.assertRaises(ValueError):
            capture("installed", "build", "d", "d", "f")

    def test_job_clock(self):
        created = "2026-01-02T03:04:05Z"
        started = "2026-01-02T03:04:07Z"
        done = "2026-01-02T03:04:12Z"
        self.assertEqual(times.instant("2026-01-02T03:04:07,000000023+00:00"), times.instant(started) + 23)
        who = {
            "job": "installed",
            "runId": "gh-123-4",
            "controller": "c" * 40,
            "timeNs": times.instant(started) + 1,
        }
        job = {
            "id": 9,
            "name": "installed",
            "run_id": 123,
            "run_attempt": 4,
            "head_sha": "c" * 40,
            "created_at": created,
            "started_at": started,
            "completed_at": done,
            "status": "completed",
            "conclusion": "success",
        }
        self.assertEqual(times.scheduling({"jobs": [job]}, who)["createdToStartedNs"], 2_000_000_000)
        for records in (
            [job, job],
            [],
            [{**job, "run_attempt": 3}],
            [{**job, "created_at": done}],
            [{**job, "head_sha": "d" * 40}],
            [{**job, "conclusion": "skipped"}],
        ):
            with self.assertRaises(ValueError):
                times.scheduling({"jobs": records}, who)
        for invalid in (
            "2026-01-02T00:00:00",
            "2026-01-02T03:04:05+01:00",
            "2026-01-02T03:04:05,1234567890Z",
        ):
            with self.assertRaises(ValueError):
                times.instant(invalid)

    def test_refuse_unclear_purpose(self):
        record = {"observationId": "b" * 64, "needsReview": ["live/1"]}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()

            def reference(file=None, pin=None):
                return audit.reference(root, "exercise", "sdk", record, file, pin)

            with self.assertRaises(PermissionError):
                reference()
            with self.assertRaises(ValueError):
                reference("missing.json")
            data = {"observationId": record["observationId"], "decisions": {}, "reviewer": "data-only test"}
            pin = write(root / "missing.json", data)
            with self.assertRaises(ValueError):
                reference("missing.json", pin)
            data["decisions"]["live/1"] = {"role": "native-tool"}
            changed = write(root / "present.json", data)
            for path, wrong in [
                ("present.json", pin),
                ("missing.json", changed),
                ("../present.json", changed),
            ]:
                with self.assertRaises(ValueError):
                    reference(path, wrong)
            # Even after this reference check, tests/sdk/audit.py must independently
            # validate the actual launch role, linked record, evidence and rationale.
            self.assertEqual(reference("present.json", changed)["review"]["sha256"], changed)

    def test_action_and_claims(self):
        document, _ = fixture()
        item = {
            "id": THEOREM,
            "target": "//app:hello",
            "mnemonic": "RattleTheorem",
            "exit": 0,
            "logRef": "build/link/program/spawns.json",
            "inputsSha256": "a" * 64,
            "outputs": {"app": "b" * 64},
        }
        event = {
            "actionKey": THEOREM,
            "target": item["target"],
            "mnemonic": item["mnemonic"],
            "exitCode": 0,
            "inputsSha256": item["inputsSha256"],
            "outputsSha256": canonical(item["outputs"]),
        }

        def check(action):
            return reproduce.bind_actions({"actions": [action]}, {"app": event})

        self.assertEqual(check(item), THEOREM)
        for key in ("id", "target", "mnemonic", "exit", "logRef", "inputsSha256", "outputs"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check({**item, key: "different"})
        original = reproduce.claims(document, THEOREM)
        self.assertNotIn("actionId", original["properties"][0])
        for path, value in [
            (("properties", 0, "proofStatus"), "ASSUMED"),
            (("properties", 0, "clauseSha256"), "b" * 64),
            (("properties", 0, "actionId"), "foreign"),
            (("properties", 0, "required"), False),
            (("properties", 1, "proofStatus"), "PROVED"),
            (("operations", 0, "properties"), []),
            (("checks", "assumptions"), []),
            (("checks", "required"), []),
        ]:
            changed = copy.deepcopy(document)
            node = changed
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                reproduce.claims(changed, THEOREM)

    def test_strict_decision(self):
        report, state = fixture()

        def decide(record):
            return reproduce.decision(record, state, "fixture", ELF)

        baseline = decide(report)
        other = copy.deepcopy(report)
        other["run"]["timings"] = {"elapsedMs": 500}
        self.assertEqual(decide(other), baseline)
        for path, value in [
            (("build", "verdictSha256"), "f" * 64),
            (("build", "axioms"), ["assumed"]),
            (("run", "status"), "WORKING"),
            (("run", "runId"), "other"),
            (("run", "scope"), "PR"),
            (("inputs", "after"), {}),
            (("checks", "checkerReceipt"), "other"),
            (("checks", "requiredTests"), []),
            (("checks", "tests", 1, "executedSha256"), None),
            (("checks", "mutations", 1, "status"), "KILLED"),
            (("checks", "mutations", 2, "status"), "KILLED"),
        ]:
            changed = copy.deepcopy(report)
            node = changed
            for key in path[:-1]:
                node = node[key]
            node[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                decide(changed)

    def test_normalization_is_narrow(self):
        template = {
            "format": "proven.preflight.v1",
            "package": "fixture",
            "archive": {"file": "a", "sha256": "a" * 64},
            "sbom": {"file": "b", "sha256": "b" * 64},
            "source": {"attempt": 1, "run": 100, "revision": "c" * 40},
        }
        other = copy.deepcopy(template)
        other["source"].update(run=101, attempt=2)
        other["package"] = "second"
        other["archive"]["file"] = "archive-101"
        other["sbom"]["file"] = "bill-101"
        self.assertEqual(reproduce.description(template), reproduce.description(other))
        for key, field in [("archive", "sha256"), ("sbom", "sha256"), ("source", "revision")]:
            altered = copy.deepcopy(other)
            altered[key][field] = "changed"
            self.assertNotEqual(reproduce.description(template), reproduce.description(altered))
        with self.assertRaises(ValueError):
            reproduce.description({**template, "format": "proven.release.v1"})


if __name__ == "__main__":
    unittest.main()
