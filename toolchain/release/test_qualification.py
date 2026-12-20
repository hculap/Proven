"""Metadata-only controls for the read-only replay. No issued ticket or network calls."""

import copy
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import hosted
import qualification as q

HASH = "a" * 64
REV = "c" * 40
NUM = 112233
FAKE = "fixture"
AUTH = "fixture technical notes"


def fixture():
    version = q.release.trust.tomllib.loads((q.REPO / "tools/proven/Cargo.toml").read_text())["package"][
        "version"
    ]
    profile = q.release.trust.profile(REV, version, 1, HASH)
    tag = profile["sourceRef"].removeprefix(q.release.trust.REF)
    check = q.digest(AUTH.encode())
    plan = q.canonical({"reviewSha256": check, "revision": REV, "previousPolicy": None})
    authority = {
        "policy": profile,
        "planSha256": q.digest(plan),
        "reviewSha256": check,
        "reviewer": FAKE,
        "workflowSha256": q.sha(q.REPO / q.release.trust.WORKFLOW),
    }
    repo = {"full_name": q.release.trust.NAME, "id": 1503483368, "owner": {"id": 2321124}}
    run = {
        "id": NUM,
        "run_attempt": 1,
        "head_sha": REV,
        "event": "push",
        "status": "completed",
        "conclusion": "failure",
        "path": q.release.trust.WORKFLOW,
        "actor": {"login": "hculap"},
        "triggering_actor": {"login": "hculap"},
        "repository": repo,
        "head_repository": repo,
        "head_branch": tag,
        "workflow_id": 31,
        "created_at": "A",
        "updated_at": "B",
        "run_started_at": "A",
    }
    names = (*q.release.ROLES, *q.PURPOSE, "timing", "update")
    jobs = [
        {
            "run_id": NUM,
            "run_attempt": 1,
            "head_sha": REV,
            "id": i,
            "name": name,
            "status": "completed",
            "conclusion": "skipped"
            if name == "update"
            else "failure"
            if name in {"installed", "second"}
            else "success",
        }
        for i, name in enumerate(names, 1)
    ]
    refs = [*q.release.SUPPORT]
    for name, _ in q.release.review.families(False):
        refs.append(("compiler-" if name in q.release.products.LANES else "observation-") + name)
    archives = [
        {
            "id": i,
            "name": name + "-1",
            "expired": False,
            "size_in_bytes": 400,
            "digest": "sha256:" + HASH,
            "workflow_run": {
                "id": NUM,
                "head_sha": REV,
                "repository_id": 1503483368,
                "head_repository_id": 1503483368,
            },
        }
        for i, name in enumerate(refs, 101)
    ]
    snapshots = {
        "run": run,
        "jobs": {"total_count": len(jobs), "jobs": jobs},
        "artifacts": {"total_count": len(archives), "artifacts": archives},
    }
    records = q.release.artifact_set({"revision": REV}, NUM, 1, snapshots["artifacts"])
    sdk = {
        "format": "proven.operator.sdk.v1",
        "signed": True,
        "identity": {
            "run": NUM,
            "attempt": 1,
            "runId": f"gh-{NUM}-1",
            "revision": REV,
            "ref": profile["sourceRef"],
        },
        "release": {
            "format": "proven.operator.release.v1",
            "tag": tag,
            "publication": {"id": 52},
            "authority": authority,
            "records": records,
            "jobs": {j["name"]: j["id"] for j in jobs if j["name"] in q.release.ROLES},
        },
    }
    return {
        "format": q.FORMAT,
        "phase": "inventory",
        "source": REV,
        "sdk": sdk,
        "github": snapshots,
        "plan": plan.decode(),
        "reviewSource": AUTH,
        "published": {"id": 52},
    }


def files(name="basis.txt"):
    approval = {
        "format": "proven.release.review.v1",
        "reviewer": FAKE,
        "decision": "APPROVE",
        "inventorySha256": HASH,
        "evidenceSha256": q.digest(AUTH.encode()),
    }
    reviewer = {
        "observationId": HASH,
        "reviewer": FAKE,
        "decisions": {
            "example/0": {
                "file": name,
                "sha256": q.digest(AUTH.encode()),
                "reason": FAKE,
                "role": "host-utility",
            }
        },
    }
    launch = q.canonical(reviewer)
    approval["purpose"] = {"installed": q.digest(launch)}
    document = q.canonical(approval)
    return {
        "review.txt": AUTH,
        "review.json": document.decode(),
        "first/reviews/" + name: AUTH,
        "first/reviews/installed.json": launch.decode(),
    }, q.digest(document)


class Controls(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)
        self.base = fixture()

    def test_strict_stage(self):
        self.assertEqual(len(q.spec(self.base)), 11)
        q.public(self.base)
        for key, bad in (("phase", "replay"), ("reviewSource", "other"), ("plan", "{}"), ("reviews", {})):
            with self.subTest(key), self.assertRaises(ValueError):
                q.spec(dict(self.base, **{key: bad}))
        with self.assertRaises(ValueError):
            q.public(dict(self.base, reviewSource="Authorization: forbidden-in-public"))
        for key, bad in (
            ("status", "in_progress"),
            ("run_attempt", False),
            ("head_sha", "f" * 40),
            ("path", "other.yml"),
            ("actor", {"login": "other"}),
        ):
            record = copy.deepcopy(self.base)
            record["github"]["run"][key] = bad
            with self.subTest(key), self.assertRaises(ValueError):
                q.spec(record)

    def test_records(self):
        for name, index, key, value in (
            ("jobs", 0, "id", 2),
            ("jobs", 1, "status", "in_progress"),
            ("jobs", 4, "conclusion", "failure"),
            ("artifacts", 0, "id", 109),
            ("artifacts", 4, "expired", True),
            ("artifacts", 5, "size_in_bytes", -1),
            ("artifacts", 6, "digest", "sha256:unsigned"),
        ):
            candidate = copy.deepcopy(self.base)
            candidate["github"][name][name][index][key] = value
            with self.subTest(key), self.assertRaises(ValueError):
                q.spec(candidate)
        live = copy.deepcopy(self.base["github"])
        hosted.verify_live(self.base, live, self.base["published"])
        live["jobs"]["jobs"][-2]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            hosted.verify_live(self.base, live, self.base["published"])
        with self.assertRaises(ValueError):
            hosted.verify_live(self.base, self.base["github"], {"id": 53})

    def test_review_inputs(self):
        accepted, pin = files()
        approval = q.checked_reviews(accepted, pin)
        self.assertEqual(approval["reviewer"], FAKE)
        for key in accepted.keys() | {"extra.txt"}:
            changed = accepted.copy()
            changed[key] = changed.get(key, "") + "\n"
            with self.subTest(key), self.assertRaises(ValueError):
                q.checked_reviews(changed, pin)
        for name in ("../../input", "/evidence", "installed.json", "..", "nested/a.txt", "other.sh"):
            with self.subTest(name), self.assertRaises(ValueError):
                q.checked_reviews(*files(name))
        with self.assertRaises(ValueError):
            q.checked_reviews(accepted, HASH)

    def test_status(self):
        before = self.work / "before"
        self.assertEqual(hosted.run(["/usr/bin/false"], self.work, before, check=False), 1)
        self.assertEqual(q.read(before / "result.json")["exit"], 1)
        with self.assertRaises(subprocess.CalledProcessError):
            hosted.run(["/usr/bin/false"], self.work, self.work / "after")
        self.assertEqual(q.read(self.work / "after/result.json")["exit"], 1)

    def test_disconnected_workflow(self):
        doc = yaml.safe_load((q.REPO / q.FLOW).read_bytes())
        event = doc.get("on", doc.get(True))
        self.assertEqual(event, {"push": {"branches": [q.REF.removeprefix("refs/heads/")]}})
        self.assertEqual(doc["permissions"], {"actions": "read", "contents": "read"})
        job = doc["jobs"]["replay"]
        self.assertNotIn("permissions", job)
        steps = job["steps"]
        self.assertEqual(steps[0]["with"], {"persist-credentials": False, "fetch-depth": 0})
        commands = [s for s in steps if "run" in s]
        self.assertEqual(
            [s["run"].split()[-1] for s in commands], ["fetch", "transfer", "replay", "export"]
        )
        self.assertEqual([s["name"] for s in steps if s.get("env")], [commands[0]["name"]])
        self.assertEqual(commands[0]["env"], {"GH_TOKEN": "${{ github.token }}"})
        for row in steps:
            self.assertNotIn("continue-on-error", row)
            if "uses" in row:
                self.assertRegex(row["uses"], r"^actions/(checkout|upload-artifact)@[a-f0-9]{40}$")
            if row.get("uses", "").startswith("actions/upload-artifact"):
                self.assertEqual(row["if"], "always()")

    def test_published_input_if_supplied(self):
        file = os.getenv("PROVEN_SIGNED_SDK")
        if not file:
            self.skipTest("requires independently authenticated publication records")
        sdk = q.read(Path(file), os.environ["PROVEN_SIGNED_SDK_SHA256"])
        path = Path(file + ".records")
        data = q.read(path / "identity.json")
        identity = sdk["identity"]
        verified, _, _ = q.release.authenticated(
            sdk["release"]["authority"], identity["run"], identity["attempt"], data, path
        )
        self.assertEqual(sdk, verified)


if __name__ == "__main__":
    unittest.main()
