"""Operator qualification guards. No payload execution or assumed review decisions."""

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import controller
import fetch
import policy
from common import digest, read, sha


class Guards(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name).resolve()
        self.sdk = {
            "sdkLockSha256": digest(b"inert-sdk"),
            "cliSha256": digest(b"inert-cli"),
            "identity": {"run": 1, "attempt": 2, "runId": "gh-1-2", "revision": "a" * 40},
        }

    def test_scopes_are_exact_and_disjoint(self):
        control = policy.records()
        starter = policy.plan("starter", self.sdk)
        draft = policy.plan("draft", self.sdk)
        self.assertEqual(starter["editable"], [])
        self.assertEqual(draft["editable"], sorted(control["edit"]))
        self.assertEqual(starter["kind"], "installed")
        self.assertEqual(draft["kind"], "development")
        self.assertNotEqual(draft["project"], starter["project"])
        self.assertNotEqual(draft["rules"], starter["rules"])
        self.assertEqual(starter["mcp"] + draft["mcp"], [])
        self.assertEqual(policy.PROFILES, {"starter": "hello", "draft": "studio"})
        self.assertEqual(controller.BASE, fetch.BASE)
        for label in ("unknown", "../starter", ""):
            with self.assertRaises(ValueError):
                policy.plan(label, self.sdk)

    def test_missing_review_and_scope_replay(self):
        target = self.temp / "target"
        hashes = policy.proposed(target, self.sdk)
        self.assertEqual(hashes["starter"], sha(target / "starter/scope.json"))
        self.assertEqual(hashes["draft"], sha(target / "draft/scope.json"))
        self.assertNotEqual(hashes["starter"], hashes["draft"])
        with self.assertRaises(FileNotFoundError):
            policy.decisions(target / "starter", "starter", self.sdk)
        with self.assertRaises(ValueError):
            policy.decisions(target / "starter", "draft", self.sdk)
        self.assertEqual({f.name for f in (target / "starter").iterdir()}, {"scope.json"})

    def test_unrelated_or_partial_build(self):
        candidate = {
            "id": 1,
            "run_attempt": 2,
            "head_sha": "a" * 40,
            "head_branch": policy.BRANCH,
            "event": "push",
            "path": policy.WORKFLOW,
            "actor": {"login": "hculap"},
            "triggering_actor": {"login": "hculap"},
            "repository": {"full_name": policy.REPOSITORY},
            "head_repository": {"full_name": policy.REPOSITORY},
        }
        job = {"name": "distribution", "status": "in_progress"}
        for change in (
            {},
            {"head_sha": "b" * 40},
            {"head_branch": "untrusted"},
            {"run_attempt": 3},
            {"event": "pull_request"},
            {"path": "other"},
            {"actor": {"login": "other"}},
            {"triggering_actor": {"login": "other"}},
            {"head_repository": {"full_name": "other"}},
        ):
            with self.assertRaises(ValueError):
                fetch.provenance({**candidate, **change}, {"jobs": [job]}, self.sdk)

    def test_malformed_role_record(self):
        for raw in (b"", b"target=x\ntarget=y\n", b"target= \n", b"target=abc \n"):
            source = self.temp / digest(raw)
            policy.file(source, raw)
            with self.assertRaises(ValueError):
                policy.marked(source, "target")

    def test_existing_targets(self):
        if not policy.TARGETS.exists():
            return
        for path in policy.TARGETS.iterdir():
            if not path.is_dir():
                continue
            sdk = read(path / "sdk.json")
            self.assertEqual(policy.targets(sdk), path)
            for label in policy.PROFILES:
                self.assertEqual(
                    (path / label / "scope.json").read_bytes(), policy.compact(policy.plan(label, sdk))
                )
        if policy.POLICY.exists():
            sdk, authorization, root = policy.pinned()
            self.assertEqual(authorization["sdk"], read(root / "sdk.json"))
            self.assertEqual(root, policy.targets(sdk))

    def test_isolated_review_templates(self):
        sdk, authorization, root = policy.pinned()
        dest = self.temp / "controls"
        controller.templates(sdk, authorization, dest)
        self.assertEqual(sha(dest / "fixture.json"), sdk["fixtureSha256"])
        for profile in policy.PROFILES:
            scope = dest / profile / "scope" / "scope.json"
            review = dest / profile / "review"
            self.assertEqual(sha(scope), sha(root / profile / "scope.json"))
            self.assertEqual(sha(review / "owner.txt"), authorization["ownerSha256"])
            for name in ("review.json", "execution.txt", "verification.txt"):
                self.assertEqual(sha(review / name), sha(root / profile / name))
        denied = self.temp / "must-not-exist"
        for replacement in ({"sdk": self.sdk}, {"files": {}}):
            with self.assertRaises(ValueError):
                controller.templates(sdk, {**authorization, **replacement}, denied)
            self.assertFalse(denied.exists())


if __name__ == "__main__":
    unittest.main()
