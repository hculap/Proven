"""Iteration custody tests use the reviewed starter, never an executed result."""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(ROOT))

from toolchain.developer import collect as transport
from toolchain.iteration import assignment as a
from toolchain.iteration import collect as c
from toolchain.iteration import controls
from toolchain.iteration import qualification as q
from toolchain.trials.channel import Refusal, digest, public


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.fixture = controls.read(controls.FIXTURE)
        self.share = self.work / "share"
        self.policies = ["reviews/hello.json", "reviews/hello-edited.json"]
        for key in ("examples/hello", "templates/hello", "examples/hello-edited"):
            shutil.copytree(ROOT / "examples/hello", self.share / key)
        for key in self.policies:
            target = self.share / key
            target.parent.mkdir(exist_ok=True)
            shutil.copyfile(ROOT / "toolchain/cli/inputs" / key, target)
        for rel, change in self.fixture["edit"].items():
            file = self.share / "examples/hello-edited" / rel
            self.assertEqual(controls.sha(file), change["before"])
            file.write_bytes(change["text"].encode())
        self.folder = controls.fresh(self.work / "controls")

    def endpoint(self):
        return controls.endpoint(self.folder, self.share, self.policies, self.fixture)

    def test_exact_endpoint(self):
        snapshots = self.endpoint()["snapshots"]
        self.assertEqual(snapshots["baseline"], snapshots["repair"])
        self.assertNotEqual(snapshots["edited"], snapshots["repair"])
        self.assertEqual(
            (self.folder / "broken" / controls.PROOF).read_bytes(),
            self.fixture["broken"][controls.PROOF]["text"].encode(),
        )
        self.assertEqual(
            (self.folder / "repair" / controls.PROOF).read_bytes(),
            (ROOT / "examples/hello" / controls.PROOF).read_bytes(),
        )
        for view in controls.VIEWS:
            self.assertEqual(
                controls.tree(self.folder / view), snapshots[view]["files"]
            )
            self.assertIsNone(snapshots[view]["authoritySha256"])

    def test_edited_constant_cannot_be_substituted(self):
        (self.share / "examples/hello-edited/api.toml").write_text("different")
        with self.assertRaises(ValueError):
            self.endpoint()

    def test_foreign_or_missing_policy(self):
        self.policies.pop()
        with self.assertRaises(ValueError):
            self.endpoint()

    def test_wrong_failure_authority(self):
        file = self.share / self.policies[1]
        policy = controls.read(file)
        policy["approvedEdits"][0][controls.PROOF] = "0" * 64
        file.write_bytes(public(policy))
        with self.assertRaises(ValueError):
            self.endpoint()

    def test_prepared_outputs_and_links(self):
        path = self.share / "examples/hello-edited/out"
        path.mkdir()
        (path / "prebuilt").write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            self.endpoint()

    def test_duplicate_or_missing_proof(self):
        for text in (
            "",
            "g known = one\ng known = two\n",
            "g known = ?\n",
            "g known = ok",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                controls.hole(text, "g")

    def test_suites_are_separate_from_old_background(self):
        names = {transport.layout(i)["artifact"] for i in transport.ITERATION}
        self.assertEqual(names, {f"iteration-{i}-1" for i in a.SUITES})
        self.assertNotIn(transport.layout("background")["artifact"], names)
        for role in transport.ITERATION:
            self.assertEqual(transport.layout(role)["branch"], "ci/proven-iteration")
            self.assertTrue(
                transport.permitted("iteration/state/guest/previous/api.toml", role)
            )
            self.assertFalse(
                transport.permitted("developer/state/guest/my-api/api.toml", role)
            )
            self.assertFalse(
                transport.permitted("iteration/state/guest/home/private", role)
            )
            self.assertFalse(
                transport.permitted(
                    "iteration/state/controller/checker/pending.json", role
                )
            )

    def test_old_signed_sdk_cannot_be_assigned(self):
        raw = (ROOT / "docs/evidence/sdk-r9/descriptor.json").read_bytes()
        src = a.decode(raw)["identity"]["revision"]
        with self.assertRaises((Refusal, ValueError, KeyError)):
            a.request(src, raw, digest(raw))
        with self.assertRaises((Refusal, ValueError)):
            q.eligibility.release(raw, src)

    def test_transport_requires_complete_signature_and_oracle(self):
        fail = {
            "lane": "endpoint",
            "suite": "endpoint",
            "releaseCredit": False,
            "sdkRevision": "a" * 40,
            "scope": "signed-suite-transport",
            "jobConclusion": "success",
        }
        args = SimpleNamespace(lane="lat-endpoint", source=fail["sdkRevision"])
        with patch.object(a, "hashes", return_value=("c" * 64, "d" * 64)):
            for change in (
                {},
                {"lane": "dev"},
                {"scope": "engineering-only"},
                {"releaseCredit": True},
            ):
                with (
                    self.subTest(change=change),
                    self.assertRaises((ValueError, Refusal)),
                ):
                    c.binding(args, fail | change, self.folder, {}, {})

    def test_transport_pins_the_slow_proof_and_edit_review_inputs(self):
        sha = controls.sha(ROOT / a.REQUIREMENTS)
        self.assertEqual(sha, a.PIN)
        self.assertIn("tests/sdk/iteration/domain.py", a.ORACLE)
        self.assertEqual(len(a.ORACLE), len({Path(p).name for p in a.ORACLE}))
        self.assertEqual(set(a.SUITES), set(q.eligibility.LIMITS))
        self.assertEqual(a.PIN, q.eligibility.REQUIREMENT)

    def test_independent_gate_requires_all_suites(self):
        sdk = {"format": "test"}
        doc = {"sdk": sdk, "sdkSha256": "b" * 64, "source": "a" * 40}
        raw = public(doc)
        args = SimpleNamespace(
            sdk=self.work,
            sdk_sha256=doc["sdkSha256"],
            control="c" * 40,
            request_sha256=digest(raw),
            revision=doc["source"],
            run=2,
        )
        with (
            patch.object(q, "received", return_value=b""),
            patch.object(q.eligibility, "trusted_tools", return_value={}),
            patch.object(q.eligibility, "release", return_value=sdk),
            patch.object(q, "git", return_value=raw),
            patch.object(a, "check"),
            patch.object(q, "exercise") as launch,
        ):
            valid = [(s, i, self.work, "d" * 64) for i, s in enumerate(a.SUITES, 1)]
            for rows in (
                valid[:-1],
                [*valid[:-1], valid[0]],
                [(s, 1, p, k) for s, _, p, k in valid],
            ):
                args.capture = rows
                with self.assertRaisesRegex(Refusal, "clean guest"):
                    q.verify(args)
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
