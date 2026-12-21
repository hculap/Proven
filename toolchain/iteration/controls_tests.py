"""Exercise SDK staging and cold measurement inputs. No verifier or credentials."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.cli import share
from toolchain.iteration import controls
from toolchain.trials import release_import


def tracked():
    include = (
        "skills",
        "APPLICATION.md",
        "examples/hello",
        "toolchain/cli/inputs",
        "toolchain/cli/hello-control.json",
        "tests/iteration-domain",
    )
    files = (
        subprocess.check_output(["git", "-C", REPO, "ls-files", *include])
        .decode()
        .splitlines()
    )
    return {f: controls.sha(REPO / f) for f in files}


class Inputs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.revision = (
            subprocess.check_output(["git", "-C", REPO, "rev-parse", "HEAD"])
            .decode()
            .strip()
        )
        self.sdk = self.root / "sdk"
        self.share = self.sdk / "share"
        self.registry = share.stage(
            self.share, tracked(), {"revision": self.revision, "image": "test"}
        )
        shutil.copytree(self.share / "examples/hello", self.share / "templates/hello")
        self.request = {
            "source": self.revision,
            "oracleSha256": "0" * 64,
            "sdk": {
                "identity": {"revision": self.revision},
                "cliSha256": "1" * 64,
                "sdkLockSha256": "2" * 64,
                "fixtureSha256": controls.sha(controls.FIXTURE),
            },
        }

    def prepare(self):
        return controls.prepare(self.root, self.sdk, self.request, "gh-75-1")

    def test_exact_inputs(self):
        expected = release_import.identity(release_import.starter(self.revision))
        release_import.inspect_starter(self.sdk, self.revision, expected)
        plan = controls.read(self.root / "controls/plan.json", self.prepare())
        domain = plan["projects"]["domain"]
        self.assertEqual(domain["project"], "admission")
        self.assertEqual(set(domain["snapshots"]), set(controls.VIEWS))
        for view in controls.VIEWS:
            record = domain["snapshots"][view]
            path = self.root / "controls/domain" / view
            self.assertEqual(record["files"], controls.tree(path))
            self.assertEqual(len(record["files"]), 13)
            self.assertEqual(
                "known = ?" in (path / controls.PROOF).read_text(), view == "broken"
            )
        self.assertEqual(
            {x.name for x in (self.share / "examples").iterdir()},
            {"hello", "hello-edited"},
        )

    def test_validation_substitution(self):
        base = self.share / "validation/iteration"
        victim = base / "edited/bodies/admit.rt"
        victim.unlink()
        shutil.copyfile(base / "repair/bodies/admit.rt", victim)
        with self.assertRaisesRegex(
            ValueError, "different installed validation projects"
        ):
            release_import.installed_reviews(self.sdk, self.revision)

    def test_foreign_proof_permission(self):
        policy = self.share / "reviews/iteration-repair.json"
        raw = policy.read_text().replace("proofs/Lib.antt", "specs/Contract.antt")
        policy.unlink()
        policy.write_text(raw)
        with self.assertRaisesRegex(ValueError, "different reviewed validation policy"):
            release_import.installed_reviews(self.sdk, self.revision)
        with self.assertRaisesRegex(ValueError, "permissions"):
            self.prepare()

    def test_edited_starter_cannot_replace_validation(self):
        policy = self.share / "reviews/iteration-edited.json"
        policy.unlink()
        shutil.copyfile(self.share / "reviews/hello.json", policy)
        with self.assertRaisesRegex(ValueError, "identity"):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
