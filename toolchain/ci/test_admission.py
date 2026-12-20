"""Static controls run on inert local git objects. No application execution."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.ci.admission import TICKET, Rejected, digest, encode, inventory, verify


class AdmissionTests(unittest.TestCase):
    def git(self, *args):
        return (
            subprocess.check_output(
                ["/usr/bin/git", "-C", self.repo, *args],
                env={
                    "PATH": "/usr/bin:/bin",
                    "GIT_CONFIG_GLOBAL": "/dev/null",
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_AUTHOR_NAME": "operator",
                    "GIT_AUTHOR_EMAIL": "review@example.test",
                    "GIT_COMMITTER_NAME": "operator",
                    "GIT_COMMITTER_EMAIL": "review@example.test",
                },
                stderr=subprocess.PIPE,
            )
            .decode()
            .strip()
        )

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-m", "test: inert local fixture")
        return self.git("rev-parse", "HEAD")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.git("init", "--quiet")
        rule = "toolchain/cli/inputs/reviews/inventory-ci.json"
        self.body = "examples/inventory/bodies/reserve.rt"
        self.lock = "examples/inventory/specs/Contract.antt"
        for name, value in (
            (rule, (REPO / rule).read_bytes()),
            (self.body, b"body"),
            (self.lock, b"clause"),
        ):
            p = self.repo / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(value)
        self.base = self.commit()

    def ticket(self, subject, edits, purpose="application", changed=False):
        request = {
            "version": 1,
            "purpose": purpose,
            "subject": subject,
            "baseline": self.base,
            "expectedTree": self.git("rev-parse", subject + "^{tree}"),
            "changes": edits,
            "inspection": "Reviewed inert test data without executable content",
        }
        self.git("switch", "--detach", self.base)
        p = self.repo / TICKET
        p.parent.mkdir(exist_ok=True)
        p.write_bytes(encode(request))
        if changed:
            (self.repo / self.lock).write_text("different")
        return self.commit(), encode(request)

    def test_external_baseline(self):
        pair = self.ticket(self.base, {}, "initial")
        self.assertEqual(verify(*pair, self.repo)["subject"], self.base)
        with self.assertRaises(Rejected):
            verify(self.base, pair[1], self.repo)

    def test_grant_must_match_itself(self):
        commit, raw = self.ticket(self.base, {}, "initial")
        with self.assertRaises(Rejected):
            verify(commit, raw.replace(b"without", b"with"), self.repo)
        with self.assertRaises(Rejected):
            verify(
                commit,
                raw.replace(b'"version": 1', b'"version": 0, "version": 1'),
                self.repo,
            )

    def test_controller_drift(self):
        with self.assertRaises(Rejected):
            verify(*self.ticket(self.base, {}, "initial", True), self.repo)

    def test_allow_one_exact_blob(self):
        (self.repo / self.body).write_bytes(b"edited")
        subject = self.commit()
        good = self.ticket(subject, {self.body: digest(b"edited")})
        self.assertEqual(set(verify(*good, self.repo)["changes"]), {self.body})
        for edits in ({}, {self.body: digest(b"different")}):
            with self.assertRaises(Rejected):
                verify(*self.ticket(subject, edits), self.repo)

    def test_deny_protected_even_with_matching_hash(self):
        (self.repo / self.lock).write_bytes(b"changed")
        with self.assertRaises(Rejected):
            verify(
                *self.ticket(self.commit(), {self.lock: digest(b"changed")}), self.repo
            )

    def test_deny_delete_and_rename(self):
        p = self.repo / self.body
        p.rename(p.with_name("new.rt"))
        with self.assertRaises(Rejected):
            verify(
                *self.ticket(
                    self.commit(),
                    {
                        self.body: digest(b"body"),
                        "examples/inventory/bodies/new.rt": digest(b"body"),
                    },
                ),
                self.repo,
            )

    def test_deny_link_and_mode(self):
        p = self.repo / self.body
        p.unlink()
        p.symlink_to("../specs/Contract.antt")
        with self.assertRaises(Rejected):
            inventory(self.commit(), self.repo)
        p.unlink()
        p.write_text("body")
        p.chmod(0o755)
        with self.assertRaises(Rejected):
            verify(*self.ticket(self.commit(), {self.body: digest(b"body")}), self.repo)


if __name__ == "__main__":
    unittest.main()
