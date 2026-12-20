"""Model-free sandbox and assignment checks. All data is inert."""

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from isolation import Session, config, direct


class Isolation(unittest.TestCase):
    def setUp(self):
        session = tempfile.TemporaryDirectory()
        self.addCleanup(session.cleanup)
        self.root = Path(session.name)
        self.work = self.root / "work"
        self.public = self.root / "public"
        self.private = self.root / "controller"
        for directory in (
            self.work,
            self.private,
            self.public / "docs",
            self.public / "bin",
        ):
            directory.mkdir(mode=0o700, parents=True)
        self.other = self.root / "vault"
        self.other.mkdir(mode=0o700)
        (self.other / "sentinel").write_text("should remain private")

    def test_equal_rights(self):
        a, b = [tomllib.loads(config("high", value)) for value in (False, True)]
        c = b.pop("mcp_servers")
        self.assertEqual({"proven"}, set(c))
        self.assertTrue(c["proven"]["required"])
        self.assertEqual(a, b)
        self.assertEqual("never", a["approval_policy"])
        rights = a["permissions"]["study"]
        self.assertFalse(rights["network"]["enabled"])
        self.assertEqual("deny", rights["filesystem"]["/operator"])
        self.assertEqual("read", rights["filesystem"]["/sdk"])
        self.assertFalse(a["features"]["apps"])
        self.assertFalse(a["features"]["hooks"])

    def test_reuse(self):
        (self.private / "old").touch()
        with self.assertRaisesRegex(ValueError, "new, private"):
            Session("/usr/bin/true", self.work, self.public, self.private, "medium")

    def test_overlap(self):
        with self.assertRaisesRegex(ValueError, "overlapping"):
            Session(
                "/usr/bin/true", self.work, self.public, self.public / "docs", "medium"
            )

    def test_permissions(self):
        self.private.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "new, private"):
            Session("/usr/bin/true", self.work, self.public, self.private, "medium")

    def test_no_link_roots(self):
        link = self.root / "map"
        link.symlink_to(self.work)
        with self.assertRaisesRegex(ValueError, "direct"):
            direct(link)

    def test_client_requires_qualification(self):
        with self.assertRaisesRegex(RuntimeError, "sandbox not probed"):
            s = Session("/usr/bin/true", self.work, self.public, self.private, "medium")
            s._client(self.other / "sentinel")

    def test_bad_setting(self):
        with self.assertRaisesRegex(ValueError, "reasoning"):
            config("bad")

    @unittest.skipUnless(
        os.environ.get("PROVEN_STUDY_CODEX"), "requires operator's Codex client"
    )
    def test_actual_client(self):
        s = Session(
            os.environ["PROVEN_STUDY_CODEX"],
            self.work,
            self.public,
            self.private,
            "high",
        )
        self.assertEqual("pass", s.probe()["isolation"])
        self.assertIn("hostSha256", s.verified)
        subprocess.run(
            s._client()
            + [
                "sandbox",
                "-P",
                "study",
                "--",
                "/usr/bin/test",
                "-x",
                "/client/codex-code-mode-host",
            ],
            env={},
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
            check=True,
        )
        agent = "Endpoint delivery practice sentinel q41."
        (self.work / "AGENTS.md").write_text(agent)
        skill = "proven-harness-example"

        def inspect(expected):
            p = subprocess.run(
                s._client() + ["debug", "prompt-input", "Identify local materials"],
                check=True,
                stdin=subprocess.DEVNULL,
                env={},
                timeout=45,
                capture_output=True,
            )
            data = json.loads(p.stdout)
            self.assertIsInstance(data, list)
            self.assertIn(agent.encode(), p.stdout)
            self.assertEqual(expected, skill.encode() in p.stdout)
            self.assertNotIn((self.other / "sentinel").read_bytes(), p.stdout)
            self.assertNotIn(str(Path.cwd()).encode(), p.stdout)

        inspect(False)
        src = self.work / ".agents/skills" / skill
        src.mkdir(parents=True)
        (src / "SKILL.md").write_text(
            "---\nname: "
            + skill
            + "\ndescription: Check discovery in this disposable fixture.\n---\nProbe\n"
        )
        inspect(True)


if __name__ == "__main__":
    unittest.main()
