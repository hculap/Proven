"""Where pinned build inputs come from. GitHub is replaced by small local files."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parent))
from toolchain import artifacts

COMPILER = json.loads((HERE / "compiler.lock.json").read_bytes())
LIBRARY = json.loads((HERE / "library.lock.json").read_bytes())


def run(**change):
    home = {"id": artifacts.REPO_ID, "full_name": artifacts.ADDRESS}
    return {
        "id": COMPILER["run"],
        "head_sha": COMPILER["commit"],
        "head_branch": COMPILER["branch"],
        "head_repository": home,
        "repository": home,
        "event": "push",
        "actor": {"login": "hculap"},
        "path": COMPILER["workflow"],
        "status": "completed",
        "conclusion": "success",
        "run_attempt": COMPILER["attempt"],
        "created_at": "2026-12-19T19:08:27Z",
    } | change


def sha(data):
    return hashlib.sha256(data).hexdigest()


def archive(**files):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as target:
        for name, content in files.items():
            target.writestr(name, content)
    return data.getvalue()


class Identity(unittest.TestCase):
    def info(self, **change):
        with mock.patch.object(artifacts, "api", return_value=run(**change)):
            return artifacts.run_info(COMPILER["run"], COMPILER["commit"], "repeat")

    def test_a_run_from_before_the_move_still_matches_its_lock(self):
        info = self.info()
        self.assertEqual(info, {key: COMPILER[key] for key in info})
        self.assertEqual(info["repository"], "hculap/Proven")

    def test_a_run_after_the_move_has_the_new_name(self):
        info = self.info(created_at="2026-12-22T15:18:22Z")
        self.assertEqual(info["repository"], "proven-api/Proven")

    def test_the_number_and_not_the_name_identifies_the_repository(self):
        for name in (artifacts.REPO, artifacts.ADDRESS):
            foreign = {"id": 1, "full_name": name}
            for side in ("repository", "head_repository"):
                with self.assertRaisesRegex(ValueError, "foreign source"):
                    self.info(**{side: foreign})

    def test_other_checks_of_the_run_still_apply(self):
        for change in (
            {"head_sha": "b" * 40},
            {"event": "pull_request"},
            {"actor": {"login": "someone"}},
            {"path": ".github/workflows/other.yml"},
            {"conclusion": "failure"},
        ):
            with self.subTest(change), self.assertRaises(ValueError):
                self.info(**change)


class Source(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.target = Path(temp.name) / "new"
        self.sent = archive(**{"handoff.tar": b"compiler"})
        self.calls = []

    def pinned(self, **change):
        return {
            "id": COMPILER["product"]["id"],
            "name": "handoff-finish",
            "digest": "sha256:" + sha(self.sent),
            "size_in_bytes": len(self.sent),
        } | change

    def send(self, command, stdout, check):
        self.assertTrue(check)
        self.calls.append(command)
        stdout.write(self.sent)

    def acquire(self, pinned, name="handoff-finish"):
        with mock.patch.object(subprocess, "run", self.send):
            artifacts.acquire(1, name, pinned, self.target)

    def test_the_kept_copy_is_read_without_asking_the_run(self):
        with mock.patch.object(artifacts, "api", side_effect=AssertionError):
            self.acquire(self.pinned())
        self.assertEqual((self.target / "handoff.tar").read_bytes(), b"compiler")
        command = "gh release download build-inputs-1 --repo proven-api/Proven"
        self.assertEqual(
            self.calls,
            [command.split() + ["--pattern", "handoff-finish.zip", "--output", "-"]],
        )

    def test_only_the_pinned_bytes_are_unpacked(self):
        pinned = self.pinned()
        good = self.sent
        for sent, reason in (
            (good[:-1] + b"\1", "wrong archive digest"),
            (good + b"\0", "wrong archive size"),
            (b"", "wrong archive size"),
        ):
            self.sent = sent
            with self.subTest(reason), self.assertRaisesRegex(ValueError, reason):
                self.acquire(pinned)
            self.assertEqual(list(self.target.iterdir()), [])
            self.target.rmdir()

    def test_a_pin_for_something_else_is_refused(self):
        with self.assertRaisesRegex(ValueError, "substitution"):
            self.acquire(self.pinned(name="library-1"))
        self.assertEqual(self.calls, [])

    def test_without_a_kept_copy_the_run_must_list_the_pinned_file(self):
        pinned = self.pinned(id=7)
        listed = {"artifacts": [pinned | {"expired": False}]}
        with mock.patch.object(artifacts, "api", return_value=listed):
            self.acquire(pinned)
            with self.assertRaisesRegex(ValueError, "substitution"):
                self.acquire(pinned | {"size_in_bytes": 1})
        self.assertEqual(
            self.calls,
            [["gh", "api", "repos/proven-api/Proven/actions/artifacts/7/zip"]],
        )

    def test_a_new_pin_is_never_taken_from_the_kept_copy(self):
        with mock.patch.object(subprocess, "run", self.send):
            artifacts.download(self.pinned(), self.target)
        self.assertEqual(self.calls[0][:2], ["gh", "api"])

    def test_the_kept_copies_are_the_ones_the_locks_pin(self):
        pinned = {
            COMPILER["product"]["id"]: COMPILER["product"]["name"],
            LIBRARY["artifact"]["id"]: LIBRARY["artifact"]["name"],
        }
        self.assertEqual(
            artifacts.COPIES, {key: name + ".zip" for key, name in pinned.items()}
        )


class Script(unittest.TestCase):
    """The command that the workflows run, with a small program in place of gh."""

    GH = """#!/bin/sh
echo "$*" >>"$HOME/calls"
case "$1 $2" in
    "api repos/proven-api/Proven/actions/runs/50527820481") cat "$HOME/run.json" ;;
    "release download") cat "$HOME/sent.zip" ;;
    *) exit 1 ;;
esac
"""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.compiler = b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00 compiler"
        handoff = io.BytesIO()
        with tarfile.open(fileobj=handoff, mode="w") as target:
            member = tarfile.TarInfo("./rattle")
            member.size = len(self.compiler)
            target.addfile(member, io.BytesIO(self.compiler))
        sent = archive(**{"handoff.tar": handoff.getvalue()})
        product = {"digest": "sha256:" + sha(sent), "size_in_bytes": len(sent)}
        lock = COMPILER | {
            "product": COMPILER["product"] | product,
            "handoffs": {"finish": sha(handoff.getvalue())},
            "compilerSha256": sha(self.compiler),
        }
        (self.home / "lock.json").write_text(json.dumps(lock))
        (self.home / "run.json").write_text(json.dumps(run()))
        (self.home / "sent.zip").write_bytes(sent)
        (self.home / "gh").write_text(self.GH)
        (self.home / "gh").chmod(0o700)

    def fetch(self):
        path = f"{self.home}:{os.environ['PATH']}"
        return subprocess.run(
            [sys.executable, "-IB", HERE / "artifacts.py", "fetch"]
            + [self.home / "lock.json", self.home / "out"],
            env={"PATH": path, "HOME": str(self.home)},
            capture_output=True,
            text=True,
        )

    def test_fetch_leaves_the_pinned_compiler(self):
        result = self.fetch()
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        self.assertEqual((self.home / "out/rattle").read_bytes(), self.compiler)
        calls = (self.home / "calls").read_text().splitlines()
        self.assertEqual(len(calls), 2)
        self.assertIn("release download build-inputs-1", calls[1])

    def test_fetch_stops_at_other_bytes(self):
        with (self.home / "sent.zip").open("r+b") as file:
            file.write(b"X")
        result = self.fetch()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("wrong archive digest", result.stderr)
        self.assertFalse((self.home / "out/rattle").exists())


if __name__ == "__main__":
    unittest.main()
