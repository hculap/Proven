"""Offline tests of failure reporting only. No submitted files or CLI launches."""

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parent))
import capture
import run


class Incident(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.base = Path(area.name).resolve(strict=True)
        self.root = self.base / "case"
        self.records = self.root / "observations"
        self.dest = self.base / "incident"
        self.timeout = Path("cli/commands/prove.timeout.json")
        self.stderr = self.timeout / "stderr"
        self.secret = self.base / "excluded"
        capture.put(self.secret, b"outside the capture")

    def rejected(self):
        # A caller handling an exception must be able to preserve its original cause.
        with self.assertRaisesRegex(RuntimeError, "initial rejection"):
            try:
                raise RuntimeError("initial rejection")
            except RuntimeError as err:
                run.incident(self.root, self.dest, str(err), crash=True)
                raise
        self.assertEqual((self.dest / "reason.log").read_text(), "initial rejection")
        self.assertTrue((self.dest / "archive-refused.log").read_bytes().strip())
        self.assertFalse(any(self.dest.glob("observer-crash*")))
        self.assertFalse(any(self.dest.rglob("result.json")))
        self.assertFalse(any(self.dest.rglob("*.zst")))
        with self.assertRaises(ValueError):
            capture.snapshot(self.root)
        for path in self.dest.rglob("*"):
            self.assertFalse(path.is_symlink())
            if path.is_file():
                self.assertNotIn(b"outside the capture", path.read_bytes())

    def test_leftover_private_link_preserves_timeout_diagnostics_but_blocks_archive(self):
        slot = self.root / "slot"
        link = slot / "private/p-00000000000000000000000000000000/module/bazel-testlogs"
        link.parent.mkdir(parents=True)
        link.symlink_to(self.base)
        paths = [
            "failures/json-timeout.log",
            "cli/timeout-calibration.json",
            "policy/captures/timeout/capture.json",
            *(str(self.timeout / name) for name in ("stdout", "stderr", "launch.trace", "observed.json")),
        ]
        for path in paths:
            capture.put(self.records / path, b"raw\0" + path.encode())
        with self.assertRaisesRegex(ValueError, "unexpected link"):
            run.preserve_links(slot, "json-timeout", self.records / "failures")
        self.rejected()
        self.assertTrue(link.is_symlink())
        for path in paths:
            self.assertEqual((self.dest / path).read_bytes(), (self.records / path).read_bytes())

    def test_indirect_command_is_never_copied(self):
        out = self.records / self.stderr
        out.parent.mkdir(parents=True)
        out.symlink_to(self.secret)
        capture.put(self.records / "cli/timeout-calibration.json", b"timing")
        self.rejected()
        self.assertTrue(out.is_symlink())
        self.assertFalse((self.dest / self.stderr).exists())
        self.assertEqual((self.dest / "cli/timeout-calibration.json").read_bytes(), b"timing")

    def test_shared_stream_is_never_copied(self):
        out = self.records / self.stderr
        out.parent.mkdir(parents=True)
        os.link(self.secret, out)
        self.rejected()
        self.assertFalse((self.dest / self.stderr).exists())

    def test_indirect_command_dir_is_never_copied(self):
        out = self.records / self.timeout
        out.parent.mkdir(parents=True)
        capture.put(self.base / "other/stderr", self.secret.read_bytes())
        out.symlink_to(self.base / "other")
        self.rejected()
        self.assertTrue(out.is_symlink())
        self.assertFalse((self.dest / self.stderr).exists())

    def test_unattributed_link_to_expected_escape_target_remains_rejected(self):
        # Crash collection cannot assert that a slot came from the deliberate escape pilot.
        link = self.root / "slot/project/out/failing/report.md"
        link.parent.mkdir(parents=True)
        intended = self.root / "slot/project/api.toml"
        capture.put(intended, b"inert")
        link.symlink_to(intended)
        self.rejected()
        self.assertTrue(link.is_symlink())

    def test_collection_only_returns_failure_and_issues_nothing(self):
        project = "inventory"
        ident = "p-" + "0" * 32
        location = Path(project) / ident
        records = self.base / "qualify" / location
        link = records / "slot/private/module/bazel-testlogs"
        link.parent.mkdir(parents=True)
        link.symlink_to(self.base / "missing")
        capture.put(records / "observations" / self.stderr, b"command failed")
        evidence = self.base / "evidence/cli"
        evidence.mkdir(parents=True)
        dest = evidence / "acceptance-incident" / location
        with (
            patch.object(run, "WORK", self.base),
            patch.object(Path, "cwd", return_value=self.base),
            patch.object(sys, "argv", ["run.py", project, ident, "--collect-failure"]),
            patch.object(os, "statvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)),
            patch.object(os, "geteuid", return_value=1000),
            patch.object(os, "umask"),
            patch.object(run, "Operator", side_effect=AssertionError("unexpected execution")),
        ):
            self.assertEqual(run.main(), 5)
        self.assertEqual((dest / self.stderr).read_bytes(), b"command failed")
        self.assertTrue((dest / "archive-refused.log").is_file())
        self.assertTrue(link.is_symlink())
        self.assertFalse(any(self.base.rglob("result.json")))

    def test_regular_incident_keeps_entire_inventory(self):
        capture.put(self.records / self.stderr, b"unexpected exit")
        capture.put(self.root / "slot/source", b"inert")
        prior = capture.snapshot(self.root)
        run.incident(self.root, self.dest, "interrupted", crash=True)
        self.assertEqual(capture.read(self.dest / "observer-crash.tar.zst.files.json"), prior)
        self.assertEqual(prior, capture.snapshot(self.root))
        self.assertFalse((self.dest / "archive-refused.log").exists())
        with self.assertRaises(FileExistsError):
            run.incident(self.root, self.dest, "second", crash=True)


if __name__ == "__main__":
    unittest.main()
