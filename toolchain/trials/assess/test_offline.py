"""Controller controls only. Never starts an SDK, application, verifier or model."""

import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))

from toolchain.trials.assess import binding, custody, hosted, stream, ticket
from toolchain.trials.channel import canonical, digest, write_once
from toolchain.trials.judge.records import sha, tree
from toolchain.trials.limits import instruction

TRIAL = "1" * 32
PIN = "a" * 64
RUN = "p-" + "6" * 32


class Intake(unittest.TestCase):
    def test_public_and_guest_workspaces_are_distinct(self):
        project = "inert-project"
        public = "/work/" + project
        inside = "/work/guest/" + project
        path = "/work/operator/issued/" + PIN
        review = "b" * 64
        args = (
            {"project": project, "sourcesSha256": PIN, "reviewSha256": review},
            {"cwd": public},
            {"project": project, "projectPath": inside},
            {
                "application": inside,
                "private": path + "/private",
                "bundle": path + "/bundle",
            },
            {
                "cwd": "/work",
                "argv": [
                    "/sdk/bin/proven-prepare",
                    "issue",
                    "--sdk",
                    "/sdk",
                    "--scope",
                    "/operator/controls/scope",
                    "--app",
                    inside,
                    "--review",
                    "/operator/controls/review",
                    "--review-sha256",
                    review,
                    "--out",
                    path,
                    "--json",
                ],
            },
            {
                "application": inside,
                "authority": path + "/authority.json",
                "writable": [
                    "/work/guest/home",
                    "/work/guest/cache",
                    "/tmp",
                    inside + "/out",
                    path + "/private",
                ],
                "denied": dict.fromkeys(
                    [
                        inside,
                        inside + "/api.toml",
                        path + "/authority.json",
                        "/sdk",
                        "/operator/controls",
                    ],
                    "EROFS",
                ),
            },
            {"cwd": inside},
        )
        binding.workspaces(*args)
        for i, k, v in (
            (1, "cwd", inside),
            (2, "projectPath", public),
            (3, "application", public),
            (4, "argv", [public if arg == inside else arg for arg in args[4]["argv"]]),
            (5, "application", public),
            (5, "authority", "/tmp/authority.json"),
            (5, "writable", [*args[5]["writable"], inside]),
            (5, "denied", {}),
            (6, "cwd", public),
        ):
            altered = list(args)
            altered[i] = {**args[i], k: v}
            with self.assertRaises(ValueError, msg=k):
                binding.workspaces(*altered)

    def test_assignment(self):
        actual = {"trials": {TRIAL: {"task": "AI01", "replay": False}}}
        self.assertEqual(binding.select(actual, TRIAL, "primary")["task"], "AI01")
        for t, r in [
            (TRIAL.upper() + "1", "primary"),
            ("2" * 32, "primary"),
            (TRIAL, "replay"),
            (TRIAL, "unknown"),
        ]:
            with self.assertRaises(ValueError):
                binding.select(actual, t, r)

    def test_refused_measured_config(self):
        doc = {"trials": {TRIAL: {"configSha256": PIN, "replay": True}}}
        with self.assertRaises(ValueError):
            binding.assignment(doc, TRIAL, "replay", {"sdk": {}, "trial": TRIAL})

    def test_empty_or_foreign_stage(self):
        with tempfile.TemporaryDirectory() as work:
            for t in (TRIAL, "", "../", "a" * 31, "f" * 33):
                with self.assertRaises(ValueError):
                    ticket.stage(Path(work) / "new", {"trials": {}}, t)

    def test_paths(self):
        self.assertEqual(
            ticket.blob("project/.agents/skills/SKILL.md"),
            "project/.agents/skills/SKILL.md",
        )
        for value in (
            "/tmp",
            "a/..",
            "../outside",
            "a//b",
            "s/" + "x" * 181,
            "",
            "a\nb",
            "a/./b",
            "a\\b",
        ):
            with self.assertRaises(ValueError, msg=value):
                ticket.blob(value)

    def test_direct_and_single_link(self):
        with tempfile.TemporaryDirectory() as work:
            p = Path(work)
            write_once(p / "folder/source", b"sample")
            write_once(p / "cfg", b"{}")
            for link in (os.link, os.symlink):
                alias = p / "folder/extra"
                link(p / "folder/source", alias)
                with self.assertRaises(ValueError):
                    ticket.snapshot(p / "folder", p / "cfg", {})
                alias.unlink()

    def test_controls_require_actual_host(self):
        with (
            patch.dict(os.environ, {"GITHUB_REPOSITORY": "untrusted"}, clear=True),
            self.assertRaises(ValueError),
        ):
            ticket.current()

    def test_closed_command_sequence(self):
        expected = [
            ["check", "--json"],
            ["openapi", "--check", "--json"],
            ["prove", "--strict", "--json"],
            ["test", "--run-id", RUN, "--json"],
            ["mutate", "--run-id", RUN, "--json"],
            ["report", "--strict", "--run-id", RUN, "--json"],
        ]
        for i, words in enumerate(expected, 1):
            self.assertEqual(binding.expected_command(i, RUN), words)
            packet = {"id": TRIAL, "cwd": "/work/ready-api", "request": {"argv": words}}
            cfg = {
                "project": "ready-api",
                "arm": "A",
                "task": "AI01",
                "start": "supplied",
            }
            self.assertEqual(
                instruction(packet, {"unexecuted.txt": "inert"}, cfg), words[0]
            )

    def test_no_reused_acquisition(self):
        row = {
            "project": "ready-api",
            "arm": "A",
            "task": "AI10",
            "trial": TRIAL,
            "planSha256": PIN,
        }
        cfg = {"sdk": {"sdkLockSha256": PIN}}
        doc = {"judge": {"driverSha256": PIN, "evaluatorSha256": PIN}}
        self.assertRaises(ValueError, binding.request, doc, row, cfg, {}, "same")
        self.assertRaises(
            ValueError,
            binding.request,
            doc,
            row,
            cfg,
            {},
            "same",
            {"workspace": "same"},
            PIN,
        )
        self.assertRaises(
            ValueError,
            binding.request,
            doc,
            row,
            cfg,
            {"elfSha256": PIN},
            "fresh",
            {"workspace": "first", "publication": {"elfSha256": "a" * 60 + "ffff"}},
            PIN,
        )

    def test_job_identity(self):
        host = {"runId": "gh-123-1", "job": "primary"}
        row = {"trial": TRIAL}
        self.assertNotEqual(
            custody.workspace(host, row),
            custody.workspace({**host, "job": "replay"}, row),
        )

    def test_code_pins_and_imports(self):
        with tempfile.TemporaryDirectory() as w:
            root = Path(w) / "staging"
            pins = ticket.pins()
            hosted.stage_tools({"judge": pins}, root)
            self.assertTrue(all(not k.endswith(".pyc") for k in tree(root)))
            for path in [
                "toolchain/trials/general/observe.py",
                "toolchain/trials/judge/run.py",
            ]:
                subprocess.run(
                    [sys.executable, "-IBS", root / path, "--help"],
                    stdout=subprocess.DEVNULL,
                    check=True,
                )
            with self.assertRaises(ValueError):
                hosted.stage_tools(
                    {"judge": {**pins, "driverSha256": PIN}}, Path(w) / "changed"
                )

    def test_static_readers(self):
        for name in ("collect", "hosted", "ticket", "check"):
            subprocess.run(
                [sys.executable, "-IBS", HERE / (name + ".py"), "--help"],
                stdout=subprocess.DEVNULL,
                check=True,
            )
        for script in HERE.glob("*.sh"):
            self.assertTrue(os.access(script, os.X_OK))
            subprocess.run(["bash", "-n", script], check=True)

    def test_process_receipt(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            observed = root / "failure"
            write_once(observed / "stderr", b"denied")
            write_once(observed / "stdout", b"")
            raw = {
                "elapsedNs": 1,
                "startNs": 8,
                "endNs": 9,
                "exit": 3,
                "stderrSha256": sha(observed / "stderr"),
                "stdoutSha256": sha(observed / "stdout"),
            }
            write_once(observed / "process.json", canonical(raw))
            self.assertEqual(binding.trace(root, "failure"), 3)
            (observed / "stderr").write_bytes(b"removed")
            self.assertRaises(ValueError, binding.trace, root, "failure")


class Archive(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def pack(self, entries, extra=None):
        members = {
            **entries,
            "checksums.txt": b"".join(
                digest(v).encode() + b"  " + k.encode() + b"\n"
                for k, v in entries.items()
            ),
        }
        stream_in = io.BytesIO()
        with tarfile.open(fileobj=stream_in, mode="w") as archive:
            for k, v in members.items():
                m = tarfile.TarInfo(k)
                m.size = len(v)
                archive.addfile(m, io.BytesIO(v))
            if extra is not None:
                archive.addfile(extra)
        result = self.root / "sample.tar.zst"
        result.write_bytes(
            subprocess.check_output(["zstd", "-qc"], input=stream_in.getvalue())
        )
        return result

    def test_declared_skip_is_hash_checked(self):
        data = {
            "state/archive-identity.txt": b"test",
            "evidence/raw": b"x",
            "evidence/signed-release/large": b"other",
            "state/guest/app/out/" + RUN + "/bin/app": b"inert",
        }
        z = self.pack(data)
        a = stream.inspect(z, self.root / "full", False)
        b = stream.inspect(z, self.root / "compact", True)
        self.assertEqual(a[:3], b[:3])
        self.assertEqual(a[1], len(data))
        self.assertEqual(a[2] - b[3], len(data["evidence/signed-release/large"]))
        self.assertNotIn("evidence/signed-release/large", tree(self.root / "compact"))

    def test_missing_hash_is_not_ignored(self):
        z = self.pack(
            {"evidence/log": b"denied", "state/archive-identity.txt": b"bad"},
            tarfile.TarInfo("evidence/signed-release/untracked"),
        )
        self.assertRaises(ValueError, stream.inspect, z, self.root / "out", True)

    def test_wrong_entry(self):
        for i, key in enumerate(
            (
                "../bad",
                "state/../bad",
                "evidence/duplicate",
                "/etc/passwd",
                "state/symlink",
            )
        ):
            extra = tarfile.TarInfo(key)
            if i == 4:
                extra.type = tarfile.SYMTYPE
                extra.linkname = "/etc/passwd"
            z = self.pack(
                {"state/archive-identity.txt": b"test", "evidence/duplicate": b"test"},
                extra,
            )
            self.assertRaises(ValueError, stream.inspect, z, self.root / str(i), True)

    def test_failure_archive_script(self):
        stage = self.root / "out/study/evidence"
        write_once(stage / "run-error.log", b"isolated failure fixture")
        write_once(self.root / "out/build/evidence/build.log", b"build fixture")
        subprocess.run(
            [HERE / "archive.sh"],
            cwd=self.root,
            stdout=subprocess.DEVNULL,
            check=True,
            env={
                "PATH": "/usr/bin:/bin",
                "GITHUB_SHA": "f" * 40,
                "GITHUB_JOB": "primary",
                "TRIAL": TRIAL,
            },
        )
        out = self.root / "raw"
        stream.inspect(stage.parent / "assessment.tar.zst", out, True)
        self.assertEqual(
            (out / "evidence/run-error.log").read_bytes(), b"isolated failure fixture"
        )
        self.assertEqual(
            (out / "evidence/rust/build.log").read_bytes(), b"build fixture"
        )


if __name__ == "__main__":
    unittest.main()
