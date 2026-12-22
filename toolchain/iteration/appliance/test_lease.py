"""Pure enrollment tests. All privileged launch, descriptor and mount effects are mocked."""

import ast
import copy
import hashlib
import stat
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

HERE = Path(__file__).absolute().parent
APPLIANCE = HERE if (HERE / "lease.py").is_file() else HERE / "source/toolchain/iteration/appliance"
sys.path.insert(0, str(APPLIANCE))
import lease as l
from inventory import encode

SDK_ROW = "309 257 0:54 / /sdk ro,nosuid,nodev,relatime unbindable - tmpfs tmpfs ro,size=9460756k,nr_inodes=105182,mode=755,uid=1001,gid=1001,inode64"
SEAL_ROW = "331 257 0:56 / /mnt/operator/lease ro,nosuid,nodev,noexec,relatime unbindable - tmpfs tmpfs ro,size=16k,nr_inodes=8"
PIN = "a" * 64
RECORD = {
    "format": l.PROFILE,
    "releaseCredit": False,
    "suite": "endpoint",
    "planSha256": PIN,
    "sdkLockSha256": PIN,
    "cliSha256": "b" * 64,
    "entries": 123,
    "uid": 1001,
    "gid": 1002,
    "sdkMount": SDK_ROW,
    "sdkDevice": 54,
    "sdkInode": 1,
    "mountNamespace": "mnt:[500]",
    "pidNamespace": "pid:[600]",
    "network": "net:[700]",
    "userNamespace": "user:[800]",
    "observerStart": 15320,
    "pythonSha256": "c" * 64,
}
RAW = encode(RECORD) + b"\n"
SHA = hashlib.sha256(RAW).hexdigest()
PLAN = {
    "format": "proven.iteration.v1",
    "releaseCredit": False,
    "signed": False,
    "sealedSdk": {"format": l.PROFILE, "releaseCredit": False},
    "loopbackProbe": {"format": l.h.PROBE, "releaseCredit": False},
}


def outcome(data=RAW, status=0, error=b""):
    return SimpleNamespace(stdout=data, returncode=status, stderr=error)


class Selection(unittest.TestCase):
    def test_explicit_unsigned_flag_and_plan(self):
        l.selected(PLAN, True)
        ordinary = copy.deepcopy(PLAN)
        del ordinary["sealedSdk"]
        l.selected(ordinary, False)
        for plan, flag in ((ordinary, True), (PLAN, False), (PLAN, "1"), (PLAN, 1)):
            self.assertRaises(ValueError, l.selected, plan, flag)
        for field in ("format", "signed", "releaseCredit", "sealedSdk"):
            self.assertRaises(ValueError, l.selected, {**PLAN, field: 0}, True)
        for field in ("sealedSdk", "loopbackProbe"):
            for key, invalid in (
                ("format", "other"),
                ("releaseCredit", True),
                ("releaseCredit", 0),
            ):
                change = copy.deepcopy(PLAN)
                change[field][key] = invalid
                self.assertRaises(ValueError, l.selected, change, True)
        change = copy.deepcopy(PLAN)
        change["sealedSdk"]["approval"] = True
        self.assertRaises(ValueError, l.selected, change, True)

    def test_receipt_requires_success_and_exact_bytes(self):
        self.assertEqual(l.evidence(outcome(), RECORD), RAW)
        for response in (
            outcome(status=1),
            outcome(status=False),
            outcome(error=b"extra"),
            outcome(RAW + b"\n"),
            outcome(b""),
            outcome(RAW + RAW),
            outcome(b"x" * 4097),
        ):
            self.assertRaises(ValueError, l.evidence, response, RECORD)
        for key in RECORD:
            changed = encode({**RECORD, key: None}) + b"\n"
            self.assertRaises(ValueError, l.evidence, outcome(changed), RECORD)

    def test_seal_mount_substitution(self):
        expected = SEAL_ROW.replace("/mnt/operator", "/operator")
        self.assertEqual(l.sealed_row(SEAL_ROW, 331), expected)
        self.assertRaises(ValueError, l.sealed_row, SEAL_ROW, 332)
        for original, replacement in (
            ("ro,", "rw,"),
            ("nodev", "dev"),
            ("nosuid", "suid"),
            ("noexec", "exec"),
            ("unbindable", "shared:3"),
            ("tmpfs tmpfs", "proc proc"),
            ("tmpfs ro", "tmpfs rw"),
            (" / /mnt", " /sub /mnt"),
            ("/lease", "/other"),
        ):
            self.assertRaises(
                ValueError, l.sealed_row, SEAL_ROW.replace(original, replacement), 331
            )
        for row in (
            SEAL_ROW,
            "17 2 0:56 / /alias ro - tmpfs tmpfs ro",
            "17 2 0:57 / /mnt/operator/lease/child ro - tmpfs tmpfs ro",
        ):
            self.assertRaises(ValueError, l.sealed_row, SEAL_ROW + "\n" + row, 331)

    def test_absolute_direct_cli_identity(self):
        path = Mock()
        path.resolve.return_value = path
        metadata = {"st_nlink": 1, "st_mode": stat.S_IFREG | 0o555, "st_uid": 1001, "st_gid": 1002}
        path.lstat.return_value = SimpleNamespace(**metadata)
        with (
            patch.object(l, "mount_id", return_value=309) as mount,
            patch.object(l.h, "sha", return_value=PIN),
        ):
            args = path, 1001, 1002, 0o555, PIN, 309
            l.check_launch_file(*args)
            self.assertRaises(ValueError, l.check_launch_file, *args[:4], "b" * 64, 309)
            for k, v in (
                ("st_nlink", 2),
                ("st_uid", 0),
                ("st_gid", 0),
                ("st_mode", stat.S_IFLNK | 0o555),
                ("st_mode", stat.S_IFREG | 0o755),
            ):
                path.lstat.return_value = SimpleNamespace(**{**metadata, k: v})
                self.assertRaises(ValueError, l.check_launch_file, *args)
            path.lstat.return_value = SimpleNamespace(**metadata)
            mount.return_value = 999
            self.assertRaises(ValueError, l.check_launch_file, *args)
            mount.return_value = 309
            path.resolve.return_value = Mock()
            self.assertRaises(ValueError, l.check_launch_file, *args)


class Enrollment(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.system = stack.enter_context(patch.object(l, "os"))
        self.system.path.lexists.return_value = False
        self.spawn = stack.enter_context(patch.object(l, "subprocess"))
        self.spawn.run.return_value = outcome()
        self.live = stack.enter_context(patch.object(l, "live", return_value=RECORD))
        self.directory = stack.enter_context(patch.object(l, "DIRECTORY", MagicMock()))
        self.directory.__str__.return_value = "/mnt/operator/lease"
        self.record = stack.enter_context(patch.object(l, "RECORD", MagicMock()))
        self.snapshot = stack.enter_context(
            patch.object(l, "snapshot", return_value=(SEAL_ROW, SHA))
        )
        self.events = stack.enter_context(patch.object(l.h, "write"))
        self.clock = stack.enter_context(
            patch.object(l.h, "timestamp", side_effect=[100, 200, 300])
        )
        self.args = 1001, 1002, "endpoint", PIN, 111

    def test_restored_initial_scan_only(self):
        l.enroll(*self.args, restored=True)
        child = self.spawn.run.call_args_list[0]
        self.assertEqual(child.args[0][-2:], l.COLD)
        self.assertEqual(child.kwargs["timeout"], 600)
        self.assertTrue(child.kwargs["check"])

    def test_fixed_child_and_seal(self):
        l.enroll(*self.args)
        self.assertEqual(self.spawn.run.call_count, 4)
        cold, mount, seal, unbind = self.spawn.run.call_args_list
        self.assertEqual(
            cold.args[0],
            [
                "/usr/sbin/chroot",
                "/mnt",
                "/operator/appliance/setpriv",
                "--no-new-privs",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--bounding-set=-all",
                "--reuid=1001",
                "--regid=1002",
                "--groups=1002",
                "/sdk/bin/proven",
                "--operator-measure-sealed-sdk",
            ],
        )
        self.assertEqual(
            cold.kwargs,
            {
                "env": {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin"},
                "stdin": self.spawn.DEVNULL,
                "capture_output": True,
                "timeout": 90,
                "check": True,
                "close_fds": True,
            },
        )
        self.assertIn("tmpfs", mount.args[0])
        self.assertIn("remount,ro,nosuid,nodev,noexec", seal.args[0])
        self.assertIn("--make-unbindable", unbind.args[0])
        for command in (mount, seal, unbind):
            self.assertEqual(command.args[0][-1], "/mnt/operator/lease")
        self.record.open.assert_called_once_with("xb")
        self.record.open.return_value.__enter__.return_value.write.assert_called_once_with(RAW)
        self.directory.chmod.assert_called_once_with(0o555)
        self.assertEqual(self.system.fchmod.call_args.args[1], 0o444)
        self.assertEqual(self.live.call_count, 3)
        self.assertEqual(self.events.call_args.args[0]["measurement"], RECORD)
        self.assertEqual(self.events.call_args.args[0]["cold"]["stdoutSha256"], SHA)
        self.assertIs(self.events.call_args.args[0]["releaseCredit"], False)

    def test_no_reenrollment(self):
        self.system.path.lexists.return_value = True
        self.assertRaises(ValueError, l.enroll, *self.args)
        self.spawn.run.assert_not_called()
        self.events.assert_not_called()

    def test_no_receipt_on_failure(self):
        self.spawn.run.return_value = outcome(status=1)
        self.assertRaises(ValueError, l.enroll, *self.args)
        self.directory.mkdir.assert_not_called()
        self.events.assert_not_called()

    def test_preexisting_receipt_cannot_substitute_after_failed_child(self):
        self.spawn.run.side_effect = TimeoutError()
        self.assertRaises(TimeoutError, l.enroll, *self.args)
        self.snapshot.assert_not_called()
        self.directory.mkdir.assert_not_called()
        self.events.assert_not_called()

    def test_changed_observer_is_fatal(self):
        self.live.side_effect = [RECORD, {**RECORD, "observerStart": 15321}]
        self.assertRaises(ValueError, l.enroll, *self.args)
        self.directory.mkdir.assert_not_called()
        self.events.assert_not_called()

    def test_changed_seal_is_fatal(self):
        self.snapshot.return_value = SEAL_ROW, "0" * 64
        self.assertRaises(ValueError, l.enroll, *self.args)
        self.events.assert_not_called()

    def test_missing_seal_does_not_fall_back(self):
        self.snapshot.side_effect = OSError()
        self.assertRaises(OSError, l.enroll, *self.args)
        self.events.assert_not_called()


class StaticOrder(unittest.TestCase):
    def test_guard_then_cold_before_peer(self):
        raw = (APPLIANCE / "handoff.py").read_text()
        ast.parse(raw)
        pts = [
            raw.index(word)
            for word in (
                "lease.prepare_proc()",
                'str(PROFILE / "guard.py")',
                'receive(peer, b"G"',
                "lease.enroll(",
                "parent, gate = pair()",
                "child = os.fork()",
            )
        ]
        self.assertEqual(pts, sorted(pts))
        self.assertIn('plan["signed"] is False and plan["releaseCredit"] is False', raw)
        entry = (APPLIANCE / "enter.py").read_text()
        self.assertLess(entry.index("    seal()"), entry.index("        handoff.launch("))
        self.assertIn('tail == ("loopback-probe", "sealed-sdk-v1")', entry)


if __name__ == "__main__":
    unittest.main(verbosity=2)
