"""Pure test vectors and simulated transitions only. No mounts, fork, procfs or IPC."""

import ast
import contextlib
import os
import socket
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

D = Path(__file__).absolute().parent
sys.path[:0] = [str(D), str(D.parent / "appliance")]
import handoff as h
import handoff_observer as o

UID, GID = 1001, 1002
PLAN = "a" * 64
BASE = {"mount": "mnt:[50]", "network": "net:[60]", "pidNamespace": "pid:[20]", "start": 10}
OBSERVER = {**BASE, "ids": [1], "parent": 0, "stdin": "socket:[700]"}
PEER = {**BASE, "ids": [3], "parent": 0, "stdin": "socket:[701]", "network": "net:[61]"}
JAVA = {**PEER, "ids": [9], "parent": 1, "start": 19, "stdin": None}
IDLE = {1: {0: OBSERVER["stdin"]}, 3: {0: PEER["stdin"]}}
ACTIVE = {**IDLE, 9: {20: "socket:[800]"}}
LISTEN = {"address": "[::1]:4321", "family": "tcp6", "inode": 800}
QUERY = {"server_pid": 9, "address": LISTEN["address"], "java_sha256": o.JDK}


def outer_view():
    return [
        {**BASE, "ids": [1], "parent": 0, "stdin": None, "pidNamespace": "pid:[19]"},
        {**OBSERVER, "ids": [6, 1], "parent": 1},
        {**PEER, "ids": [8, 3], "parent": 1},
    ]


def record(pid=3, uid=UID, gid=GID):
    return socket.SOL_SOCKET, socket.SCM_CREDENTIALS, h.CREDENTIAL.pack(pid, uid, gid)


class Intake(unittest.TestCase):
    def test_explicit_unsigned_roster(self):
        files = {f: PLAN for f in ("run.py", "peer.py", "handoff_observer.py")}
        config = {"tools": files, "format": h.PROBE, "releaseCredit": False}
        h.profile_match(config, files)
        for actual in [
            None,
            {},
            {**config, "releaseCredit": 0},
            {**config, "releaseCredit": True},
            {**config, "extra": True},
            {**config, "format": "ordinary"},
            {**config, "tools": {**files, "peer.py": "b" * 64}},
        ]:
            self.assertRaises(ValueError, h.profile_match, actual, files)
        self.assertRaises(ValueError, h.profile_match, config, {**files, "other": PLAN})

    def test_native_requires_explicit_unsigned_enrollment_without_python_peer(self):
        item = {"format": "proven.rust-peer.v1", "releaseCredit": False, "project": "Example_1"}
        plan = {
            "signed": False,
            "releaseCredit": False,
            "rustPeer": item,
            "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
        }
        self.assertIsNone(h.native_profile({}))
        self.assertEqual(h.native_profile(plan), item)
        for key in ["signed", "releaseCredit", "rustPeer", "sealedSdk"]:
            for value in [True, 0, {}, None]:
                self.assertRaises(ValueError, h.native_profile, {**plan, key: value})
        for key, value in [
            ("project", True), ("project", "x/y"), ("project", "runtime"),
            ("project", "a" * 256), ("project", "--foo"), ("format", "other"),
            ("releaseCredit", 0), ("releaseCredit", True), ("argv", []),
        ]:
            self.assertRaises(
                ValueError, h.native_profile, {**plan, "rustPeer": {**item, key: value}}
            )
        files = {f: PLAN for f in ("run.py", "handoff_observer.py")}
        config = {"tools": files, "format": h.PROBE, "releaseCredit": False}
        h.profile_match(config, files, True)
        self.assertRaises(ValueError, h.profile_match, config, files)
        other = {**files, "peer.py": PLAN}
        self.assertRaises(ValueError, h.profile_match, {**config, "tools": other}, other, True)

    def test_explicit_native_launch_before_exec(self):
        path = D.parent / "appliance"
        tree = ast.parse((path / "handoff.py").read_bytes())
        functions = {f.name: f for f in tree.body if isinstance(f, ast.FunctionDef)}
        self.assertEqual(h.NATIVE, ("/sdk/bin/proven", "--operator-bazel-peer"))
        ready = ast.unparse(functions["ready"])
        sequence = [
            'profile(Path(', "gate.sendall(", "receive(stream,", "native_argv(",
            "stream.detach()", "descriptors(3)", "os.execve(argv[0], argv, ENV)",
        ]
        self.assertEqual([ready.index(s) for s in sequence], sorted(ready.index(s) for s in sequence))
        gate = ast.unparse(functions["native_argv"])
        for word in [
            "identity(uid, gid)", "selected(plan, True)", "task(1, uid, gid)",
            "check_launch_file(", "custody(root)", "mount_id(mark) == mount_id(record)",
            "record.read_bytes() == encode(expected)", "return list(NATIVE)",
        ]:
            self.assertIn(word, gate)
        entry = (path / "enter.py").read_text()
        self.assertIn('native = tail == ("loopback-probe", "sealed-sdk-v1", "rust-peer-v1")', entry)
        self.assertIn("leased=leased, native=native", entry)
        self.assertIn('("rustPeer" in reviewed) is native', (path / "handoff.py").read_text())

    def test_kernel_authentication(self):
        self.assertEqual(h.credentials(b"R", [record()], 0, b"R", UID, GID), 3)
        for payload, attrs, flags in [
            (b"B", [record()], 0),
            (b"RR", [record()], 0),
            (b"", [], 0),
            (b"R", [record(), record()], 0),
            (b"R", [record(0)], 0),
            (b"R", [record(uid=0)], 0),
            (b"R", [record(gid=0)], 0),
            (b"R", [record()], socket.MSG_CTRUNC),
            (b"R", [record()], socket.MSG_TRUNC),
            (b"R", [(socket.SOL_SOCKET, socket.SCM_RIGHTS, b"x" * 12)], 0),
            (b"R", [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b"x")], 0),
        ]:
            self.assertRaises(ValueError, h.credentials, payload, attrs, flags, b"R", UID, GID)

    def test_distinct_namespaces_and_inner_init(self):
        h.topology(*outer_view())
        for index, mods in [
            (0, {"parent": 1}),
            (1, {"ids": [6, 2]}),
            (1, {"network": "net:[61]"}),
            (2, {"ids": [8]}),
            (2, {"ids": [6, 3]}),
            (2, {"ids": [8, 1]}),
            (2, {"mount": "mnt:[99]"}),
            (2, {"pidNamespace": "pid:[21]"}),
            (2, {"stdin": OBSERVER["stdin"]}),
            (2, {"parent": 6}),
        ]:
            facts = outer_view()
            facts[index].update(mods)
            self.assertRaises(ValueError, h.topology, *facts)

    def test_descriptor_map_without_os_calls(self):
        fake = Mock()
        fake.O_WRONLY = os.O_WRONLY
        fake.open.return_value = 10
        with patch.object(h, "os", fake), patch.object(h, "descriptors") as close:
            h.bootstrap(["chroot", "guard"], Mock(fileno=lambda: 3))
            self.assertEqual(fake.dup2.call_args_list, [call(3, 0, inheritable=True)])
            close.assert_called_once_with(3)
            fake.reset_mock()
            close.reset_mock()
            h.bootstrap(["chroot", "prelude"], Mock(fileno=lambda: 4), Mock(fileno=lambda: 5))
            self.assertEqual(
                fake.dup2.call_args_list,
                [
                    call(4, 0, inheritable=True),
                    call(5, 3, inheritable=True),
                    call(10, 1, inheritable=True),
                ],
            )
            close.assert_called_once_with(4)
            self.assertEqual(
                fake.execve.call_args.args[2], {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin"}
            )

    def test_static_privileged_call_order(self):
        tree = ast.parse((D.parent / "appliance/handoff.py").read_bytes())
        functions = {f.name: f for f in tree.body if isinstance(f, ast.FunctionDef)}

        def selected(name, wanted):
            calls = sorted(
                (n for n in ast.walk(functions[name]) if isinstance(n, ast.Call)),
                key=lambda n: (n.lineno, n.col_offset),
            )
            return [ast.unparse(c.func) for c in calls if ast.unparse(c.func) in wanted]

        self.assertEqual(
            selected(
                "launch",
                {
                    "exclusive",
                    "custody",
                    "profile",
                    "os.unshare",
                    "os.fork",
                    "subprocess.run",
                    "bootstrap",
                    "receive",
                    "os.execve",
                },
            ),
            [
                "exclusive",
                "custody",
                "profile",
                "os.unshare",
                "os.fork",
                "subprocess.run",
                "bootstrap",
                "receive",
                "os.fork",
                "os.unshare",
                "subprocess.run",
                "bootstrap",
                "os.execve",
            ],
        )
        self.assertEqual(
            selected(
                "ready",
                {
                    "identity",
                    "custody",
                    "profile",
                    "gate.sendall",
                    "receive",
                    "stream.detach",
                    "descriptors",
                    "os.execve",
                },
            ),
            [
                "identity",
                "custody",
                "profile",
                "gate.sendall",
                "receive",
                "stream.detach",
                "descriptors",
                "os.execve",
            ],
        )
        for name in set(functions) - {"launch"}:
            self.assertFalse(selected(name, {"os.unshare", "os.fork", "subprocess.run"}))


class NativeLaunch(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        item = {"format": "proven.rust-peer.v1", "releaseCredit": False, "project": "Example_1"}
        self.plan = {
            "signed": False,
            "releaseCredit": False,
            "rustPeer": item,
            "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
            "cliSha256": "b" * 64,
            "sdkLockSha256": "c" * 64,
        }
        self.reviewed = {"rustPeer": item, "pythonSha256": "d" * 64}
        self.args = (UID, GID, "domain", PLAN, self.reviewed)
        self.command = MagicMock()
        self.command.read_bytes.return_value = (
            f"{h.PY}\x00-IBS\x00/operator/tools/run.py\x00domain\x00{PLAN}\x00".encode()
        )
        self.root = MagicMock()
        self.root.stat.return_value = SimpleNamespace(st_dev=54, st_ino=5)
        self.root.__truediv__.side_effect = lambda name: Path("/sdk", name)
        self.dir = MagicMock()
        self.record = self.dir.__truediv__.return_value
        self.dir.iterdir.return_value = [self.record]
        self.dir.lstat.return_value = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o40555)
        self.record.lstat.return_value = SimpleNamespace(
            st_uid=0, st_gid=0, st_mode=0o100444, st_nlink=1, st_size=11
        )
        self.record.read_bytes.return_value = b"enrollment\n"
        self.check_launch_file = Mock()
        self.encode = Mock(return_value=b"enrollment")
        self.inventory = {
            "cliSha256": self.plan["cliSha256"],
            "sdkLockSha256": self.plan["sdkLockSha256"],
            "members": 23,
        }
        self.guard = Mock()
        self.guard.custody.return_value = {"mount": "sdk mount"}
        self.guard.mount_id.return_value = 81
        self.fake = Mock()
        self.fake.ST_RDONLY = os.ST_RDONLY
        self.fake.statvfs.return_value.f_flag = os.ST_RDONLY
        self.fake.getpid.return_value = self.fake.getsid.return_value = 3
        self.fake.getppid.return_value = 0
        self.fake.path.samefile.return_value = True
        self.fake.readlink.return_value = "user:[80]"
        paths = {"/sdk": self.root, "/proc/1/cmdline": self.command, "/operator/lease": self.dir}
        stack.enter_context(patch.object(h, "PROFILE", MagicMock()))
        stack.enter_context(patch.object(h, "Path", lambda path: paths.get(path, path)))
        stack.enter_context(patch.object(h, "profile", return_value=self.reviewed))
        stack.enter_context(patch.object(h, "network", return_value=PEER["network"]))
        stack.enter_context(patch.object(h, "task", return_value=OBSERVER))
        stack.enter_context(patch.object(h, "os", self.fake))
        stack.enter_context(patch.dict(sys.modules, {
            "guard": self.guard,
            "lease": SimpleNamespace(selected=Mock(), check_launch_file=self.check_launch_file),
            "inventory": SimpleNamespace(
                direct=lambda path: path,
                encode=self.encode,
                decode=lambda _: {"inventory": self.inventory},
                pinned=lambda *_: self.plan,
            ),
        }))

    def test_only_the_two_reviewed_file_pins_and_fixed_argv(self):
        self.assertEqual(h.native_argv(*self.args), list(h.NATIVE))
        self.assertEqual(self.check_launch_file.call_args_list, [
            call(Path("/sdk/bin/proven"), UID, GID, 0o555, "b" * 64, 81),
            call(Path("/sdk/sdk.lock.json"), UID, GID, 0o444, "c" * 64, 81),
        ])
        self.guard.identity.assert_called_once_with(UID, GID)
        expected = self.encode.call_args.args[0]
        self.assertEqual(expected["observerStart"], OBSERVER["start"])
        self.assertEqual(expected["network"], OBSERVER["network"])
        self.assertEqual(expected["planSha256"], PLAN)
        self.assertEqual(expected["entries"], 21)
        self.assertEqual(expected["sdkInode"], 5)
        self.assertEqual(expected["pythonSha256"], self.reviewed["pythonSha256"])

    def test_missing_or_changed_measurement_fails(self):
        for changed in [b"", b"enrollment", b"enrollment\nX", b"other\n"]:
            self.record.read_bytes.return_value = changed
            self.assertRaises(ValueError, h.native_argv, *self.args)
        self.record.read_bytes.return_value = b"enrollment\n"
        self.guard.mount_id.side_effect = [81, 82, 83]
        self.assertRaises(ValueError, h.native_argv, *self.args)
        self.guard.mount_id.side_effect = None
        self.fake.statvfs.return_value.f_flag = 0
        self.assertRaises(ValueError, h.native_argv, *self.args)

    def test_reject_substituted_observer_cli_lock_or_owner(self):
        for key in ["cliSha256", "sdkLockSha256"]:
            with patch.dict(self.inventory, {key: "e" * 64}):
                self.assertRaises(ValueError, h.native_argv, *self.args)
        self.guard.identity.side_effect = ValueError()
        self.assertRaises(ValueError, h.native_argv, *self.args)
        self.guard.identity.side_effect = None
        self.command.read_bytes.return_value = b"other\x00"
        self.assertRaises(ValueError, h.native_argv, *self.args)


class Listening(unittest.TestCase):
    def test_jvm_descriptor_churn_restarts_the_entire_snapshot(self):
        lost = FileNotFoundError("fd closed between list and readlink")
        with patch.object(o, "descriptor_sockets", side_effect=[lost, ACTIVE[9]]) as collect:
            self.assertTrue(o.action_listener(9, lambda _: JAVA, JAVA, LISTEN))
            self.assertEqual(collect.call_args_list, [call(9), call(9)])
        with patch.object(o, "descriptor_sockets", side_effect=[lost, {}]):
            self.assertFalse(o.action_listener(9, lambda _: JAVA, JAVA, LISTEN))
        with patch.object(o, "descriptor_sockets", side_effect=lost) as collect:
            self.assertRaises(FileNotFoundError, o.action_listener, 9, lambda _: JAVA, JAVA, LISTEN)
            self.assertEqual(collect.call_count, 8)
        with patch.object(o, "descriptor_sockets", side_effect=PermissionError) as collect:
            self.assertRaises(PermissionError, o.action_listener, 9, lambda _: JAVA, JAVA, LISTEN)
            self.assertEqual(collect.call_count, 1)

    def test_jvm_replacement_during_descriptor_scan_is_terminal(self):
        other = {**JAVA, "start": JAVA["start"] + 1}
        for side in ([FileNotFoundError(), ACTIVE[9]], [ACTIVE[9]]):
            with patch.object(o, "descriptor_sockets", side_effect=side):
                task = Mock(side_effect=[JAVA, other])
                self.assertRaises(ValueError, o.action_listener, 9, task, JAVA, LISTEN)

    def test_proc_records(self):
        for family, ip, text in o.FAMILIES:

            def parse(
                address, uid=UID, state="0A", inode=800, port="10E1", table=(family, ip, text)
            ):
                data = f"sl local_address inode\n0: {address}:{port} 0:0000 {state} 0 0 0 {uid} 0 {inode}\n"
                return list(o.table(data, *table, UID))

            self.assertEqual(
                parse(ip), [{"family": family, "address": text + ":4321", "inode": 800}]
            )
            self.assertEqual(parse(ip, state="06", inode=0), [])
            for address in ["0" * len(ip), "01000000", "0000000000000000FFFF00000100007F"]:
                self.assertRaises(ValueError, parse, address)
            self.assertRaises(ValueError, parse, ip, uid=0)
            self.assertRaises(ValueError, parse, ip, inode=0)
            self.assertRaises(ValueError, parse, ip, port="0000")
            self.assertRaises(ValueError, parse, ip, state="?")
            with self.assertRaises(ValueError):
                list(o.table("partial", family, ip, text, UID))

    def test_exclusive_ownership(self):
        def check(build, holders=ACTIVE, app=None, address=LISTEN["address"]):
            return o.bindings(app or [], build, holders, OBSERVER, PEER, 9, address)

        self.assertEqual(check([LISTEN]), LISTEN)
        self.assertIsNone(o.bindings([], [], IDLE, OBSERVER, PEER, None, None))
        for rows in [[], [LISTEN, LISTEN]]:
            self.assertRaises(ValueError, check, rows)
        self.assertRaises(ValueError, check, [LISTEN], app=[LISTEN])
        self.assertRaises(ValueError, check, [LISTEN], address="[::1]:2222")
        for holders in [
            IDLE,
            {**ACTIVE, 10: {6: "socket:[800]"}},
            {**ACTIVE, 10: {0: OBSERVER["stdin"]}},
            {**ACTIVE, 1: {0: PEER["stdin"]}},
            {**ACTIVE, 3: {}},
        ]:
            self.assertRaises(ValueError, check, [LISTEN], holders)

    def test_native_channel_and_listener_owner(self):
        table = (
            "Num RefCount Protocol Flags Type St Inode Path\n"
            "001: 00000002 00000000 00010000 0001 01 63242 /work/broker/control\n"
            "002: 00000003 00000000 00000000 0001 03 10495\n"
        )
        self.assertEqual(o.native_listener(table), "socket:[63242]")
        for wrong in [
            table.replace("63242", "0"),
            table.replace("/control", "/test"),
            table.replace("00010000", "00000000"),
            table.replace("0001 01", "0002 01"),
            table + table.splitlines()[1],
        ]:
            self.assertRaises(ValueError, o.native_listener, wrong)
        peer = {0: PEER["stdin"], 3: PEER["stdin"], 7: "socket:[63242]"}
        holders = {**ACTIVE, 3: peer}
        native = {**PEER, "control": {"socket": peer[7]}}
        args = [OBSERVER, native, 9, LISTEN["address"]]
        self.assertEqual(o.bindings([], [LISTEN], holders, *args, True), LISTEN)
        for wrong in [
            {**holders, 3: {0: PEER["stdin"]}},
            {**holders, 3: {**peer, 8: PEER["stdin"]}},
            {**holders, 9: {20: "socket:[800]", 3: PEER["stdin"]}},
            {**holders, 1: {**holders[1], 3: PEER["stdin"]}},
            {**holders, 3: {**peer, 3: OBSERVER["stdin"]}},
            {**holders, 3: {**peer, 7: "socket:[98765]"}},
            {**holders, 9: {**holders[9], 7: peer[7]}},
        ]:
            self.assertRaises(ValueError, o.bindings, [], [LISTEN], wrong, *args, True)
        self.assertRaises(ValueError, o.bindings, [], [LISTEN], holders, *args, False)

    def test_adopted_java(self):
        o.verify_java(JAVA, PEER, 9, o.JDK, o.JDK)
        for wrong in (
            {"ids": [19]},
            {"parent": 3},
            {"network": OBSERVER["network"]},
            {"mount": "mnt:[44]"},
            {"pidNamespace": "pid:[33]"},
        ):
            self.assertRaises(ValueError, o.verify_java, {**JAVA, **wrong}, PEER, 9, o.JDK, o.JDK)
        self.assertRaises(ValueError, o.verify_java, JAVA, PEER, 9, PLAN, PLAN)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.guard = Mock()
        self.guard.custody.return_value = {"mount": "sealed"}
        self.stack.enter_context(patch.dict(sys.modules, {"guard": self.guard}))
        self.active = False
        self.java = JAVA.copy()
        self.fake = Mock()
        self.fake.getpid.return_value = 1
        self.fake.getppid.return_value = 0
        self.fake.getuid.return_value = UID
        self.fake.getgid.return_value = GID
        self.fake.pidfd_open.side_effect = lambda pid: pid + 50
        self.fake.readlink.return_value = h.PY
        self.fake.waitpid.return_value = (9, 0)
        self.fake.path.samefile.return_value = True
        self.socket = Mock()
        self.socket.recv.return_value = b""
        self.swap(h, "os", self.fake)
        self.swap(o, "os", self.fake)
        self.swap(h, "task", lambda pid, *a, **kw: dict(self.java if pid == 9 else OBSERVER))
        self.swap(h, "profile", lambda *a: {"releaseCredit": False})
        self.swap(h, "sha", lambda path: o.JDK)
        self.swap(h, "roster", lambda: [1, 3, 9] if self.active else [1, 3])
        self.swap(o, "peer_task", lambda *a: PEER)
        self.swap(o, "domain", lambda pid: [LISTEN] if pid == 3 and self.active else [])
        self.swap(o, "descriptor_sockets", lambda pid: (ACTIVE if self.active else IDLE)[pid])
        self.poll = Mock(return_value=([], [], []))
        self.swap(o, "select", SimpleNamespace(select=self.poll))
        self.worker = Mock()

        def reaper(target, args, daemon):
            self.assertTrue(daemon)
            self.assertEqual(args, (9,))
            self.worker.join.side_effect = lambda timeout: target(*args)
            return self.worker

        self.swap(o, "threading", SimpleNamespace(Thread=reaper))

    def swap(self, module, name, value):
        self.stack.enter_context(patch.object(module, name, value))

    def test_enrollment_full_ack(self):
        self.swap(o, "platform", Mock())
        self.swap(h, "channel", lambda fd: self.socket)
        incoming = Mock(side_effect=[3, 3])
        self.swap(h, "receive", incoming)
        self.swap(o, "sys", SimpleNamespace(argv=["/operator/tools/run.py", "domain", PLAN]))
        session = o.accept()
        self.assertEqual(self.socket.sendall.call_args_list, [call(b"G"), call(b"S")])
        self.assertEqual([c.args[1] for c in incoming.call_args_list], [b"B", b"R"])
        self.assertIsNone(session.admission["server"])
        self.guard.exclusive.assert_called_once()
        self.swap(h, "receive", Mock(side_effect=[3, 4]))
        self.assertRaises(ValueError, o.accept)

    def test_active_shutdown(self):
        session = o.Peer(self.socket, 3, PLAN)
        self.active = True
        for _ in range(2):
            self.assertEqual(session.check(**QUERY)["server"]["pid"], 9)
        self.worker.start.assert_called_once()
        self.active = False
        self.poll.side_effect = lambda x, y, z, t: (x if t else [], [], [])
        fake_path = Mock()
        fake_path.__truediv__ = Mock(return_value=Mock(exists=lambda: False))
        self.swap(o, "PROC", fake_path)
        result = session.finish()
        self.assertTrue(result["onlyObserver"])
        self.assertTrue(result["serverObserved"])
        self.assertEqual(result["drained"]["javaExit"], (9, 0))
        self.fake.waitpid.assert_called_once_with(9, 0)
        self.guard.exclusive.assert_called_once()
        self.socket.shutdown.assert_called_once_with(socket.SHUT_WR)
        self.assertRaises(ValueError, session.finish)

    def native_session(self):
        self.swap(h, "profile", lambda *a: {"releaseCredit": False, "rustPeer": {"project": "x"}})
        by_fd = {0: PEER["stdin"], 3: PEER["stdin"], 7: "socket:[63242]"}
        self.swap(
            o, "descriptor_sockets",
            lambda pid: by_fd if pid == 3 else (ACTIVE if self.active else IDLE)[pid],
        )
        self.swap(o, "peer_task", lambda *a: {**PEER, "control": {"socket": by_fd[7]}})
        return o.Peer(self.socket, 3, PLAN)

    def test_native_ack_and_targeted_drain(self):
        session = self.native_session()
        self.assertRaises(ValueError, session.finish)
        self.socket.sendall.assert_not_called()
        self.active = True
        session.check(**QUERY)
        self.poll.side_effect = lambda x, y, z, t: (x if t else [], [], [])
        fake_path = Mock()
        proc = Mock(exists=lambda: False)
        proc.__truediv__ = Mock(return_value=Path("/synthetic/exe"))
        fake_path.__truediv__ = Mock(return_value=proc)
        self.swap(o, "PROC", fake_path)

        def reply(limit):
            if self.active:
                self.assertEqual(limit, 2)
                self.active = False
                return b"D"
            return b""

        self.socket.recv.side_effect = reply
        result = session.finish()
        self.assertEqual(result["drained"]["javaExit"], (9, 0))
        self.socket.sendall.assert_called_once_with(b"Q")
        self.fake.waitpid.assert_called_once_with(9, 0)
        self.socket.shutdown.assert_called_once_with(socket.SHUT_WR)
        self.guard.exclusive.assert_called_once()

    def test_native_shutdown_rejects_bad_ack(self):
        session = self.native_session()
        self.active = True
        session.check(**QUERY)
        self.socket.recv.return_value = b"DX"
        self.assertRaises(ValueError, session.finish)
        self.socket.shutdown.assert_not_called()

    def test_replacements_fail_closed(self):
        session = o.Peer(self.socket, 3, PLAN)
        self.active = True
        session.check(**QUERY)
        self.java["start"] += 1
        self.assertRaises(ValueError, session.check, **QUERY)
        self.assertRaises(ValueError, session.check, **{**QUERY, "server_pid": True})
        self.assertRaises(ValueError, session.check, **{**QUERY, "java_sha256": PLAN})
        self.assertRaises(ValueError, session.check, **{**QUERY, "address": "127.0.0.1:4321"})
        self.swap(h, "roster", lambda: [1, 3, 9, 11])
        self.assertRaises(ValueError, session.check, **QUERY)

    def test_exit_errors(self):
        session = o.Peer(self.socket, 3, PLAN)
        self.active = True
        session.check(**QUERY)
        self.active = False
        self.fake.waitpid.return_value = (9, 9)
        self.assertRaises(ValueError, session.finish)
        self.socket.shutdown.assert_not_called()
        self.assertRaises(ValueError, session.__exit__, None, None, None)
        self.socket.recv.return_value = b"X"
        self.assertRaises(ValueError, o.Peer(self.socket, 3, PLAN).finish)

    def test_only_ordered_reaping_passes(self):
        h.orderly((8, 0), (6, 0), 6, 8)
        for first, last in [
            ((6, 0), (8, 0)),
            ((8, 9), (6, 0)),
            ((8, 0), (6, 256)),
            ((11, 0), (6, 0)),
        ]:
            self.assertRaises(ValueError, h.orderly, first, last, 6, 8)


if __name__ == "__main__":
    unittest.main(verbosity=2)
