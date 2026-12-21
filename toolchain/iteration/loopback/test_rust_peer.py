"""Inert negative controls for native commissioning. No launcher, SDK or socket is run."""

import ast
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import Mock, patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [
    str(HERE), str(HERE.parent), str(HERE.parent / "appliance"),
    str(REPO / "tests/sdk"), str(REPO / "tests/sdk/developer"),
    str(REPO / "toolchain/install-checks"), str(REPO),
]
import prepare
import rust_receipts as rr
import rust_review as review
import rust_run as run
from subjects import identity, sha

PIN = "a" * 64
LOCK = "b" * 64
IDS = [f"00000000-0000-4000-8000-{i:012x}" for i in range(1, 10)]


def record(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value if type(value) is bytes else json.dumps(value, separators=(",", ":")).encode() + b"\n"
    path.write_bytes(data)
    return hashlib.sha256(data).hexdigest()


class Sample(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.work = self.root / "state"
        self.out = self.root / "evidence"
        self.work.mkdir(mode=0o700)
        self.out.mkdir(mode=0o700)
        self.broker = self.work / "broker"
        self.requests = self.broker / "requests"
        self.broker.mkdir(mode=0o700)
        self.requests.mkdir(mode=0o700)
        stack.enter_context(patch.object(rr, "ROOT", self.broker))
        stack.enter_context(patch.object(rr, "REQUESTS", self.requests))


class Enrollment(unittest.TestCase):
    def test_explicit_unsigned_tail_and_roster(self):
        self.assertTrue(prepare.selected(b"rust-peer-01\n"))
        self.assertTrue(prepare.selected(b"rust-peer-02\n"))
        self.assertTrue(prepare.selected(b"rust-peer-03\n"))
        self.assertTrue(prepare.selected(b"reload-02\n"))
        self.assertFalse(prepare.selected(b"sealed-01\n"))
        for raw in [b"rust-peer-01", b" rust-peer-01\n", b"rust-peer-04\n", b"RUST-PEER-01\n"]:
            self.assertRaises(ValueError, prepare.selected, raw)
        self.assertEqual(prepare.NATIVE, run.PROFILE)
        self.assertEqual({p.name for p in prepare.NATIVE_TOOLS}, {
            "probes.py", "probe.py", "hostcost.py", "chain.py", "handoff_observer.py",
            "run.py", "subjects.py", "cases.py", "rust_receipts.py", "rust_run.py",
        })
        self.assertIn("peer.py", {p.name for p in prepare.TOOLS})
        self.assertTrue(all(path.is_file() for path in prepare.NATIVE_TOOLS))
        shell = (HERE / "guest.sh").read_text()
        for arg in ['${7:-} == rust-peer-v1', '${10:-} == rust-peer-v1', 'tail+=(rust-peer-v1)', '"${tail[@]}"']:
            self.assertIn(arg, shell)
        section = shell.split("if (( $# == 10 )); then", 1)[1].split("\nelse\n")[0]
        self.assertNotIn('"$here/peer.py"', section)

    def test_only_real_sdk_commands_are_launched(self):
        self.assertEqual(run.NEW, ["/sdk/bin/proven", "new", "my-api", "--json"])
        self.assertEqual(run.PROVE, ["/sdk/bin/proven", "prove", "--strict", "--json"])
        self.assertEqual(run.ENV, review.ENV)
        self.assertEqual(
            {k: v for k, v in run.ENV.items() if k.startswith("PROVEN_")},
            {"PROVEN_SEALED_SDK": "1"},
        )
        self.assertRaises(ValueError, run.launch, "arbitrary")
        for path in ("rust_run.py", "rust_receipts.py", "rust_review.py"):
            code = ast.parse((HERE / path).read_bytes())
            calls = [ast.unparse(c.func) for c in ast.walk(code) if isinstance(c, ast.Call)]
            self.assertFalse(set(calls) & {
                "p.setup", "p.run", "p.generate", "p.bazel", "chain.experiment",
                "subprocess.run", "os.execve", "os.system", "operator.run",
            })
            self.assertEqual(calls.count("subprocess.Popen"), int(path == "rust_run.py"))

    def test_no_implicit_or_signed_enrollment(self):
        good = {
            "signed": False, "releaseCredit": False, "rustPeer": run.PROFILE,
            "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
            "loopbackProbe": {"tools": {"run.py": PIN}},
        }
        with patch.object(run, "snapshots", return_value="verified"):
            self.assertEqual(run.fixture(good, {}, {}), "verified")
            for key, wrong in [
                ("rustPeer", {**run.PROFILE, "project": "other"}),
                ("rustPeer", {**run.PROFILE, "releaseCredit": 0}),
                ("rustPeer", {**run.PROFILE, "argv": []}),
                ("sealedSdk", {**good["sealedSdk"], "releaseCredit": 0}),
                ("signed", True), ("releaseCredit", 0), ("loopbackProbe", {"tools": {"peer.py": PIN}}),
            ]:
                self.assertRaises(ValueError, run.fixture, {**good, key: wrong}, {}, {})


class WarmGraphs(Sample):
    def profile(self):
        return {
            "signed": False, "releaseCredit": False, "rustPeer": run.PROFILE,
            "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
            "loopbackProbe": {"tools": {"graph_wire.py": sha(HERE.parent / "graph_wire.py")}},
            "warmGraphProto": {"format": "proven.warm-graph-proto.v1", "releaseCredit": False},
        }

    def test_graph_policy_and_pinned_reader(self):
        self.assertIsNone(rr.wire_reader({}))
        self.assertIsNone(review.wire_reader({}))
        self.assertIsNotNone(rr.wire_reader(self.profile()))
        self.assertIsNotNone(review.wire_reader(self.profile()))
        for key, value in [
            ("signed", True), ("releaseCredit", 0), ("warmGraphProto", None),
            ("warmGraphProto", {**self.profile()["warmGraphProto"], "releaseCredit": 0}),
            ("warmGraphProto", {**self.profile()["warmGraphProto"], "flags": []}),
            ("loopbackProbe", {"tools": {"graph_wire.py": PIN}}),
            ("rustPeer", {**run.PROFILE, "project": "other"}),
            ("rattleTicket", None), ("rattleAction", {}),
        ]:
            wrong = {**self.profile(), key: value}
            for reader in rr.wire_reader, review.wire_reader:
                self.assertRaises(ValueError, reader, wrong)

    def test_only_warm_graph_changes_and_other_members_stay_blocked(self):
        for role in "graph", "program", "upstream":
            for sequence in 1, 4:
                row = {"role": role, "sequence": sequence}
                expected = "program.json" if role == "graph" else "spawns.json"
                self.assertEqual(rr.output_file(row, False), expected)
                if sequence == 4 and role == "graph":
                    expected = "program.pb"
                self.assertEqual(rr.output_file(row, True), expected)
        request = "broker/requests/" + IDS[0] + "/"
        self.assertIsNone(review.permitted(request + "program.pb", "base"))
        self.assertEqual(review.permitted(request + "program.pb", "base", wire=True), "file")
        self.assertIsNone(review.permitted(request + "analysis.pb", "base", wire=True))
        base = rr.argv("graph", IDS[0])
        converted = [s.replace("--output=jsonproto", "--output=proto")
                     .replace("/program.json", "/program.pb") for s in base]
        self.assertEqual(rr.argv("graph", IDS[0], proto=True), converted)
        for role in "program", "upstream":
            self.assertEqual(rr.argv(role, IDS[0], proto=True), rr.argv(role, IDS[0]))


class NativeControls(Sample):
    def test_prepared_outputs_or_home_rejected(self):
        (self.work / "tmp").mkdir(mode=0o700)
        (self.broker / "control").touch()
        with patch.object(run, "WORK", self.work), patch.object(run.p, "GUEST", self.work / "guest"):
            for name in ("module", "guest", "cache", "chronicle", "previous"):
                path = self.work / name
                path.mkdir()
                self.assertRaises(ValueError, run.empty)
                path.rmdir()
            run.empty()
            self.assertFalse(list((self.work / "guest").iterdir()))
            self.assertRaises(ValueError, run.empty)

    def test_only_one_change_and_exact_repair(self):
        app = self.root / "app"
        proof = app / run.PROOF
        greeting = app / "greeting"
        record(proof, b"complete")
        record(greeting, b"original")
        control = {
            "edit": {"greeting": {"before": sha(greeting), "text": "edited"}},
            "broken": {run.PROOF: {"before": sha(proof), "text": "incomplete"}},
        }
        with patch.object(run, "APP", app):
            run.transition("baseline", control, {}, None)
            self.assertEqual((greeting.read_text(), proof.read_text()), ("edited", "complete"))
            reverse = {"greeting": {"before": sha(greeting), "text": "original"}}
            run.transition("edited", control, reverse, "complete")
            self.assertEqual((greeting.read_text(), proof.read_text()), ("original", "complete"))
            run.transition("broken", control, reverse, "complete")
            self.assertEqual((greeting.read_text(), proof.read_text()), ("edited", "incomplete"))
            run.transition("repair", control, reverse, "complete")
            self.assertEqual((greeting.read_text(), proof.read_text()), ("edited", "complete"))
            self.assertRaises(ValueError, run.transition, "repair", control, reverse, "complete")
            self.assertRaises(ValueError, run.transition, "foreign", control, reverse, "complete")

    def test_failed_or_interrupted_command_still_records_the_direct_child(self):
        child = Mock(pid=47)
        child.poll.return_value = None
        child.wait.side_effect = [subprocess.TimeoutExpired(run.PROVE, 10), -9]
        child.returncode = -9
        fake = Mock()
        fake.__truediv__ = Mock(return_value=Mock(
            read_bytes=lambda: "\x00".join([*run.PROVE, ""]).encode(),
        ))
        task = {"parent": 1, "ids": [47], "network": "net:[8]"}
        with (
            patch.object(run.p, "RESULT", self.out),
            patch.object(run, "Path", return_value=fake),
            patch.object(run.handoff, "task", return_value=task),
            patch.object(run.handoff, "network", return_value="net:[8]"),
            patch.object(run.os.path, "samefile", return_value=True),
            patch.object(run.subprocess, "Popen", return_value=child) as invoke,
        ):
            self.assertRaises(subprocess.TimeoutExpired, run.launch, "baseline")
        child.kill.assert_called_once_with()
        self.assertEqual(child.wait.call_count, 2)
        self.assertEqual(invoke.call_args.args[0], run.PROVE)
        self.assertEqual(invoke.call_args.kwargs["env"], review.ENV)
        self.assertTrue(invoke.call_args.kwargs["close_fds"])
        self.assertEqual(review.read(self.out / "baseline/command.json")["exit"], -9)

    def test_exact_hash_chain_no_reordering_or_duplicate(self):
        rows = [
            ({"invocation": key, "sequence": n+1, "previousSha256": None if n == 0 else str(n)*64,
              "role": role}, str(n+1)*64)
            for n, (key, role) in enumerate(zip(IDS, ["graph", "upstream", "program"]))
        ]
        schedule = ["graph", "upstream", "program"]
        known, active = rr.order(list(reversed(rows)), [], schedule)
        self.assertEqual(len(active), 3)
        self.assertEqual(rr.order(rows, known, []), (known, []))
        for index, key, wrong in [
            (0, "sequence", True), (1, "sequence", 0), (2, "sequence", 2),
            (0, "previousSha256", PIN), (2, "previousSha256", None),
            (2, "invocation", IDS[1]), (2, "invocation", IDS[1].replace("4000", "1000")),
            (0, "role", "upstream"), (2, "role", "arbitrary"),
        ]:
            changed = copy.deepcopy(rows)
            changed[index][0][key] = wrong
            self.assertRaises(ValueError, rr.order, changed, [], schedule)
        self.assertRaises(ValueError, rr.order, rows, known[:-1], [])
        self.assertRaises(ValueError, rr.order, rows, [(IDS[0], PIN)], schedule[1:])

    def test_receipt_digest_includes_newline_and_all_raw_outputs(self):
        folder = self.requests / IDS[0]
        folder.mkdir(mode=0o700)
        names = ["events.jsonl", "program.json", "stdout", "stderr"]
        files = {name: record(folder / name, name.encode()) for name in names}
        row = dict.fromkeys(rr.FIELDS)
        row.update(sequence=1, role="graph", files=files, invocation=IDS[0])
        pin = record(folder / "command.json", row)
        self.assertEqual(rr.collect([], ["graph"]), ([(IDS[0], pin)], [row]))
        for name in names:
            record(folder / name, b"substitution")
            self.assertRaises(ValueError, rr.collect, [], ["graph"])
            record(folder / name, name.encode())
        data = (folder / "command.json").read_bytes()
        for changed in (data.rstrip(), data + b"\n", data.replace(b"{", b'{"extra":true,', 1)):
            record(folder / "command.json", changed)
            self.assertRaises(ValueError, rr.collect, [], ["graph"])

    def test_receipt_requires_same_process_tree_and_argv(self):
        def task(pid, parent, network):
            return {
                "ids": [pid], "start": pid + 2, "parent": parent,
                "process": {"uid": 1001, "gid": 1001}, "network": f"net:[{network}]",
                "pidNamespace": "pid:[7]", "mount": "mnt:[8]",
            }

        def image(path, pin):
            return {"exe": str(path), "exeSha256": pin, "device": 51, "inode": len(str(path))}

        observed = {
            "observer": task(1, 0, 3), "peer": task(2, 0, 4), "serverPgid": 6,
            "pythonSha256": LOCK, "server": {
                "pid": 6, "task": task(6, 1, 4), "exe": "/guest/jvm",
                "listener": {"family": "tcp6", "address": "[::1]:4321", "inode": 49},
            },
        }
        physical = {"task": task(3, 1, 3), "wallStopNs": 130, "elapsedNs": 40}
        key = IDS[0]
        folder = self.requests / key
        args = (physical, observed, {"cliSha256": PIN}, LOCK, 100, 0)
        with (
            patch.object(rr, "image", side_effect=image),
            patch.object(rr.os, "readlink", return_value="user:[5]"),
            patch.object(rr.os, "getpgid", return_value=6) as group,
        ):
            row = {
                "sequence": 1, "role": "graph", "memory": None, "invocation": key,
                "name": "hello", "directory": str(folder), "stdout": str(folder / "stdout"),
                "stderr": str(folder / "stderr"), "metadata": str(folder / "command.json"),
                "events": str(folder / "events.jsonl"), "output": str(folder / "program.json"),
                "argv": rr.argv("graph", key), "cwd": "/work/module", "environment": rr.p.ENV,
                "code": 0, "planSha256": LOCK, "listener": observed["server"]["listener"],
                "start": rr.utc(105), "end": rr.utc(120), "startNs": 105, "stopNs": 120,
                "elapsedNs": 15, "command": rr.identity(task(4, 2, 4), rr.BAZEL, rr.h.BAZEL),
                "observer": rr.identity(observed["observer"], Path(rr.observer.h.PY), LOCK),
                "peer": rr.identity(observed["peer"], rr.BINARY, PIN),
                "client": rr.identity(physical["task"], rr.BINARY, PIN),
                "server": rr.identity(task(6, 1, 4), Path("/guest/jvm"), rr.observer.JDK),
            }
            rr.observed(row, *args)
            group.assert_called_once_with(6)
            for key, wrong in [
                ("argv", [*row["argv"], "--extra"]), ("cwd", "/work"), ("planSha256", PIN),
                ("code", False), ("elapsedNs", 41), ("environment", {}), ("output", "file"),
                ("listener", {**row["listener"], "inode": 50}),
                ("observer", {**row["observer"], "uid": 0}),
                ("client", {**row["client"], "start": 10}),
                ("peer", {**row["peer"], "network": "net:[3]"}),
                ("command", {**row["command"], "parent": 1}),
                ("command", {**row["command"], "pid": 6}),
                ("server", {**row["server"], "exeSha256": LOCK}),
            ]:
                self.assertRaises(ValueError, rr.observed, {**row, key: wrong}, *args)
            group.return_value = 7
            self.assertRaises(ValueError, rr.observed, row, *args)

    def test_positive_memory_only_for_an_existing_group(self):
        cold = {"sequence": 1, "role": "graph", "memory": None}
        sample = {"serverPgid": 54, "samples": 1, "peakKiB": 32}
        row = {"sequence": 2, "role": "upstream", "memory": sample}
        rr.memory(cold, 54)
        rr.memory(row, 54)
        self.assertRaises(ValueError, rr.memory, row, 53)
        self.assertRaises(ValueError, rr.memory, {**cold, "memory": sample}, 54)
        for wrong in [None, {}, {**sample, "extra": 1}, *({**sample, key: value}
                      for key in sample for value in (0, -1, True))]:
            self.assertRaises(ValueError, rr.memory, {**row, "memory": wrong}, 54)


class Retention(Sample):
    def test_partial_bytes_without_exposing_other_files(self):
        scope = self.requests / IDS[0]
        partial = b'{"partial":\x00'
        pin = record(scope / "command.json", partial)
        manifest = record(self.work / "chronicle" / (IDS[0] + ".json"), b'{"x":')
        forbidden = [
            self.work / "module/app/hello", self.work / "cache/ac/key",
            self.work / "guest/home/server/other",
            self.work / review.private(LOCK) / "checker/requests/123/current.json",
            self.work / "scratch/early/retired",
        ]
        for path in forbidden:
            record(path, b"never exported")
        result = review.retain(self.work, self.out, LOCK)
        expected = {
            f"broker/requests/{IDS[0]}/command.json": pin,
            f"chronicle/{IDS[0]}.json": manifest,
        }
        self.assertEqual(result["files"], expected)
        self.assertEqual(result["unexpected"], [])
        self.assertEqual(review.tree(self.out / "native"), expected)
        self.assertEqual((self.out / "native" / next(iter(expected))).read_bytes(), partial)
        self.assertTrue({"path": "module", "type": "directory"} in result["stages"])
        self.assertFalse(any("current.json" in row["path"] for row in result["stages"]))

    def test_unrelated_or_indirect_data_is_never_copied(self):
        regular = self.root / "file"
        record(regular, b"outside")
        scope = self.requests / IDS[0]
        scope.mkdir()
        (scope / "command.json").symlink_to(regular)
        os.link(regular, scope / "stdout")
        (self.requests / IDS[1]).symlink_to(scope)
        record(scope / "unexpected.json", b"unrelated")
        record(self.requests / "not-a-uuid" / "command.json", b"unrelated")
        os.mkfifo(scope / "stderr")
        record(scope / "events.jsonl", b"log bytes\n")
        saved = review.retain(self.work, self.out, LOCK)
        self.assertEqual(len(saved["unexpected"]), 6)
        self.assertEqual(set(saved["files"]), {f"broker/requests/{IDS[0]}/events.jsonl"})
        self.assertEqual(review.tree(self.out / "native"), saved["files"])

    def test_allowlist_is_closed(self):
        base = review.private(LOCK)
        for name in [
            "broker/control", "broker/requests/../../../outside", "broker/shutdown/other",
            f"broker/requests/{IDS[0]}/cmd", f"chronicle/{IDS[0]}.JSON", "guest/home/server/key",
            base + "/records/other.json", base + "/checker/requests/1/final.json",
        ]:
            self.assertIsNone(review.permitted(name, base))
        for name in [
            f"chronicle/{IDS[0]}.json", "broker/shutdown/command.json",
            base + "/records/p-" + "0"*32 + ".json", base + "/latest/" + "f"*64 + ".json",
        ]:
            self.assertEqual(review.permitted(name, base), "file")


def opaque(index):
    return "p-" + f"{index:032x}"


class Replay(Sample):
    """Minimal materialized records, with no executable or successful proof subject."""

    def physical(self, view, index, reply):
        step = self.raw / view
        initial = view == "new"
        request = {
            "argv": run.NEW if initial else run.PROVE, "cwd": "/work/guest" if initial else review.APP,
            "environment": run.ENV,
        }
        interval = {
            "startNs": index * 100 + 11, "wallStartNs": 1000 + index * 100,
            "task": {"parent": 1, "ids": [index + 12], "start": index + 10},
        }
        status = 4 if view == "broken" else 0
        record(step / "invocation.json", request)
        record(step / "launch.json", interval)
        record(step / "stderr", b"")
        record(step / "command.json", {
            **request, **interval, "stopNs": index * 100 + 21, "elapsedNs": 10,
            "wallStopNs": 1010 + index * 100, "exit": status,
        })
        record(step / "stdout", {
            **reply, "schemaVersion": 1, "exit": status, "projectId": "hello",
            "command": "new" if initial else "prove",
        })

    def setUp(self):
        super().setUp()
        self.raw = self.out / "result"
        tools = {"run.py": PIN, "handoff_observer.py": LOCK}
        self.plan = {
            "sdkLockSha256": LOCK, "rustPeer": run.PROFILE,
            "loopbackProbe": {"tools": tools}, "signed": False, "releaseCredit": False,
        }
        self.pin = record(self.out / "controls/plan.json", self.plan)
        common = {"suite": "endpoint", "planSha256": self.pin, "releaseCredit": False}
        enrolled = {
            **common, "tools": tools, "rustPeer": run.PROFILE,
            "pythonSha256": PIN, "handoffSha256": PIN,
        }
        owner = {
            "ids": [1], "process": {"uid": 1001}, "groups": [1001], "mount": "mnt:[3]",
            "pidNamespace": "pid:[4]", "start": 10, "stdin": "socket:[800]", "network": "net:[8]",
        }
        peer = {**owner, "ids": [5], "stdin": "socket:[801]", "network": "net:[9]"}
        self.armed = {
            **enrolled, "stage": "armed", "atNs": 1,
            "tasks": [{"ids": [1]}, {**owner, "ids": [20,1]}, {**peer, "ids": [22,5]}],
        }
        self.closed = {**common, "stage": "closed", "atNs": 501, "reaped": [[22,0], [20,0]]}
        self.admission = {
            **enrolled, "observer": owner, "peer": peer, "custody": {"mount": "sdk"},
            "atNs": 3, "serviceListeners": [], "buildListeners": [], "server": None,
        }
        record(self.raw / "admission.json", self.admission)
        self.drain = {
            "onlyObserver": True, "serverObserved": True, "releaseCredit": False, "atNs": 500,
            "drained": {**self.admission, "javaExit": [21, 0]},
            "peerLogSha256": record(self.raw / "peer.stderr", b""),
        }
        record(self.raw / "drain.json", self.drain)
        self.physical("new", 0, {"result": "CREATED", "invocationId": opaque(0), "runId": None})
        live = {"pid": 21, "listener": {"inode": 15, "address": "[::1]:4321"}}
        previous, requests, history, chronicle = None, [], {}, {}
        anchors = self.work / review.private(LOCK)
        for index, view in enumerate(review.VIEWS, 1):
            broken = view == "broken"
            snapshot = "b" * 64 if broken else ("c" * 64 if view == "edited" else PIN)
            key, call = opaque(index), opaque(index + 20)
            reply = {
                "runId": key, "invocationId": call, "snapshot": snapshot,
                "result": "REJECTED" if broken else "PROVED", "sha256": None if broken else snapshot,
            }
            self.physical(view, index, reply)
            record(self.raw / view / "transport.json", {
                **self.admission, "atNs": index*100+25, "server": live, "serverPgid": 54,
                "buildListeners": [live["listener"]],
            })
            run_pin = record(self.work / "guest/my-api/out" / key / "state.json", {"runId": key})
            record(anchors / "records" / (key + ".json"), {
                "runId": key, "sourceId": snapshot, "files": {"state.json": run_pin},
            })
            if not broken:
                record(anchors / "latest" / (snapshot + ".json"), key)
            inputs = {"app": {"src": snapshot}, "runtime": {"src": PIN}}
            record(self.raw / (view + ".inputs.json"), inputs)
            commands = []
            for role in (["graph","upstream","program"] if index == 1 else ["graph","program"]):
                invocation = IDS[len(requests)]
                commands.append(invocation)
                target = self.requests / invocation
                output = "program.json" if role == "graph" else "spawns.json"
                outputs = {
                    path: record(target / path, b"test output")
                    for path in ("stdout","stderr","events.jsonl",output)
                }
                previous = record(target / "command.json", {
                    "role": role, "invocation": invocation, "sequence": len(requests)+1,
                    "files": outputs, "previousSha256": previous, "planSha256": self.pin,
                    "inputsSha256": identity(inputs), "client": {"pid": index + 12, "start": index + 10},
                    "server": {"pid": 21}, "listener": live["listener"],
                    "code": int(broken and role == "program"),
                    "memory": {"serverPgid": 54, "samples": 1, "peakKiB": 32} if requests else None,
                })
                requests.append([invocation, previous])
            manifest = invocation + ".json"
            chronicle[manifest] = record(self.work / "chronicle" / manifest, {"runId": key})
            history[view] = {
                **reply, "savedNs": index*100+10, "completedNs": index*100+21, "elapsedNs": 11,
                "observerDoneNs": index*100+30, "commands": commands,
                "chronicleSha256": chronicle[manifest],
            }
            record(self.raw / view / "observed.json", history[view])
        record(self.raw / "findings.json", {
            "format": "proven.rust-peer.v1", "releaseCredit": False, "signed": False,
            "planSha256": self.pin, "history": history, "requests": requests, "chronicle": chronicle,
        })
        shutdown = self.broker / "shutdown"
        record(shutdown / "command.json", {"server": {"pid": 21}, "argv": rr.START + ["shutdown"], "code": 0})
        record(shutdown / "stdout", b"")
        record(shutdown / "stderr", b"")
        self.retained = review.retain(self.work, self.out, LOCK)

    def verify(self):
        log = [json.dumps(row).encode() for row in ({"suite":"endpoint"}, {}, self.armed, self.closed)]
        return review.review(self.out, self.pin, self.plan, self.retained, log)

    def test_full_fixture_and_reordered_drain(self):
        result = self.verify()
        self.assertFalse(result["releaseCredit"])
        self.assertEqual(len(result["requests"]), 9)
        self.closed["reaped"].reverse()
        self.assertRaises(ValueError, self.verify)

    def test_substitutions_in_replay(self):
        self.verify()
        for name, value in [
            ("result/new/invocation.json", {"argv": ["arbitrary"]}),
            ("result/edited/observed.json", {"extra": True}),
            ("result/repair.inputs.json", {"app": "different"}),
            ("result/drain.json", {**self.drain, "onlyObserver": False}),
            (f"native/broker/requests/{IDS[0]}/program.json", b"changed"),
            (f"native/chronicle/{IDS[2]}.json", b"changed"),
        ]:
            path = self.out / name
            before = path.read_bytes()
            record(path, value)
            self.assertRaises(ValueError, self.verify)
            path.write_bytes(before)
        record(self.work / "guest/my-api/out" / opaque(1) / "state.json", {"changed": True})
        self.assertRaises(ValueError, self.verify)


if __name__ == "__main__":
    unittest.main(verbosity=2)
