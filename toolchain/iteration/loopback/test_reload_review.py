"""Inert units for the unsigned reload reader. No SDK, listener or launch."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
try:
    from toolchain.iteration.loopback import reload_review as reader
finally:
    del sys.path[:2]


def line(obj):
    return json.dumps(obj, separators=(",", ":")).encode() + b"\n"


def wire(body):
    return (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


class Unit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.owner = dict(start=2, parent=0, ids=[1], process={"uid": 1001},
                          network="net:[10]", mount="mnt:[11]", stdin="socket:[30]")
        task = {**self.owner, "ids": [8], "start": 10, "parent": 1, "stdin": None}
        self.watch = {**reader.WATCH, "task": task, "startNs": 100_000_000,
                      "stopNs": 5_000_000_000, "wallStartNs": 200_000_000,
                      "wallStopNs": 5_100_000_000}
        self.observed = dict(savedNs=2_000_000_000, completedNs=4_000_000_000,
                             elapsedNs=2_000_000_000, observerDoneNs=4_500_000_000,
                             runId="p-" + "1" * 32, invocationId="p-" + "2" * 32,
                             sha256="3" * 64, snapshot="4" * 64, result="RELOADED")
        self.reply = {**{k: self.observed[k] for k in ("runId", "invocationId", "sha256", "snapshot")},
                      "command": "dev", "result": "RELOADED", "freshness": "CURRENT",
                      "schemaVersion": 1, "exit": 0, "projectId": "hello", "elapsedMs": 3700,
                      "description": None, "contracts": [], "artifacts": [], "limitations": [],
                      "diagnostics": [], "complete": None, "decision": None, "proof": "PROVED",
                      "address": "127.0.0.1:8080", "port": 8080,
                      "elf": "out/" + self.observed["runId"] + "/bin/hello",
                      "data": {"generation": 2, "inputSha256": "5" * 64, "servicePid": 39}}
        self.changing = {**reader.NO_CLAIM, "command": "dev", "result": "RELOADING",
                         "schemaVersion": 1, "elapsedMs": 2000, "exit": 0, "projectId": None,
                         "snapshot": None, "runId": None, "invocationId": None,
                         "freshness": "UNKNOWN", "complete": None, "description": None,
                         "contracts": [], "artifacts": [], "limitations": [], "diagnostics": [],
                         "data": {"generation": 2}}
        self.command = {**reader.WATCH, "task": task, "startNs": 2_000_000_000,
                        "receivedNs": 3_900_000_000, "stopNs": 4_000_000_000,
                        "elapsedNs": 2_000_000_000, "wallStartNs": 2_100_000_000,
                        "wallStopNs": 4_100_000_000}
        self.mark = {"startNs": 1_999_999_999, "atNs": 2_000_000_000, "utcNs": 2_100_000_000}
        self.listener = {"address": self.reply["address"], "family": "tcp", "inode": 91}
        self.binding = dict(pid=39, parent=8, start=23, exeSha256=self.reply["sha256"],
                            listener=self.listener)
        self.message = wire(b'{"message":"Hello, world!"}')
        self.records = {
            "commit.json": line(self.mark), "stdout": line(self.reply), "stderr": b"",
            "command.json": line(self.command), "changing.json": line(self.changing),
            "observed.json": line(self.observed), "transport.json": b"{}\n",
            "request": reader.REQUEST, "response": self.message,
            "service.json": line({"before": self.binding, "after": self.binding}),
        }
        for name, value in self.records.items():
            (self.root / name).write_bytes(value)

    def verify_window(self):
        stream = [b"", line(self.changing), line(self.reply)]
        return reader.window(self.root, "edited", self.watch, self.observed, stream, 1_500_000_000, 900)

    def verify_service(self):
        return reader.service(self.root, "edited", self.watch, self.reply, {1, 8, 11}, {90})

    def bad_file(self, name, changes, check):
        path = self.root / name
        before = path.read_bytes()
        for change in changes:
            with self.subTest(name=name, change=change):
                path.write_bytes(change if type(change) is bytes else line(change))
                with self.assertRaises((ValueError, KeyError)):
                    check()
                path.write_bytes(before)

    def test_exact_generation_times_and_original_stdout(self):
        self.assertEqual(self.verify_window(), (self.command, self.reply))
        replacements = [
            {"startNs": self.command["startNs"] - 1}, {"stopNs": self.command["stopNs"] - 1},
            {"receivedNs": self.command["startNs"]}, {"receivedNs": self.command["stopNs"] + 1},
            {"wallStartNs": 1}, {"wallStopNs": 1}, {"elapsedNs": 2e9}, {"extra": False},
            {"task": {**self.command["task"], "start": 11}}, {"argv": [reader.core.CLI, "dev"]},
            {"environment": {}}, {"cwd": "/work/guest"},
        ]
        self.bad_file("command.json", [{**self.command, **r} for r in replacements], self.verify_window)
        self.bad_file("commit.json", [{**self.mark, k: v} for k, v in
                      [("atNs", 1), ("startNs", 1), ("startNs", 2_000_000_001), ("utcNs", 1)]],
                      self.verify_window)
        self.bad_file("stdout", [line(self.reply) * 2, line(self.reply)[:-1], line(self.changing),
                                  b" " + line(self.reply)], self.verify_window)
        self.bad_file("stderr", [b"unexpected\n"], self.verify_window)
        self.bad_file("changing.json", [self.reply, {**self.changing, "exit": 1}], self.verify_window)
        (self.root / "stale").touch()
        with self.assertRaises(ValueError):
            self.verify_window()

    def test_generation_boundary_cannot_name_an_old_publication(self):
        reader.changing(self.changing, 2)
        for key, value in (("data", {"generation": 1}), ("proof", "PROVED"), ("exit", False),
                           ("runId", self.reply["runId"]), ("snapshot", self.reply["snapshot"]),
                           ("result", "RELOADED"), ("data", self.reply["data"]), ("port", 8080)):
            with self.subTest(field=key), self.assertRaises(ValueError):
                reader.changing({**self.changing, key: value}, 2)

    def test_watcher_process_and_namespace(self):
        original = self.watch["task"]
        self.assertEqual(reader.task(original, self.owner), 8)
        for key, value in (("ids", [1]), ("ids", [8, 9]), ("start", True), ("parent", 0),
                           ("mount", "mnt:[12]"), ("network", "net:[12]"), ("stdin", "socket:[30]"),
                           ("process", {"uid": 0})):
            with self.subTest(field=key), self.assertRaises(ValueError):
                reader.task({**original, key: value}, self.owner)

    def test_service_requires_the_new_authenticated_child_before_and_after(self):
        self.assertEqual(self.verify_service(), (39, [self.listener]))
        cases = []
        for field, value in (("pid", 41), ("parent", 9), ("start", 5),
                             ("exeSha256", "0" * 64), ("start", True)):
            changed = {**self.binding, field: value}
            cases.extend([{"before": self.binding, "after": changed},
                          {"before": changed, "after": changed}])
        for field, value in (("address", "0.0.0.0:8080"), ("family", "tcp6"), ("inode", 90)):
            changed = {**self.binding, "listener": {**self.listener, field: value}}
            cases.append({"before": changed, "after": changed})
        self.bad_file("service.json", cases, self.verify_service)
        for pids, inodes in (({39}, set()), (set(), {91})):
            with self.assertRaises(ValueError):
                reader.service(self.root, "edited", self.watch, self.reply, pids, inodes)

    def test_exact_wire_and_changed_greeting(self):
        self.verify_service()
        self.bad_file("request", [reader.REQUEST.replace(b"hello", b"other"),
                                  reader.REQUEST.replace(b"8080", b"8081"), reader.REQUEST + b"\n"],
                      self.verify_service)
        self.bad_file("response", [
            wire(b'{"message":"Hello, Proven!"}'), wire(b'{"message":"stale","message":"Hello, world!"}'),
            self.message.replace(b"200", b"503"), self.message.replace(b"close", b"keep-alive"),
            self.message.replace(b"Content-Length", b"Transfer-Encoding: chunked\r\nContent-Length"),
            self.message.replace(b"Connection:", b"Connection: close\r\nConnection:"),
            self.message.replace(b"application/json", b"text/html"), self.message + b"\n",
        ], self.verify_service)

    def test_failed_generation_never_inherits_a_service(self):
        failure = {**reader.NO_CLAIM, "complete": False, "data": {"generation": 3}}
        (self.root / "service.json").write_bytes(line({"before": None, "after": None}))
        self.assertEqual(reader.service(self.root, "broken", self.watch, failure, set(), set()),
                         (None, []))
        for key, value in (("data", self.reply["data"]), ("elf", self.reply["elf"]),
                           ("proof", "PROVED"), ("complete", True), ("address", self.reply["address"])):
            with self.subTest(field=key), self.assertRaises(ValueError):
                reader.service(self.root, "broken", self.watch, {**failure, key: value}, set(), set())
        (self.root / "service.json").write_bytes(self.records["service.json"])
        with self.assertRaises(ValueError):
            reader.service(self.root, "broken", self.watch, failure, set(), set())

    def test_transport_scope_and_jvm_identity(self):
        admission = {"observer": self.owner, "peer": {"network": "net:[12]"},
                     "planSha256": "1" * 64, "releaseCredit": False}
        server_task = {**self.watch["task"], "ids": [11], "network": "net:[12]"}
        listener = {"family": "tcp6", "address": "[::1]:31331", "inode": 90}
        java = reader.core.HOME + "/.cache/bazel/installation/embedded_tools/jdk/bin/java"
        server = dict(task=server_task, pid=11, exe=java, javaSha256=reader.JDK, listener=listener)
        current = {**admission, "server": server, "serverPgid": 11, "serviceListeners": [self.listener],
                   "buildListeners": [listener], "atNs": self.command["stopNs"] + 1}
        observed = {**self.observed, "server": {"server_pid": 11, "java_sha256": reader.JDK,
                                              "address": listener["address"]}}
        def check(row):
            return reader.transport(row, admission, observed, [self.listener], self.command)

        self.assertEqual(check(current), server)
        for key, value in (("atNs", 1), ("serverPgid", 12), ("planSha256", "a" * 64),
                           ("serviceListeners", []), ("releaseCredit", True), ("buildListeners", [])):
            with self.subTest(field=key), self.assertRaises(ValueError):
                check({**current, key: value})
        other = copy.deepcopy(current)
        other["server"]["task"]["network"] = self.owner["network"]
        with self.assertRaises(ValueError):
            check(other)


if __name__ == "__main__":
    unittest.main()
