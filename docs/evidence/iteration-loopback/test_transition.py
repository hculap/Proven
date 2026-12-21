"""Pure synthetic records. No child processes, filesystem snapshots or network I/O."""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import transition as t


def sample():
    uid, gid = 1001, 1002
    process = {
        "uid": uid,
        "gid": gid,
        "NoNewPrivs": "1",
        "TracerPid": "0",
        **{k: "0" * 16 for k in t.CAPS},
    }
    tools = {name: "c" * 64 for name in ("run.py", "peer.py", "handoff_observer.py")}
    helpers = {
        name: "d" * 64 for name in ("enter.py", "setpriv", "inventory.py", "guard.py", "handoff.py")
    }
    sha, java, python, stderr = (x * 64 for x in "abef")
    plan = {
        "format": "proven.iteration.v1",
        "releaseCredit": False,
        "signed": False,
        "loopbackProbe": {"format": t.PROFILE, "releaseCredit": False, "tools": tools},
    }
    common = {"format": t.PROFILE, "releaseCredit": False, "planSha256": sha}
    profile = {
        **common,
        "tools": tools,
        "pythonSha256": python,
        "handoffSha256": helpers["handoff.py"],
    }
    mount = "mnt:[50]"
    base = {"process": process, "groups": [gid], "mount": mount, "start": 100}
    outside = {
        **base,
        "ids": [1],
        "parent": 0,
        "pidNamespace": "pid:[19]",
        "network": "net:[60]",
        "stdin": None,
    }
    observer = {
        **base,
        "ids": [6, 1],
        "parent": 1,
        "pidNamespace": "pid:[20]",
        "network": "net:[60]",
        "stdin": "socket:[700]",
    }
    peer = {
        **base,
        "ids": [8, 3],
        "parent": 1,
        "pidNamespace": "pid:[20]",
        "network": "net:[61]",
        "stdin": "socket:[701]",
    }
    java_task = {**peer, "ids": [9], "parent": 1, "stdin": None}
    listener = {"address": "[::1]:4321", "family": "tcp6", "inode": 800}
    live = {
        "pid": 9,
        "task": java_task,
        "listener": listener,
        "javaSha256": java,
        "exe": "/private/jdk/bin/java",
    }
    guard = {
        "format": "proven.iteration.appliance.v1",
        "releaseCredit": False,
        "suite": "endpoint",
        "planSha256": sha,
        "observer": ["/operator/tools/run.py", "endpoint", sha],
        "applianceFiles": helpers,
        "process": process,
        "mount": "row",
        "namespace": mount,
        "finishedNs": 1,
    }
    armed = {
        **profile,
        "stage": "armed",
        "suite": "endpoint",
        "process": process,
        "tasks": [outside, observer, peer],
        "atNs": 2,
    }
    admission = {
        **profile,
        "atNs": 3,
        "observer": {**observer, "ids": [1], "parent": 0},
        "peer": {**peer, "ids": [3], "parent": 0},
        "custody": {"namespace": mount, "mount": "row"},
        "serviceListeners": [],
        "buildListeners": [],
        "server": None,
        "javaExit": None,
        "javaExitObservedNs": None,
    }
    phases = [
        {
            "name": name,
            "sentNs": 4 + 3 * i,
            "receivedNs": 5 + 3 * i,
            "releaseCredit": False,
            "commandSha256": "a" * 64,
            "eventsSha256": "b" * 64,
            "server": {"address": listener["address"], "server_pid": 9, "java_sha256": java},
            "identity": {
                **admission,
                "atNs": 6 + 3 * i,
                "server": live,
                "buildListeners": [listener],
            },
        }
        for i, name in enumerate(t.STEPS[:-1])
    ]
    phases.append(
        {
            "name": "shutdown",
            "sentNs": 16,
            "receivedNs": 18,
            "releaseCredit": False,
            "commandSha256": "a" * 64,
            "drain": {
                "drained": {**admission, "javaExit": [9, 0], "javaExitObservedNs": 17, "atNs": 19},
                "serverObserved": True,
                "onlyObserver": True,
                "peerLogSha256": stderr,
                "releaseCredit": False,
                "atNs": 20,
            },
        }
    )
    closed = {
        **common,
        "stage": "closed",
        "suite": "endpoint",
        "atNs": 21,
        "reaped": [[8, 0], [6, 0]],
    }
    import json

    # Match the independent records decoded from disk, including distinct objects.
    return json.loads(
        json.dumps(
            {
                "guard": guard,
                "armed": armed,
                "closed": closed,
                "admission": admission,
                "transports": phases,
                "plan_sha": sha,
                "plan": plan,
                "helper_pins": helpers,
                "python_sha": python,
                "java_sha": java,
                "stderr_sha": stderr,
            }
        )
    )


class Transition(unittest.TestCase):
    def setUp(self):
        self.ok = sample()

    def change(self, value, *path):
        inputs = copy.deepcopy(self.ok)
        cursor = inputs
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        with self.assertRaises((ValueError, KeyError, TypeError), msg=str(path)):
            t.review(**inputs)

    def test_complete(self):
        result = t.review(**self.ok)
        self.assertIs(result["releaseCredit"], False)
        self.assertEqual(result["address"], "[::1]:4321")
        self.assertTrue(result["orderedExit"])

    def test_ipv4_and_late_shutdown(self):
        for row in self.ok["transports"][:-1]:
            row["server"]["address"] = "127.0.0.1:4321"
            for item in (
                row["identity"]["server"]["listener"],
                row["identity"]["buildListeners"][0],
            ):
                item.update(address="127.0.0.1:4321", family="tcp")
        self.ok["transports"][-1]["drain"]["drained"]["javaExitObservedNs"] = 19
        self.assertEqual(t.review(**self.ok)["serverPid"], 9)

    def test_profile(self):
        self.change(True, "plan", "signed")
        self.change(True, "plan", "loopbackProbe", "releaseCredit")
        self.change("0" * 64, "plan", "loopbackProbe", "tools", "peer.py")
        self.change("0" * 64, "helper_pins", "handoff.py")
        self.change("0" * 64, "java_sha")
        self.change("0" * 64, "python_sha")
        self.change("0" * 64, "stderr_sha")
        self.change("0" * 64, "guard", "planSha256")
        self.change(0, "closed", "releaseCredit")
        self.change(True, "transports", 0, "releaseCredit")

    def test_controls(self):
        self.change("1", "guard", "process", "TracerPid")
        self.change("0", "guard", "process", "NoNewPrivs")
        self.change("0" * 15 + "1", "armed", "tasks", 1, "process", "CapEff")
        self.change("net:[60]", "armed", "tasks", 2, "network")
        self.change("socket:[700]", "armed", "tasks", 2, "stdin")
        self.change("mnt:[51]", "admission", "custody", "namespace")
        self.change(1, "admission", "peer", "parent")
        self.change([1], "admission", "peer", "ids")

    def test_continuity(self):
        for index in range(4):
            path = ("transports", index)
            self.change(101, *path, "identity", "server", "task", "start")
            self.change(0, *path, "identity", "server", "task", "parent")
            self.change(23, *path, "identity", "server", "pid")
            self.change(801, *path, "identity", "server", "listener", "inode")
            self.change(23, *path, "server", "server_pid")
            self.change("[::1]:2345", *path, "server", "address")
            self.change([{}], *path, "identity", "serviceListeners")
            self.change([], *path, "identity", "buildListeners")
            self.change(0, *path, "sentNs")

    def test_shutdown(self):
        self.change(self.ok["transports"][1:], "transports")
        self.change([[6, 0], [8, 0]], "closed", "reaped")
        self.change([[8, 1], [6, 0]], "closed", "reaped")
        self.change(19, "closed", "atNs")
        path = ("transports", -1, "drain")
        self.change(False, *path, "onlyObserver")
        self.change([9, 1], *path, "drained", "javaExit")
        self.change([True, 0], *path, "drained", "javaExit")
        self.change(15, *path, "drained", "javaExitObservedNs")
        self.change([{}], *path, "drained", "buildListeners")


if __name__ == "__main__":
    unittest.main(verbosity=2)
