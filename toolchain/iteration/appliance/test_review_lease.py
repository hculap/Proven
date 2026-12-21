"""In-memory checks on a synthetic guard / enrollment / armed transition."""

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import review_lease as r
import test_lease as v


class Replay(unittest.TestCase):
    def setUp(self):
        plan = copy.deepcopy(v.PLAN)
        plan.update(revision="d" * 40, sdkLockSha256=v.PIN, cliSha256="b" * 64)
        digest = "e" * 64
        task = {
            "ids": [11, 1],
            "mount": "mnt:[500]",
            "pidNamespace": "pid:[600]",
            "network": "net:[700]",
            "start": 15320,
            "process": {"uid": 1001, "gid": 1002},
        }
        guard = {
            "finishedNs": 1,
            "planSha256": v.PIN,
            "applianceFiles": {"lease.py": digest},
            "suite": "endpoint",
            "observer": ["/operator/tools/run.py", "endpoint", v.PIN],
            "inventory": {
                "members": 125,
                **{k: plan[k] for k in ("revision", "sdkLockSha256", "cliSha256")},
            },
            "mount": v.SDK_ROW,
            "namespace": "mnt:[500]",
            "process": task["process"].copy(),
        }
        leased = {
            "format": r.PROFILE,
            "stage": "leased",
            "releaseCredit": False,
            "planSha256": v.PIN,
            "measurement": copy.deepcopy(v.RECORD),
            "sealedMount": v.SEAL_ROW.replace("/mnt/operator", "/operator"),
            "atNs": 4,
            "cold": {
                "argv": ["/sdk/bin/proven", "--operator-measure-sealed-sdk"],
                "environment": {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin"},
                "startNs": 2,
                "stopNs": 3,
                "exit": 0,
                "stdoutSha256": v.SHA,
                "stderrSha256": r.digest(b""),
            },
        }
        armed = {
            "stage": "armed",
            "atNs": 5,
            "tasks": [{}, task, {}],
            "suite": "endpoint",
            "planSha256": v.PIN,
            "pythonSha256": "c" * 64,
        }
        self.data = {
            "guard": guard,
            "leased": leased,
            "armed": armed,
            "plan": plan,
            "plan_sha": v.PIN,
            "lease_sha": digest,
        }

    def reject(self, value, *path):
        inputs = copy.deepcopy(self.data)
        owner = inputs
        for key in path[:-1]:
            owner = owner[key]
        owner[path[-1]] = value
        with self.assertRaises((ValueError, TypeError, KeyError), msg=str(path)):
            r.review(**inputs)

    def test_exact_record(self):
        self.assertEqual(r.review(**self.data)["measurementSha256"], v.SHA)

    def test_process_identity(self):
        self.reject(123, "armed", "tasks", 1, "start")
        self.reject("net:[404]", "armed", "tasks", 1, "network")
        self.reject("pid:[404]", "armed", "tasks", 1, "pidNamespace")
        self.reject(1, "armed", "tasks", 1, "process", "uid")
        self.reject("z" * 64, "armed", "pythonSha256")

    def test_scope_and_order(self):
        self.reject(True, "plan", "signed")
        self.reject(True, "plan", "sealedSdk", "releaseCredit")
        self.reject("a" * 64, "lease_sha")
        self.reject(3, "guard", "finishedNs")
        self.reject(3, "armed", "atNs")

    def test_mount_or_pin(self):
        seal = self.data["leased"]["sealedMount"]
        self.reject(seal.replace("0:56", "0:54"), "leased", "sealedMount")
        self.reject(seal.replace("noexec", "exec"), "leased", "sealedMount")
        self.reject(55, "leased", "measurement", "sdkDevice")
        self.reject("e" * 64, "leased", "measurement", "sdkLockSha256")
        self.reject(5, "guard", "inventory", "members")

    def test_receipt(self):
        self.reject(False, "leased", "cold", "exit")
        self.reject(2, "leased", "cold", "exit")
        self.reject([], "leased", "cold", "argv")
        self.reject("f" * 64, "leased", "cold", "stdoutSha256")
        self.reject("f" * 64, "leased", "cold", "stderrSha256")
        self.reject(8, "leased", "cold", "stopNs")


if __name__ == "__main__":
    unittest.main(verbosity=2)
