"""Inert replay controls. No SDK, verifier, user namespaces or server required."""

import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import replay

sys.path.insert(0, str(HERE.parents[2] / "tests/sdk/iteration"))
import audit  # noqa: F401 - establish the independent operator's import roster
from observe import Clock

PLAN = "a" * 64
HELPERS = {k: "3" * 64 for k in ("setpriv", "enter.py", "guard.py", "inventory.py")}
INVENTORY = {
    "files": 4,
    "links": 1,
    "directories": 2,
    "members": 7,
    "inventorySha256": "1" * 64,
    "cliSha256": "2" * 64,
    "sdkLockSha256": "4" * 64,
    "revision": "5" * 40,
}
GIB = 1 << 30


class Controls(unittest.TestCase):
    def setUp(self):
        self.size = {
            "startedNs": 2,
            "inventory": {**INVENTORY, "pageBytes": 5 * 4096, "fileBytes": 1234},
            "budget": {
                "fits": True,
                "inodes": 4103,
                "reserveBytes": 4 * GIB + 4103 * 4096,
                "sizeBytes": (64 << 20) + 5 * 4096,
                "availableBytes": 5 * GIB,
                "swapFreeBytes": 0,
                "workFreeBytes": 4 * GIB,
                "resultFreeBytes": GIB,
                "sharedDisk": True,
            },
        }
        self.record = {
            **deepcopy(self.size),
            "copyStartedNs": 3,
            "sealedNs": 4,
            "finishedNs": 5,
            "format": "proven.iteration.appliance.v1",
            "releaseCredit": False,
            "suite": "endpoint",
            "planSha256": PLAN,
            "namespace": "mnt:[2352]",
            "observer": ["/operator/tools/run.py", "endpoint", PLAN],
            "applianceFiles": HELPERS.copy(),
            "mount": "52 21 0:80 / /sdk ro,nosuid,nodev,relatime unbindable - tmpfs tmpfs ro,size=1g",
            "process": {
                "uid": 1001,
                "gid": 1002,
                "NoNewPrivs": "1",
                "TracerPid": "0",
                **{
                    k: "0" * 16
                    for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
                },
            },
        }

    def check(self, row, size):
        replay.check(
            row,
            size,
            "endpoint",
            PLAN,
            INVENTORY,
            {"startNs": 1, "endNs": 8},
            6,
            HELPERS,
        )

    def test_coherent(self):
        self.check(self.record, self.size)

    def test_rebound_false_budget(self):
        for k, v in (
            ("availableBytes", 1),
            ("inodes", True),
            ("reserveBytes", 0),
            ("workFreeBytes", 3 * GIB),
            ("resultFreeBytes", 1),
            ("sizeBytes", GIB),
            ("swapFreeBytes", -1),
            ("sharedDisk", 1),
            ("fits", False),
        ):
            with self.subTest(k=k), self.assertRaises(ValueError):
                row, size = deepcopy(self.record), deepcopy(self.size)
                row["budget"][k] = size["budget"][k] = v
                self.check(row, size)

    def test_rebound_wrong_inventory(self):
        for k, v in (
            ("files", 3),
            ("links", 2),
            ("pageBytes", 0),
            ("fileBytes", GIB),
            ("revision", "0" * 40),
        ):
            with self.subTest(k=k), self.assertRaises(ValueError):
                row, size = deepcopy(self.record), deepcopy(self.size)
                row["inventory"][k] = size["inventory"][k] = v
                self.check(row, size)

    def test_setup_gaps(self):
        for k, v in (
            ("process", {**self.record["process"], "CapBnd": "0" * 15 + "1"}),
            ("process", {**self.record["process"], "uid": 0}),
            ("namespace", "mnt:[0]"),
            ("finishedNs", 7),
            ("sealedNs", 3),
            ("startedNs", False),
            ("applianceFiles", {}),
            ("releaseCredit", True),
            ("observer", []),
            ("planSha256", "9" * 64),
            ("suite", "prove"),
        ):
            with self.subTest(k=k), self.assertRaises(ValueError):
                self.check({**self.record, k: v}, self.size)
        for word, sub in (
            ("ro,", "rw,"),
            ("ro,size", "rw,size"),
            ("nodev", "noexec"),
            ("unbindable", "shared:1"),
            ("/sdk", "/copy"),
            ("tmpfs", "overlay"),
        ):
            with self.subTest(word=word), self.assertRaises(ValueError):
                self.check(
                    {**self.record, "mount": self.record["mount"].replace(word, sub)},
                    self.size,
                )

    def test_unrelated_commands_cannot_inherit_the_profile(self):
        for resident in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                fixture = SimpleNamespace(
                    resident=resident, environment=lambda grant: {}
                )
                clock = Clock(Path(tmp), fixture, live=True)
                for command in ("dev", "check", "build", "prove", "report"):
                    proc = clock.run(command, [command, "--json"])
                    selected = resident and command == "dev"
                    self.assertEqual(
                        proc.env, {"PROVEN_RESIDENT_SDK": "1"} if selected else {}
                    )


if __name__ == "__main__":
    unittest.main()
