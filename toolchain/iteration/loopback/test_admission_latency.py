"""No SDK execution, process launch, live listener or approval is involved."""

import copy
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
SDK = REPO / "tests/sdk"
sys.path[:0] = [
    str(REPO), str(HERE), str(HERE.parent), str(HERE.parent / "appliance"),
    str(SDK / "iteration"), str(SDK / "developer"), str(SDK), str(REPO / "toolchain/install-checks"),
]

import admission_run
import domain
import rust_receipts
from subjects import APP, BINARY, GUEST, sha
from toolchain.iteration.loopback import admission_profile as profile
from toolchain.iteration.loopback import admission_replay as replay
from toolchain.iteration.loopback import prepare

PIN = "a" * 64
KEY = "00000000-0000-4000-8000-000000000001"
STRICT = b"admission-peer-01\n"
DEV = b"admission-reload-01\n"


def approved(marker):
    paths = [*prepare.NATIVE_TOOLS, *profile.additions(HERE)]
    if marker == DEV:
        paths.append(HERE / "rust_reload.py")
    return {
        "signed": False, "releaseCredit": False, "format": "proven.iteration.v1",
        "session": "gh-2-1", "controller": "b" * 40, "revision": "c" * 40,
        "cliSha256": PIN, "sdkLockSha256": PIN, "inputs": {},
        "loopbackProbe": {
            "format": prepare.PROFILE, "releaseCredit": False, "tools": {p.name: sha(p) for p in paths},
        },
        "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
        **profile.grants(marker),
    }


class Enrollment(unittest.TestCase):
    def test_exact_profiles_and_no_mixed_or_credited_runs(self):
        for marker, mode in ((STRICT, "prove"), (DEV, "dev")):
            plan = approved(marker)
            self.assertTrue(prepare.selected(marker))
            self.assertEqual(profile.enrolled(plan, marker), mode)
            self.assertEqual(plan["rustPeer"]["project"], "admission")
            self.assertEqual("reload" in plan, marker == DEV)
            self.assertEqual(plan["admissionLatency"]["intentSha256"], domain.INTENT)
            self.assertFalse({"peer.py", "graph_wire.py"} & plan["loopbackProbe"]["tools"].keys())
            for wrong in (marker.strip(), marker.upper(), marker + b"\n", marker.replace(b"01", b"02")):
                self.assertRaises(ValueError, prepare.selected, wrong)
            self.assertRaises(ValueError, profile.enrolled, plan, DEV if marker == STRICT else STRICT)
            for key, value in (("warmGraphProto", {}), ("rattleTicket", {}), ("rattleAction", {}),
                               ("signed", True), ("releaseCredit", 0), ("grant", None)):
                self.assertRaises(ValueError, profile.enrolled, {**plan, key: value}, marker)
            for key in ("admissionLatency", "rustPeer", "sealedSdk", "loopbackProbe"):
                altered = copy.deepcopy(plan)
                altered[key]["releaseCredit"] = 0
                self.assertRaises(ValueError, profile.enrolled, altered, marker)
            for key, value in (("project", "hello"), ("argv", []), ("intentSha256", PIN), ("mode", "build")):
                altered = copy.deepcopy(plan)
                altered["admissionLatency"][key] = value
                self.assertRaises(ValueError, profile.enrolled, altered, marker)
            for tool in plan["loopbackProbe"]["tools"]:
                altered = copy.deepcopy(plan)
                del altered["loopbackProbe"]["tools"][tool]
                self.assertRaises(ValueError, profile.enrolled, altered, marker)

    def test_native_command_has_the_original_approved_cwd_and_no_new(self):
        for mode, args in (("dev", ["dev"]), ("prove", ["prove", "--strict"])):
            with tempfile.TemporaryDirectory() as root:
                fake = SimpleNamespace(mode=mode, resident=False, lock=PIN,
                                       environment=lambda grant: replay.core.ENV.copy())
                clock = admission_run.Live(Path(root), fake, None, {}, PIN, None)
                request = clock.run("sample", [*args, "--json"])
                self.assertEqual(request.argv, [str(BINARY), *args, "--app", str(APP), "--json"])
                self.assertEqual(request.cwd, GUEST)
                self.assertEqual({k: v for k, v in request.env.items() if k.startswith("PROVEN_")},
                                 {"PROVEN_SEALED_SDK": "1"})
                self.assertRaises(ValueError, clock.run, "sample", ["new", "my-api", "--json"])

    def test_default_fresh_full_json_graph_and_exact_publication(self):
        for role in ("graph", "upstream", "program"):
            guest = rust_receipts.argv(role, KEY, project="admission")
            self.assertEqual(guest, replay.q.argv(role, KEY, project="admission"))
            if role != "upstream":
                self.assertNotEqual(guest, rust_receipts.argv(role, KEY))
            self.assertIn(f"--invocation_id={KEY}", guest)
            self.assertIn(f"--build_event_json_file=/work/broker/requests/{KEY}/events.jsonl", guest)
            if role == "graph":
                self.assertEqual(guest[-1], "deps(//app:admission)")
                self.assertIn("--output=jsonproto", guest)
                self.assertIn("--include_commandline", guest)
                self.assertIn("--include_param_files", guest)
                self.assertIn(f"--output_file=/work/broker/requests/{KEY}/program.json", guest)
            if role == "program":
                self.assertEqual(guest[-1], "//app:admission")
        for reader in (rust_receipts, replay.q):
            self.assertRaises(ValueError, reader.argv, "graph", KEY, project="admission", proto=True)
            self.assertRaises(ValueError, reader.argv, "graph", KEY, project="runtime")
        self.assertNotEqual(replay.h.ADMISSION_HOLE, replay.q.HOLE)
        self.assertNotEqual(replay.h.ADMISSION_GRAPH, replay.h.GRAPH)
        self.assertEqual(len(set(replay.h.ADMISSION.values())), 4)


class Service(unittest.TestCase):
    def setUp(self):
        self.owner = {"start": 2, "parent": 0, "ids": [1], "network": "net:[10]", "stdin": "socket:[30]"}
        self.task = {**self.owner, "ids": [20], "start": 10, "parent": 8, "stdin": None}
        self.listener = {"address": "127.0.0.1:8080", "inode": 35, "family": "tcp"}
        self.first = {
            "before": {"pid": 20}, "service": {"task": self.task, "listener": self.listener},
            "completedNs": 91, "atNs": 92,
        }
        self.records = [{"action": {"kind": "http", "folder": "wire-edited/0"},
                         "observation": self.first}]

    def read(self, dev=True, processes=None, sockets=None):
        clock = SimpleNamespace(records=self.records)
        return replay.first_request(
            clock, "edited", {"data": {"servicePid": 20} if dev else {}},
            {"pid": 8, "task": {"start": 5}}, self.owner, processes or set(), sockets or set(), dev,
            {"servicePid": 20 if dev else None, "stopNs": 100 if dev else 65},
            {"physical": {"receivedNs": 80}, "observerDoneNs": 70},
        )

    def test_timed_service_must_be_current_and_owned(self):
        self.assertEqual(self.read(), (20, [self.listener]))
        self.assertRaises(ValueError, self.read, processes={20})
        self.assertRaises(ValueError, self.read, sockets={35})
        for row, key, wrong in (
            (self.task, "parent", 1), (self.task, "network", "net:[11]"), (self.task, "start", 4),
            (self.task, "ids", [18]), (self.listener, "address", "127.0.0.1:8081"),
            (self.first, "completedNs", 79), (self.first, "atNs", 101),
        ):
            value = row[key]
            row[key] = wrong
            self.assertRaises(ValueError, self.read)
            row[key] = value

    def test_strict_listener_only_after_terminal_window_and_review(self):
        self.task["parent"] = 1
        listen = {"startNs": 78, "atNs": 85, "pid": 20}
        self.records.insert(0, {"action": {"kind": "listen", "name": "listener-edited"},
                                "observation": listen})
        self.assertEqual(self.read(False), (20, []))
        for start in (60, 69, 87):
            listen["startNs"] = start
            self.assertRaises(ValueError, self.read, False)


if __name__ == "__main__":
    unittest.main()
