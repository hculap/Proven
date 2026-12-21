"""Offline-only. The pilot binary and guest processes are never executed."""

import copy
import os
import socket
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).absolute().parent
DRIVER = HERE.parents[1]
sys.path[:0] = [str(p) for p in (HERE, HERE.parent, DRIVER.parent / "appliance", DRIVER.parent / "loopback")]
import actions as a
import roster as r

COLD = "d2cc5421-127c-44fa-a0e9-c04f348ec641"
CHANGED = "8aae92ad-3ecf-4ee2-8178-6b1e3889e139"
ROOT = Path("/data")
LEGACY_RELAY = "715fe9e59994a479520c1e680e929ff2950c0e77b20d58396e09fc6db3eb70c9"


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = (DRIVER / "pilot.json").read_bytes()
        assert a.sha(data) == a.DIRECT
        cls.roster = r.parse(data)

    def test_graph_commands_events_and_every_record(self):
        for phase in r.PHASES:
            graph = ROOT / (phase + "-graph") / "program.json"
            self.assertEqual(a.sha(graph.read_bytes()), r.GRAPH)
            for name in (phase, phase + "-graph"):
                folder = ROOT / name
                ev = (folder / "events.jsonl").read_bytes()
                cmd = (folder / "command.json").read_bytes()
                first = r.parse(ev.splitlines()[0])["started"]
                key = first["uuid"]
                jvm = int(first["serverPid"])
                a.check_events(ev, name, key, jvm)
                a.check_command(cmd, name, key)
                self.assertRaises(ValueError, a.check_events, ev, name, key, jvm + 1)
                self.assertRaises(
                    ValueError, a.check_command, cmd.replace(b"--jobs=4", b"--jobs=1"), name, key
                )
                self.assertRaises(
                    ValueError,
                    a.check_command,
                    cmd.replace(b"checked=off", b"checked=on"),
                    name,
                    key,
                )
            raw = (ROOT / phase / "spawns.json").read_bytes()
            r.match(self.roster, phase, raw, LEGACY_RELAY, 1370)
            for scope in a.scopes(self.roster, phase).values():
                files, excluded = a.cache_members(scope)
                self.assertEqual(bool(files), scope["role"] in r.ROLES)
                self.assertEqual(
                    bool(excluded),
                    phase in ("changed", "repair") and scope["role"] == "hello.verdict",
                )
                self.assertNotIn("judged", files)

    def test_new_driver_and_refuse_changed_action_records(self):
        raw = (ROOT / "changed/spawns.json").read_bytes()
        rows = list(r.spawns(raw))
        f = lambda record: a.encode(record)
        made = copy.deepcopy(rows)
        new = r.sha(b"pilot")
        for row in made:
            for file in row["inputs"]:
                if file["path"] == r.DRIVER:
                    file["digest"].update({"hash": new, "sizeBytes": "5"})
        r.match(self.roster, "changed", b"\n".join(map(f, made)), new, 5)
        for subset in (rows[:-1], rows + [rows[0]]):
            self.assertRaises(
                ValueError,
                r.match,
                self.roster,
                "changed",
                b"\n".join(map(f, subset)),
                LEGACY_RELAY,
                1370,
            )
        first = next(row for row in rows if row["mnemonic"] == "RattleTheorem")

        def attempt(path, val):
            row = copy.deepcopy(first)
            base = row
            for key in path[:-1]:
                base = base[key]
            base[path[-1]] = val
            changed = b"\n".join(f(row if piece is first else piece) for piece in rows)
            self.assertRaises(
                (ValueError, KeyError), r.match, self.roster, "changed", changed, LEGACY_RELAY, 1370
            )

        for path, value in [
            (["cacheHit"], True),
            (["exitCode"], 1),
            (["runner"], "linux-sandbox"),
            (["inputs", 0, "digest", "hash"], "0" * 64),
            (["inputs", 0, "path"], "../alias"),
            (["inputs", 0, "symlinkTargetPath"], "/elsewhere"),
            (["commandArgs", 1], "verdict"),
            (["commandArgs", 3], "other"),
            (["targetLabel"], "//app:other"),
            (["actualOutputs", 0, "digest", "hash"], "1" * 64),
            (["listedOutputs", 0], "substitute"),
            (["environmentVariables", 0, "value"], "different"),
        ]:
            attempt(path, value)
        self.assertRaises(ValueError, r.match, self.roster, "changed", raw, new, 5)
        self.assertRaises(ValueError, r.match, self.roster, "control", raw, LEGACY_RELAY, 1370)
        self.assertRaises(ValueError, r.parse, b'{"a":1,"a":2}')

    def test_checked_logic_shell_recognition(self):
        with (ROOT / "cold/spawns.json").open("rb") as stream:
            rows = [row for row in r.spawns(stream.read()) if row["mnemonic"] == "RattleLogic"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual(r.args(row)[0], r.DRIVER)
            self.assertTrue(r.classify(row)["primary"] in (r.LOGIC, r.LINUX))
            row["commandArgs"][2] += "\necho extra"
            self.assertRaises(ValueError, r.args, row)

    def test_receipt_must_be_exact(self):
        key, scope = next(
            (k, s)
            for k, s in a.scopes(self.roster, "changed").items()
            if s["role"] == "hello.verdict"
        )
        permit = {
            "hello": {"pid": 55, "start": 5, "nonce": "f" * 64, "argvSha256": key},
            "phase": "changed",
            "scope": scope,
            "build": CHANGED,
            "graphSha256": r.GRAPH,
            "seed": None,
        }
        transferable, excluded = a.cache_members(scope)
        done = {
            "format": r.FORMAT,
            "releaseCredit": False,
            "phase": "changed",
            "build": CHANGED,
            "nonce": "f" * 64,
            "process": {
                "pid": 56,
                "start": 6,
                "startNs": 1,
                "stopNs": 3,
                "elapsedNs": 2,
                "compiler": str(a.COMPILER),
                "compilerSha256": r.COMPILER,
                "observedImage": True,
            },
            "scopeSha256": a.sha(a.encode(scope)),
            "permitSha256": a.sha(a.encode(permit)),
            "exit": 0,
            "inputsSha256": a.sha(a.encode(scope["inputs"])),
            "outputsSha256": a.sha(a.encode(scope["outputs"])),
            "transferable": transferable,
            "excluded": excluded,
        }
        done["process"]["start"] = 3
        trace = {
            "request": {"permitSha256": a.sha(a.encode(permit))},
            "result": {"process": done["process"], "exit": 0},
        }
        done["ticketSha256"] = a.sha(a.encode(trace))
        a.validate_done(permit, done, trace)
        self.assertRaises(ValueError, a.validate_done, permit, done)
        for field in (
            "exit",
            "nonce",
            "inputsSha256",
            "outputsSha256",
            "releaseCredit",
            "scopeSha256",
            "permitSha256",
            "excluded",
            "ticketSha256",
        ):
            self.assertRaises(
                ValueError, a.validate_done, permit, {**done, field: "tampered"}, trace
            )
        self.assertRaises(
            ValueError,
            a.validate_done,
            permit,
            {**done, "process": {**done["process"], "pid": 55}},
            trace,
        )

    def test_previous_success_and_digest_only_exclusions(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            seeds = folder / "seeds"
            app = folder / "app"
            role = "hello.verdict"
            name = role + ".cache"
            paths = {
                "Program.oantt": b"input",
                "records/Program.decls.oantt": b"declaration",
                "judged": b"judgment",
            }
            for d in [app, app / name, app / name / "records", seeds, seeds / COLD]:
                a.create(d)
            for key, value in paths.items():
                a.write(app / name / key, value)
            scope = {
                "role": role,
                "primary": r.APP + role,
                "exit": 0,
                "outputs": {r.APP + name + "/" + k: [a.sha(v), len(v)] for k, v in paths.items()},
            }
            pin = a.sha(b"successful")
            seed = a.stage(seeds / COLD, "cold", COLD, pin, scope, app)
            self.assertFalse((seeds / COLD / name / "judged").exists())
            self.assertEqual(seed["excluded"], {"judged": [a.sha(b"judgment"), 8]})
            before = {
                "phase": "cold",
                "build": COLD,
                "receiptSha256": pin,
                "exit": 0,
                "seeds": {role: seed},
            }
            with mock.patch.object(a, "SEEDS", seeds):

                def issue(phase="changed", state=before, subject=scope):
                    return a.decision(phase, CHANGED, {}, subject, {"cold": state})

                self.assertEqual(issue()["seed"], seed)
                self.assertIsNone(issue("control")["seed"])
                self.assertIsNone(issue(subject={"role": ""})["seed"])
                for key, val in (
                    ("exit", 1),
                    ("phase", "broken"),
                    ("receiptSha256", a.sha(b"other")),
                    ("build", CHANGED),
                ):
                    self.assertRaises(ValueError, issue, state={**before, key: val})
                old = seeds / COLD / name / "Program.oantt"
                old.rename(folder / "old")
                a.write(old, b"input")
                self.assertRaises(ValueError, issue)
                old.unlink()
                old.symlink_to(folder / "old")
                self.assertRaises(ValueError, issue)
            self.assertRaises(ValueError, a.stage, seeds, "broken", COLD, pin, scope, app)
            for bad in ["fault", "records/elsewhere.oantt", "../../../other.oantt", "verdict"]:
                extra = {
                    **scope,
                    "outputs": {**scope["outputs"], r.APP + name + "/" + bad: ["0" * 64, 1]},
                }
                self.assertRaises(ValueError, a.cache_members, extra)

    def test_live_bazel_client_shape(self):
        with tempfile.TemporaryDirectory() as work:
            proc = Path(work)
            peer = SimpleNamespace(pid=2, peer={"network": "b", "mount": "m", "pidNamespace": "n"})
            procfs = proc / "2/task/2"
            procfs.mkdir(parents=True)
            kids = procfs / "children"
            kids.write_text("6 ")
            client = proc / "6"
            client.mkdir()
            (client / "cwd").symlink_to(a.MODULE)
            (client / "exe").symlink_to("/sdk/bin/bazel")
            argv = a.pilot_command("changed", CHANGED)
            (client / "cmdline").write_bytes(("\0".join(argv) + "\0").encode())
            row = {"parent": 2, "ids": [6], **peer.peer}
            with (
                mock.patch.object(a, "PROC", proc),
                mock.patch.object(os.path, "samefile", return_value=True),
            ):
                task = lambda n: row
                self.assertEqual(a.live_build(peer, "changed", CHANGED, task), row)
                self.assertRaises(ValueError, a.live_build, peer, "cold", CHANGED, task)
                row["network"] = "other"
                self.assertRaises(ValueError, a.live_build, peer, "changed", CHANGED, task)
                row["network"] = "b"
                kids.write_text("6 7")
                self.assertRaises(ValueError, a.live_build, peer, "changed", CHANGED, task)

    def test_history_recheck_detects_changed_records(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            seeds = root / "seeds"
            receipts = root / "receipts"
            folder = receipts / "cold"
            for d in (seeds, receipts, folder):
                a.create(d)
            study = object.__new__(a.Study)
            key = a.sha(b"invocation")
            path = folder / (key + ".json")
            pin = a.record(path, {"row": "observed"})
            content = {
                "actions": {key: pin},
                "previousSha256": None,
                "build": COLD,
                "phase": "cold",
            }
            last = a.record(folder / "accepted.json", content)
            study.journal = last
            study.history = {"cold": {"seeds": {}, "build": COLD, "receiptSha256": last}}
            with mock.patch.object(a, "SEEDS", seeds), mock.patch.object(a, "RECEIPTS", receipts):
                study.recheck()
                a.create(seeds / "other")
                self.assertRaises(ValueError, study.recheck)
                (seeds / "other").rmdir()
                path.unlink()
                a.record(path, {"row": "changed"})
                self.assertRaises(ValueError, study.recheck)

    @mock.patch.object(a, "ROSTER", a.sha(b"independent-measurement"))
    def test_profile_and_frames(self):
        pin = a.sha(b"adapter")
        p = {
            "format": "proven.iteration.v1",
            "signed": False,
            "releaseCredit": False,
            "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
            "loopbackProbe": {
                "format": "proven.loopback-probe.v1",
                "releaseCredit": False,
                "tools": {
                    n: pin
                    for n in (
                        "run.py",
                        "peer.py",
                        "handoff_observer.py",
                        "actions.py",
                        "roster.py",
                        "tickets.py",
                    )
                },
            },
            "inputs": {
                "experiment.txt": a.sha(b"ticket-02\n"),
                "observed": pin,
                "worker": r.COMPILER,
                "pilot.json": a.ROSTER,
            },
            "rattleTicket": a.profile(pin),
        }
        a.check_plan(p, pin)
        with mock.patch.object(a, "ROSTER", a.DIRECT):
            self.assertRaises(ValueError, a.check_plan, p, pin)
        self.assertRaises(
            ValueError, a.check_plan, {**p, "inputs": {**p["inputs"], "worker": a.PRISTINE}}, pin
        )
        self.assertRaises(
            ValueError,
            a.check_plan,
            {**p, "inputs": {**p["inputs"], "experiment.txt": a.sha(b"action-01\n")}},
            pin,
        )
        for k, v in [
            ("signed", True),
            ("releaseCredit", True),
            ("rustPeer", None),
            ("rattleAction", None),
            ("rattleTicket", {}),
        ]:
            self.assertRaises(ValueError, a.check_plan, {**p, k: v}, pin)
        for k in p["rattleTicket"]:
            self.assertRaises(
                ValueError,
                a.check_plan,
                {**p, "rattleTicket": {**p["rattleTicket"], k: "different"}},
                pin,
            )
        sock, peer = socket.socketpair()
        with sock, peer:
            a.send(sock, {"sample": "x"})
            self.assertEqual(a.receive(peer), {"sample": "x"})
            for bad in [b"{}", b'{"x":1,"x":1}', b" { }"]:
                sock.sendall(len(bad).to_bytes(4, "big") + bad)
                if bad == b"{}":
                    self.assertEqual(a.receive(peer), {})
                else:
                    self.assertRaises(ValueError, a.receive, peer)
            sock.sendall((a.BOUND + 1).to_bytes(4, "big"))
            self.assertRaises(ValueError, a.receive, peer)
        for bad in (uuid.UUID(int=0), COLD.upper(), "random"):
            self.assertRaises(ValueError, a.valid_uuid, bad)


if __name__ == "__main__":
    unittest.main()
