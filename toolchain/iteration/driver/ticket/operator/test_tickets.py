"""Private, bounded protocol fixtures. No compiler, live peer or subject execution."""

import contextlib
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).absolute().parent
DRIVER = HERE.parents[1]
sys.path[:0] = [str(p) for p in (HERE, HERE.parent, DRIVER.parent / "appliance", DRIVER.parent / "loopback")]
import actions as a
import derive
import handoff_observer as h
import roster as r
import tickets as t

PILOT = r.parse((DRIVER / "pilot.json").read_bytes())


class Boundaries(unittest.TestCase):
    def test_idle_task_dispositions_are_distinct(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name)
            (path / "cwd").symlink_to(path)
            (path / "children").write_bytes(b"")
            directory = path / "fd"
            directory.mkdir()
            for n in range(3):
                (directory / str(n)).symlink_to(f"pipe:[{n+1}]")
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            other = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                t.between(path, path, fd)
                with self.assertRaisesRegex(ValueError, "name drift"):
                    t.between(path, directory, fd)
                with self.assertRaisesRegex(ValueError, "inode drift"):
                    t.between(path, path, other)
                (path / "children").write_bytes(b"23\n")
                with self.assertRaisesRegex(ValueError, "retained compiler child"):
                    t.between(path, path, fd)
                (path / "children").write_bytes(b"")
                (directory / "3").symlink_to("/tmp/private")
                with self.assertRaisesRegex(ValueError, "count=4") as err:
                    t.between(path, path, fd)
                self.assertNotIn("private", str(err.exception))
            finally:
                os.close(other)
                os.close(fd)


COLD = "87ff9930-e8df-4e84-9dd4-3c627f42b5c6"
FAILURE = b"app/proofs/Lib.antt:9:41: this hole needs evidence\n"


def pair(stack):
    source, sink = os.pipe()
    return stack.enter_context(os.fdopen(source, "rb", buffering=0)), stack.enter_context(
        os.fdopen(sink, "wb", buffering=0)
    )


class Scope(unittest.TestCase):
    def test_exact_published_roster_and_dataflow(self):
        before = PILOT
        projected = {**before, "format": r.FORMAT, "compiler": derive.WORKER}
        self.assertEqual(derive.compare(before, projected), {p: [] for p in r.PHASES})
        self.assertEqual(derive.pins(before), (DRIVER / "action/src/pins.json").read_bytes())
        commands = dict(projected["commands"])
        commands[next(iter(commands))] = ["altered"]
        self.assertRaises(ValueError, derive.compare, before, {**projected, "commands": commands})
        rows = projected["views"]["cold"]["actions"]
        for marker in (r.APP + "hello.rtb", r.APP + "hello", r.APP + "hello.verdict"):
            record = next(x for x in rows if marker in x["outputs"])
            row = {**record, "outputs": {**record["outputs"], marker: ["1" * 64, 1]}}
            view = {
                **projected["views"]["cold"],
                "actions": [row if x is record else x for x in rows],
            }
            table = {**projected, "views": {**projected["views"], "cold": view}}
            self.assertRaises(ValueError, derive.compare, before, table)
        with (
            mock.patch.object(derive, "preflight", return_value={}),
            mock.patch.object(derive.r, "make", return_value=projected),
        ):
            self.assertRaisesRegex(
                ValueError, "unchanged compiler header", derive.candidates, Path("/data")
            )

    def test_distinct_compiler_control_matches_only_its_projection(self):
        raw = (HERE.parent / "pilot.json").read_bytes()
        self.assertEqual(a.sha(raw), a.ROSTER)
        self.assertNotEqual(a.DIRECT, a.ROSTER)
        table = r.parse(raw)
        changes = derive.compare(PILOT, table)
        self.assertEqual([len(changes[p]) for p in r.PHASES], [78, 4, 2, 4, 4])
        self.assertEqual(derive.pins(table), (DRIVER / "action/ticket/pins.json").read_bytes())
        self.assertEqual(a.ROSTER, (DRIVER / "action/ticket/roster.sha256").read_text())
        self.assertEqual(derive.WORKER, (DRIVER / "action/ticket/worker.pin").read_text())
        self.assertRaises(ValueError, derive.compare, table, PILOT)

    def test_exact_appointments(self):
        total = 0
        for phase in r.PHASES:
            for scope in a.scopes(PILOT, phase).values():
                role = scope["role"]
                route = t.route(phase, role)
                if route is None:
                    self.assertTrue(not role or phase == "control")
                    continue
                total += 1
                argv, key = t.ticket_command(PILOT, "repair" if route[0] == 2 else "cold", role)
                self.assertEqual(key, scope["argvSha256"])
                self.assertEqual(argv, [str(a.COMPILER), t.SESSION, *PILOT["commands"][key][1:]])
                self.assertNotIn("--unproved", argv)
                self.assertEqual("--tests" in argv, role == "hello.tests.theorem")
        self.assertEqual(total, 11)
        for role in ("other", "hello.other", "hello.rtb", "hello.verdict"):
            self.assertRaises(ValueError, t.route, "broken", role)
        self.assertRaises(ValueError, t.ticket_command, PILOT, "changed", "hello.verdict")

    def test_sandbox_canonical_and_held(self):
        for value in ("0", "-1", "1/..", "01", "4294967296", "2/", "+1"):
            self.assertRaises(
                ValueError,
                t.number,
                f"{t.BASE}/sandbox/processwrapper-sandbox/{value}/execroot/_main",
            )
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "root"
            folder.mkdir()
            fd = os.open(folder, os.O_DIRECTORY | os.O_RDONLY)
            try:
                t.same_held(fd, folder)
                old = folder.with_name("old")
                folder.rename(old)
                folder.mkdir()
                self.assertRaises(ValueError, t.same_held, fd, folder)
                folder.rmdir()
                folder.symlink_to(old)
                self.assertRaises(ValueError, t.same_held, fd, folder)
            finally:
                os.close(fd)


class Protocol(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(mock.patch.object(t, "BASE", self.root))
        self.stack.enter_context(mock.patch.object(t, "IDLE", self.root / "lanes"))
        self.stack.enter_context(mock.patch.object(t, "TIMEOUT", 2))
        a.create(t.IDLE)
        for role in r.ROLES:
            a.create(t.IDLE / role)

    def simulate(self, number, role, phase, barrier=None, wrong=None):
        with contextlib.ExitStack() as stack:
            cwd = self.root / f"sandbox/processwrapper-sandbox/{number}/execroot/_main"
            cwd.mkdir(parents=True)
            server, client = socket.socketpair()
            for sock in (client, server):
                stack.enter_context(sock)
                sock.settimeout(3)
            inp, writer = pair(stack)
            reader, out = pair(stack)
            diag, err = pair(stack)
            for stream in (reader, diag):
                os.set_blocking(stream.fileno(), False)
            first = "repair" if phase == "repair" else "cold"
            fleet = SimpleNamespace(study=SimpleNamespace(table=PILOT), journal={})
            instance = t.Lane(fleet, first, role)
            stack.callback(os.close, instance.idle)
            fleet.journal[instance.session] = {"steps": []}
            instance.process = SimpleNamespace(stdin=writer, stdout=reader, stderr=diag)
            ticket = t.route(phase, role)[1]
            instance.ticket = ticket - 1
            checks = []

            def current(directory, held, settle=False):
                t.same_held(held, directory)
                checks.append((directory, settle))
                return {"pid": number + 200, "start": 5}

            instance.check = current

            def close(code, errors):
                self.assertEqual(code, 1)
                _, tail = t.wait_io(reader, diag, None, 0, time.monotonic() + 1)
                instance.process = None
                return errors + tail

            instance.close = close
            scope = {"role": role, "argvSha256": instance.key, "exit": int(phase == "broken")}
            nonce = r.sha(f"{role}-{number}".encode())
            permit = {
                "phase": phase,
                "scope": scope,
                "hello": {"cwd": str(cwd), "nonce": nonce},
                "build": COLD,
                "seed": None,
            }
            req = t.request_for(permit, cwd.stat())
            req.update(wrong or {})
            confirm = mock.Mock()
            with ThreadPoolExecutor(max_workers=1) as pool:
                event = pool.submit(instance.execute, permit, server, confirm)
                a.send(client, req)
                if wrong:
                    with self.assertRaises(ValueError):
                        event.result(3)
                    self.assertEqual(confirm.call_count, 0)
                    return
                self.assertTrue(t.select.select([inp], [], [], 2)[0])
                self.assertEqual(
                    inp.read(37), bytes([ticket]) + number.to_bytes(4, "big") + bytes.fromhex(nonce)
                )
                if barrier is not None:
                    barrier.wait(timeout=2)
                out.write(t.frame(b"PA", req))
                entered = a.receive(client)
                self.assertEqual(entered["answer"], t.frame(b"PA", req).hex())
                self.assertEqual(entered["requestSha256"], t.fingerprint(req))
                self.assertEqual(entered["identity"]["pid"], number + 200)
                go = {"kind": "execute", "enterSha256": t.fingerprint(entered), "nonce": nonce}
                a.send(client, go)
                self.assertTrue(t.select.select([inp], [], [], 2)[0])
                self.assertEqual(inp.read(36), t.frame(b"PG", req))
                if phase == "broken":
                    out.write(t.frame(b"PF", req))
                    out.close()
                    err.write(FAILURE)
                    err.close()
                else:
                    out.write(t.frame(b"PV", req))
                result = a.receive(client)
                trace = event.result(3)
            self.assertEqual(
                trace, {"request": req, "entered": entered, "go": go, "result": result}
            )
            self.assertEqual(result["goSha256"], t.fingerprint(go))
            self.assertEqual(confirm.call_count, 3)
            self.assertEqual([x[0] for x in checks[:3]], [instance.home, cwd, cwd])
            self.assertEqual(instance.ticket, ticket)
            self.assertEqual(result["exit"], scope["exit"])
            self.assertEqual(
                bytes.fromhex(result["stderrHex"]), FAILURE if phase == "broken" else b""
            )
            self.assertEqual(
                fleet.journal[instance.session]["steps"][0]["traceSha256"], t.fingerprint(trace)
            )
            if phase == "broken":
                self.assertIsNone(instance.process)
            else:
                self.assertEqual(checks[-1], (instance.home, True))
            return trace

    def test_overlap_with_different_cwd_challenges(self):
        rendezvous = threading.Barrier(2)
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs = [
                pool.submit(self.simulate, index, role, "changed", rendezvous)
                for index, role in enumerate(r.ROLES[:2], 1)
            ]
            left, right = [job.result(6) for job in jobs]
        for field in ("nonce", "inode", "permitSha256", "sandbox"):
            self.assertNotEqual(left["request"][field], right["request"][field])
        self.assertNotEqual(left["go"], right["go"])

    def test_failure_retired_and_repair_fresh(self):
        broken = self.simulate(3, r.ROLES[0], "broken")
        repair = self.simulate(4, r.ROLES[0], "repair")
        self.assertEqual((broken["request"]["ticket"], broken["request"]["generation"]), (3, 1))
        self.assertEqual((repair["request"]["ticket"], repair["request"]["generation"]), (1, 2))
        self.assertNotEqual(broken["result"]["process"]["pid"], repair["result"]["process"]["pid"])

    def test_crossed_request_rejected_without_write(self):
        for n, bad in enumerate(
            [
                {"ticket": 1},
                {"nonce": "a" * 64},
                {"permitSha256": "a" * 64},
                {"sandbox": 1000},
                {"inode": 0},
                {"device": 0},
                {"generation": 2},
                {"other": 1},
            ],
            1,
        ):
            self.simulate(n, r.ROLES[0], "changed", wrong=bad)

    def test_unsolicited_disconnect_stale_and_truncated_frames(self):
        for violation in ("extra", "short", "disconnect", "premature", "oversize"):
            with contextlib.ExitStack() as stack:
                reader, writer = pair(stack)
                diag, err = pair(stack)
                server, client = socket.socketpair()
                for s in (server, client):
                    stack.enter_context(s)
                for stream in (reader, diag):
                    os.set_blocking(stream.fileno(), False)
                if violation == "extra":
                    writer.write(b"x" * 37)
                if violation == "short":
                    writer.close()
                if violation == "disconnect":
                    client.close()
                if violation == "premature":
                    client.sendall(b"x")
                if violation == "oversize":
                    stack.enter_context(mock.patch.object(t, "MAX_ERROR", 10))
                    err.write(b"x" * 11)
                self.assertRaises(
                    ValueError, t.wait_io, reader, diag, server, 36, time.monotonic() + 1
                )
        self.assertRaises(ValueError, t.frame, b"PV", {"ticket": 8, "nonce": "a" * 64})
        self.assertRaises(ValueError, t.frame, b"OK", {"ticket": 1, "nonce": "a" * 64})

    def test_guard_supplements_existing_idle_checks(self):
        observer = object.__new__(h.Peer)
        observer.pid = 2
        observer.pin = "0" * 64
        observer.native = False
        observer.ticket_guard = None
        workers = {k: {"identity": {"pid": index}} for index, k in enumerate(r.ROLES, 4)}
        guard = object.__new__(t.Fleet)
        guard.study = SimpleNamespace(pin=observer.pin, peer=observer)
        guard.snapshot = mock.Mock(return_value=workers)
        with mock.patch.object(h.h, "roster", return_value=[1, 2, 3, 4, 5, 6]) as rows:
            self.assertRaises(ValueError, observer.idle_workers, 3)
            observer.ticket_guard = guard
            self.assertEqual(observer.idle_workers(3), workers)
            self.assertRaises(ValueError, observer.idle_workers, None)
            for roster in ([1, 2, 3, 4, 5], [1, 2, 3, 4, 5, 6, 7], [1, 2, 3, 4, 5, 5]):
                rows.return_value = roster
                self.assertRaises(ValueError, observer.idle_workers, 3)
            rows.return_value = [1, 2, 3, 4, 5, 6]
            observer.native = True
            self.assertRaises(ValueError, observer.idle_workers, 3)

    def test_all_sessions_replay_with_strict_retirement(self):
        import copy
        import uuid

        study = SimpleNamespace(table=PILOT, history={})
        self.stack.enter_context(mock.patch.object(a, "RECEIPTS", self.root / "receipts"))
        self.stack.enter_context(mock.patch.object(a, "snapshot"))
        a.create(a.RECEIPTS)
        journal = {}
        assignments = {}
        last = None
        for num, phase in enumerate(r.PHASES[:-1], 1):
            folder = a.RECEIPTS / phase
            a.create(folder)
            build = str(uuid.uuid4())
            observed = {}
            for index, role in enumerate(r.ROLES):
                if phase == "broken" and role == "hello.verdict":
                    continue
                generation, ticket = t.route(phase, role)
                current = num * 100 + index * 10
                argv, key = t.ticket_command(PILOT, "repair" if generation == 2 else "cold", role)
                scope = a.scopes(PILOT, phase)[key]
                if ticket == 1:
                    ident = str(uuid.uuid4())
                    assignments[(generation, role)] = ident
                    process_id = 200 + index + 10 * generation
                    identity = {
                        "pid": process_id,
                        "start": 5,
                        "session": ident,
                        "argvSha256": t.fingerprint(argv),
                        "compilerSha256": r.COMPILER,
                    }
                    journal[ident] = {
                        "generation": generation,
                        "role": role,
                        "identity": identity,
                        "argv": argv,
                        "startedNs": current - 5,
                        "steps": [],
                    }
                session = journal[assignments[(generation, role)]]
                identity = session["identity"]
                nonce = r.sha(f"{role}-{phase}".encode())
                hello = {
                    "cwd": f"{t.BASE}/sandbox/processwrapper-sandbox/{current}/execroot/_main",
                    "nonce": nonce,
                    "pid": current + 1000,
                    "start": 8,
                    "argvSha256": key,
                }
                permit = a.decision(phase, build, hello, scope, study.history)
                req = t.request_for(permit, SimpleNamespace(st_dev=5, st_ino=current))
                entered = {
                    "kind": "entered",
                    "requestSha256": t.fingerprint(req),
                    "identity": identity,
                    "answer": t.frame(b"PA", req).hex(),
                }
                go = {"kind": "execute", "enterSha256": t.fingerprint(entered), "nonce": nonce}
                proc = {
                    "pid": identity["pid"],
                    "start": 5,
                    "startNs": 1,
                    "stopNs": 3,
                    "elapsedNs": 2,
                    "compiler": str(a.COMPILER),
                    "compilerSha256": r.COMPILER,
                    "observedImage": True,
                }
                code = scope["exit"]
                errors = FAILURE if code else b""
                reply = {
                    "kind": "returned",
                    "goSha256": t.fingerprint(go),
                    "process": proc,
                    "exit": code,
                    "answer": t.frame(b"PF" if code else b"PV", req).hex(),
                    "stderrHex": errors.hex(),
                }
                trace = {"request": req, "entered": entered, "go": go, "result": reply}
                transferable, excluded = a.cache_members(scope)
                receipt = {
                    "format": r.FORMAT,
                    "releaseCredit": False,
                    "phase": phase,
                    "build": build,
                    "nonce": nonce,
                    "process": proc,
                    "scopeSha256": t.fingerprint(scope),
                    "permitSha256": t.fingerprint(permit),
                    "exit": code,
                    "inputsSha256": t.fingerprint(scope["inputs"]),
                    "outputsSha256": t.fingerprint(scope["outputs"]),
                    "transferable": transferable,
                    "excluded": excluded,
                    "ticketSha256": t.fingerprint(trace),
                }
                record = {
                    "hello": hello,
                    "startNs": current,
                    "endNs": current + 6,
                    "ticket": trace,
                    "seed": permit["seed"],
                    "receipt": receipt,
                }
                observed[key] = a.record(folder / (key + ".json"), record)
                step = {
                    "enteredNs": current + 1,
                    "releasedNs": current + 2,
                    "stopNs": current + 4,
                    "traceSha256": t.fingerprint(trace),
                    "stderrSha256": r.sha(errors),
                    "exit": code,
                    "nonce": nonce,
                    "build": build,
                    "phase": phase,
                }
                session["steps"].append(step)
                session["terminal"] = {
                    "requests": ticket,
                    "exit": code,
                    "stderrSha256": r.sha(errors),
                    "stderrBytes": len(errors),
                    "stoppedNs": current + (3 if code else 8),
                }
                last = permit, identity, step, record
            pin = a.record(folder / "accepted.json", {"actions": observed})
            study.history[phase] = {
                "build": build,
                "phase": phase,
                "exit": int(phase == "broken"),
                "receiptSha256": pin,
                "seeds": {
                    role: {"build": build, "phase": phase, "role": role, "receiptSha256": pin}
                    for role in r.ROLES
                }
                if phase in ("cold", "changed")
                else {},
            }
        self.assertEqual(len(journal), 6)
        self.assertEqual(sum(len(s["steps"]) for s in journal.values()), 11)
        t.audit(study, journal)
        permit, ident, step, record = last
        for part, key in (
            ("go", "enterSha256"),
            ("request", "nonce"),
            ("entered", "answer"),
            ("result", "answer"),
        ):
            forged = copy.deepcopy(record)
            forged["ticket"][part][key] = "00"
            self.assertRaises(ValueError, t.verify_step, permit, ident, step, forged)
        for part, key, value in [
            ("terminal", "requests", 1),
            ("terminal", "exit", 0),
            ("terminal", "stderrBytes", 100),
            ("identity", "compilerSha256", "0" * 64),
        ]:
            spoof = copy.deepcopy(journal)
            spoof[assignments[(1, r.ROLES[0])]][part][key] = value
            self.assertRaises(ValueError, t.audit, study, spoof)
        forged = copy.deepcopy(journal)
        forged[assignments[(2, r.ROLES[0])]]["startedNs"] = 1
        self.assertRaises(ValueError, t.audit, study, forged)
        journal.pop(assignments[(2, r.ROLES[0])])
        self.assertRaises(ValueError, t.audit, study, journal)

    def test_reject_retired_or_poisoned_fleet(self):
        guard = object.__new__(t.Fleet)
        guard.lanes = {}
        guard.journal = {}
        guard.poisoned = False
        guard.active = None
        guard.completed = []
        guard.abort()
        for action, args in [(guard.begin, ("cold",)), (guard.snapshot, ()), (guard.complete, ())]:
            self.assertRaises(ValueError, action, *args)


if __name__ == "__main__":
    unittest.main()
