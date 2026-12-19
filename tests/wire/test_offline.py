"""Checks of the independent test code only. No product or test server runs."""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "wire"

from . import corpus as c
from . import launch
from .local import Artifact, Log, Session, Stale, now, receive, sockets
from .oracle import INITIAL, LIMIT, Decision, decide, exact_witness, history, witnesses
from .response import Mismatch, check_response
from .suites import _expiry

ROOT = Path(__file__).resolve().parent


class LaunchTests(unittest.TestCase):
    def test_inheritance(self):
        old = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGPIPE])
        try:
            with self.assertRaisesRegex(OSError, "SIGPIPE"):
                launch.inherited_mask()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old)

    def test_launch_observation(self):
        # A short-lived child gives real Linux observations without a server.
        with subprocess.Popen(
            ["/bin/sleep", "5"], stdin=subprocess.DEVNULL, env={},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, restore_signals=False,
        ) as child:
            try:
                status = launch.observed(child.pid)
                launch.check(status)
                for key, value in [("TracerPid", "1"), ("Threads", "2"),
                                   ("SigIgn", "0"), ("SigBlk", "1000")]:
                    with self.subTest(key=key):
                        bad = dict(status, process={**status["process"], key: value})
                        with self.assertRaises(OSError):
                            launch.check(bad)
            finally:
                child.terminate()


class OracleTests(unittest.TestCase):
    def test_domain_and_mutation_witnesses(self):
        decisions = list(witnesses())
        self.assertEqual(len(decisions), 26)
        by_input = {
            (v["operationId"], v["before"], v["id"], v.get("quantity")): v["expected"] for v in decisions
        }
        self.assertEqual(len(by_input), len(decisions))
        for stock, item, q, code, new in (
            (INITIAL, 1, 3, 200, (7, 4)),
            (INITIAL, 1, 10, 200, (0, 4)),
            (INITIAL, 2, 5, 409, INITIAL),
            (INITIAL, 3, 1, 404, INITIAL),
            ((0, LIMIT), 2, LIMIT, 200, (0, 0)),
        ):
            expected = by_input[("reserve", stock, item, q)]
            self.assertEqual((expected["status"], expected["stock"]), (code, new))
        witness = exact_witness()
        self.assertEqual(witness["expected"]["stock"], (7, 4))
        self.assertEqual(witness["mutantStock"], (10, 4))
        self.assertEqual(witness["violatedEquality"], {"left": 13, "right": 10})

    def test_sampled_state_equations_and_eligibility(self):
        amounts = (0, 1, 2, 4, 10, LIMIT - 1, LIMIT)
        for stock in itertools.product(amounts, repeat=2):
            for item in (1, 2, 3, 65535):
                read = decide(stock, "get_inventory", item)
                self.assertEqual(read.stock, stock)
                for q in (1, 2, 3, 4, 10, 11, LIMIT - 1, LIMIT):
                    write = decide(stock, "reserve", item, q)
                    eligible = decide(stock, "can_reserve", item, q)
                    self.assertEqual(eligible.stock, stock)
                    self.assertTrue(write.entered and eligible.entered and read.entered)
                    if item > 2:
                        self.assertEqual(write, Decision(404, {"error": "unknown_product"}, stock, True))
                        self.assertEqual(read, write)
                        self.assertEqual(eligible, write)
                        continue
                    old = stock[item - 1]
                    self.assertEqual(read.body, {"id": item, "available": old})
                    self.assertEqual(eligible.body, {"id": item, "can_reserve": q <= old})
                    self.assertEqual(write.status == 200, q <= old)
                    if write.status == 200:
                        new = write.stock[item - 1]
                        self.assertTrue(0 <= new <= LIMIT)
                        self.assertEqual(new + q, old)
                        self.assertEqual(write.stock[2 - item], stock[2 - item])
                        self.assertEqual(write.body, {"id": item, "reserved": q, "available": new})
                    else:
                        self.assertEqual(write, Decision(409, {"error": "insufficient_stock"}, stock, True))

    def test_reject_invalid_values_and_shape_before_lookup(self):
        invalid = Decision(422, {"error": "invalid_input"}, INITIAL, False)
        for op in ("reserve", "can_reserve"):
            for value in (None, True, 0, -1, 1.0, LIMIT + 1, 10**100):
                self.assertEqual(decide(INITIAL, op, 3, value), invalid)
                self.assertEqual(decide(INITIAL, op, value, 1), invalid)
            self.assertEqual(decide(INITIAL, op, 1, 1, complete=False), invalid)
            self.assertEqual(decide(INITIAL, op, 65536, 1), invalid)
        for item in (None, True, 0, 65536):
            self.assertEqual(decide(INITIAL, "get_inventory", item), invalid)
        with self.assertRaises(ValueError):
            decide((0, LIMIT + 1), "reserve", 1, 1)

    def test_exact_history(self):
        seq = list(history())
        self.assertEqual(len(seq), 1000)
        self.assertEqual(
            [(i, q) for _, i, q, _ in seq],
            [(1, None), (1, 1), (1, None), (2, None), (2, 1), (2, None), (1, 0), (3, 1), (1, None), (2, None)]
            * 100,
        )
        self.assertEqual(
            Counter(d.status for op, _, _, d in seq if op == "reserve"),
            {200: 14, 409: 186, 422: 100, 404: 100},
        )
        self.assertEqual(seq[-1][-1].stock, (0, 0))

    def test_journey(self):
        stock = INITIAL
        calls = list(c.journey(b"{}\n"))
        self.assertEqual([x.status for x in calls], [200, 200, 200, 409, 404, 422, 200, 409, 200, 200, 200])
        for case in calls[2:9]:
            body = json.loads(case.wire.split(b"\r\n\r\n")[1])
            result = decide(stock, "reserve", body["id"], body["quantity"])
            self.assertEqual(result, Decision(case.status, case.body, case.stock, case.entered))
            stock = result.stock
        self.assertEqual(stock, (0, 0))


class Vectors(unittest.TestCase):
    def test_lengths_and_extremes(self):
        self.assertEqual(len(c.GOOD), 21)
        for case in c.boundaries():
            head, body = case.wire.split(b"\r\n\r\n")
            size = int(case.name.split("-")[-1])
            measured = len(head) + 4 if case.name.startswith("headers-") else len(body)
            self.assertEqual(measured, size)
            if case.name == "maxima-1024":
                self.assertEqual((len(head) + 4, len(body)), (8192, 1024))
                self.assertEqual(json.loads(body), {"id": 1, "quantity": 3})
            expected = 400 if case.name.startswith("get-body-") else {8193: 431, 1025: 413}.get(measured, 200)
            self.assertEqual(case.status, expected)
        for case in c.corpus():
            if case.operation == "reserve":
                head, body = case.wire.split(b"\r\n\r\n")
                lengths = [
                    x.split(b":", 1)[1]
                    for x in head.lower().split(b"\r\n")
                    if x.startswith(b"content-length:")
                ]
                self.assertEqual([int(x) for x in lengths], [len(body)], case.name)
                self.assertLessEqual(len(body), 1024, case.name)
                if case.name == "fields-max-token":
                    self.assertEqual(len(body), 1024)

    def test_vector_inventory(self):
        for extension, size in ((False, 172), (True, 171)):
            cases = list(c.corpus(extension))
            self.assertEqual(len(cases), size)
            vectors = {x.name: x for x in cases}
            self.assertEqual(len(vectors), len(cases))
            self.assertIn("maxima-1024", vectors)
            self.assertEqual(
                [vectors[f"path-{i}"].status for i in (0, 1, 2, 3, 65535, 65536)],
                [422, 200, 200, 404, 404, 422],
            )
            self.assertEqual(
                [vectors[f"quantity-{q}"].status for q in (-1, 0, 1, 9, 10, 11, LIMIT, LIMIT + 1)],
                [422, 422, 200, 200, 200, 409, 409, 422],
            )
            self.assertEqual({x.body["error"] for x in cases if x.status != 200}, set(c.CODES))
            for x in cases:
                if x.status != 200:
                    self.assertEqual(x.stock, INITIAL)
                    self.assertEqual(x.entered, x.body["error"] in {"unknown_product", "insufficient_stock"})

    def test_owner_confirmed_precedence(self):
        vectors = {x.name: x for x in c.corpus()}
        for name in (
            "get-body-1024",
            "get-body-1025",
            "framing-duplicate-media",
            "framing-unequal-media",
            "framing-duplicate-media-get",
            "framing-missing-host-before-escape",
        ):
            self.assertEqual((vectors[name].status, vectors[name].body), (400, {"error": "bad_request"}))
            self.assertEqual(vectors[name].trace, b"PROVEN_TRACE - 0 0 0\n")
        self.assertEqual(vectors["no-length-escape"].status, 411)
        for name in ("escape-health", "escape-inventory", "escape-reserve", "path-token-%31"):
            self.assertEqual((vectors[name].status, vectors[name].body), (422, {"error": "invalid_input"}))
            self.assertEqual(
                vectors[name].trace,
                (
                    b"PROVEN_TRACE get_inventory 0 0 0\n"
                    if name == "path-token-%31"
                    else b"PROVEN_TRACE - 0 0 0\n"
                ),
            )

    def test_timing_boundaries(self):
        prefix, suffix = c.delayed_header(c.order(1, 3))
        self.assertNotIn(b"\r\n\r\n", prefix)
        head, body = (prefix + suffix).split(b"\r\n\r\n")
        self.assertIn(b"Content-Length: 21", head)
        self.assertEqual(body, c.GOOD[:-1])
        for seconds in (4.8, 4.999, 5.251, 6.1):
            with self.assertRaises(Mismatch):
                _expiry("clock", seconds)
        for seconds in (5, 5.12, 5.25):
            _expiry("clock", seconds)

    def test_pipeline_and_rejection_after_debits(self):
        pipelined = c.pipelined()
        self.assertEqual(pipelined.wire, c.order(1, 3) + c.order(2, 4))
        self.assertEqual(pipelined.trace, b"PROVEN_TRACE reserve 1 0 0\n")
        self.assertEqual(pipelined.stock, (7, 4))
        history_cases = list(c.after_debit())
        self.assertEqual([x.status for x in history_cases], [200, 200, 400, 422])
        self.assertEqual([x.stock for x in history_cases], [(7, 4), (7, 3), (7, 3), (7, 3)])
        for case in history_cases[-2:]:
            self.assertEqual(case.trace, b"PROVEN_TRACE reserve 0 0 0\n")
        with self.assertRaises(json.JSONDecodeError):
            json.loads(history_cases[-2].wire.split(b"\r\n\r\n")[1])
        self.assertEqual(json.loads(history_cases[-1].wire.split(b"\r\n\r\n")[1]), {"id": 2})

    def test_extension_and_trace(self):
        cases = {x.name: x for x in c.eligibility()}
        self.assertEqual(len(cases), 34)
        for name, yes in (
            ("before-1-3", True),
            ("before-1-10", True),
            ("before-1-11", False),
            ("after-1-10", False),
            ("after-1-7", True),
            ("after-1-8", False),
        ):
            case = cases["eligibility-" + name]
            self.assertEqual(case.body, {"id": 1, "can_reserve": yes})
            self.assertEqual(case.trace, b"PROVEN_TRACE can_reserve 0 0 1\n")
        self.assertEqual(cases["eligibility-repeated"].trace, b"PROVEN_TRACE can_reserve 0 0 0\n")
        self.assertEqual(cases["eligibility-change"].trace, b"PROVEN_TRACE reserve 1 0 0\n")
        self.assertEqual(cases["eligibility-wrong-method"].trace, b"PROVEN_TRACE - 0 0 0\n")


class ResponseTests(unittest.TestCase):
    # Literal byte fixtures for a parser, never served or passed off as product evidence.
    head = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "

    def test_closed_schema_and_framing(self):
        ok = b'{"ok":true}'
        good = self.head + b"11\r\n\r\n" + ok
        case = c.health("valid")
        self.assertEqual(check_response(case, good), ok)
        wrong = [
            good.replace(b" 200 ", b" 404 "),
            good.replace(b"close", b"keep-alive"),
            good.replace(b"json", b"text"),
            good.replace(b"11\r", b"12\r"),
            good.replace(b"11\r", b"+11\r"),
            good.replace(b"\r\n", b"\n"),
            good.replace(b"11\r", b"11\r\ncontent-Length: 11\r"),
            good.replace(b"11\r", b"11\r\nTransfer-Encoding: chunked\r"),
            good + good,
            good[:-1],
            b"",
        ]
        for body in (
            b'{"ok":1}',
            b'{"ok":1.0}',
            b'{"ok":true,"ok":true}',
            b'{"ok":true,"extra":1}',
            b'{"ok":false}',
            b'{"ok":"true"}',
            b"null",
            b"[]",
            b"\xff",
        ):
            wrong.append(self.head + str(len(body)).encode() + b"\r\n\r\n" + body)
        for wire in wrong:
            with self.subTest(wire=wire), self.assertRaises(Mismatch):
                check_response(case, wire)

    def test_head_and_openapi(self):
        case = c.reject("wrong-head", c.request("HEAD", "/health"), "method_not_allowed", allow="GET")
        response = (
            b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n"
            b"Content-Type: application/json\r\nAllow: GET\r\n\r\n"
        )
        self.assertEqual(check_response(case, response), b"")
        for raw in (
            response + b"x",
            response.replace(b"GET", b"POST"),
            response.replace(b"GET", b"GET\r\nContent-Length: 0"),
        ):
            with self.assertRaises(Mismatch):
                check_response(case, raw)
        raw = self.head + b"3\r\n\r\n{}\n"
        self.assertEqual(check_response(c.schema("oas", b"{}\n"), raw), b"{}\n")
        with self.assertRaises(Mismatch):
            check_response(c.schema("oas", b"{} "), raw)

    def test_integer_token_serialization_is_stricter_than_json_schema(self):
        body = b'{"id":1.0,"available":10}'
        raw = self.head + str(len(body)).encode() + b"\r\n\r\n" + body
        with self.assertRaises(Mismatch):
            check_response(c.inventory("numeric-spelling", INITIAL, 1), raw)

    def test_socket_read_and_capture_bound(self):
        # AF_UNIX pair exercises deadline and close handling without TCP.
        initial = sockets(os.getpid())
        left, right = socket.socketpair()
        with left, right:
            self.assertEqual(len(sockets(os.getpid())) - len(initial), 2)
            with self.assertRaises(Mismatch):
                receive(left, bytearray(), now() - 1)
            with self.assertRaises(Mismatch):
                receive(left, bytearray(), now() + 0.01)
            right.sendall(b"hello")
            right.shutdown(socket.SHUT_WR)
            raw = bytearray()
            self.assertEqual(receive(left, raw, now() + 1), "eof")
            self.assertEqual(raw, b"hello")
        self.assertEqual(sockets(os.getpid()), initial)


class Integrity(unittest.TestCase):
    def test_idle_child_releases_descriptor_while_peer_is_open(self):
        # A private AF_UNIX pair exercises /proc ownership and the pressure
        # observer without implementing a server or running a product.
        listener, idle = socket.socketpair()
        held, peer = socket.socketpair()
        with tempfile.TemporaryDirectory() as tmp, listener, idle, held, peer:
            log = Log(Path(tmp) / "fds", "offline", "self-test", 8080, False)
            err = log.path / "stderr"
            err.touch()
            app = Path(sys.executable).resolve()
            interpreter = Artifact(app, hashlib.sha256(app.read_bytes()).hexdigest(), "interpreter")
            child_code = "import os,sys; os.read(0,1); os.close(int(sys.argv[1])); os.read(0,1)"
            with subprocess.Popen(
                [str(app), "-I", "-B", "-c", child_code, str(held.fileno())],
                pass_fds=(listener.fileno(), held.fileno()),
                stdin=subprocess.PIPE,
                env={},
            ) as child:
                try:
                    by_fd = {fd: inode for inode, fd in sockets(child.pid).items()}
                    session = Session(child, interpreter, 8080, log, err, by_fd[listener.fileno()])
                    accepted = by_fd[held.fileno()]
                    held.close()
                    self.assertIn(accepted, sockets(child.pid))
                    with self.assertRaisesRegex(Mismatch, "leaked socket"):
                        session.settled("before")
                    child.stdin.write(b"x")
                    child.stdin.flush()
                    self.assertEqual(session.settled("after"), 1)
                    self.assertNotIn(accepted, sockets(child.pid))
                    self.assertGreaterEqual(peer.fileno(), 0)
                    with self.assertRaisesRegex(Mismatch, "released before send deadline"):
                        session.trace_line(now() + 1, held=(accepted, now() + 1))
                finally:
                    child.stdin.close()
                    child.wait(3)

    def test_cli_stops_before_exec_on_invalid_evidence(self):
        non_elf = ROOT / "oracle.py"
        with tempfile.TemporaryDirectory() as tmp:
            base = [
                sys.executable,
                "-I",
                "-B",
                str(ROOT / "run.py"),
                "--elf",
                str(non_elf),
                "--sha256",
                hashlib.sha256(non_elf.read_bytes()).hexdigest(),
                "--openapi",
                str(non_elf),
                "--logs",
                tmp,
            ]
            for args, env, code, message in (
                ([], {}, 3, "run ID"),
                (["--run-id", "base"], {"PROVEN_RUN_ID": "extension"}, 3, "Conflicting"),
                (["--run-id", "base"], {}, 3, "ELF"),
                (["--suite", "T08"], {}, 2, "instrumented"),
                (["--suite", "T13"], {}, 2, "extension"),
            ):
                proc = subprocess.run([*base, *args], env=env, capture_output=True, check=False)
                self.assertEqual(proc.returncode, code)
                self.assertIn(message, (proc.stderr + proc.stdout).decode())
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_read_only_live_identity_and_log(self):
        # Never execute an input binary. Inspect this interpreter only on x86.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            link = root / "link"
            link.symlink_to(sys.executable)
            with self.assertRaises(Stale):
                Artifact(link, "0" * 64, "symlink").verify()
            if os.uname().machine == "x86_64":
                executable = Path(sys.executable).resolve()
                digest = hashlib.sha256(executable.read_bytes()).hexdigest()
                Artifact(executable, digest, "interpreter").verify(os.getpid())
                with self.assertRaises(Stale):
                    Artifact(executable, "0" * 64, "interpreter").verify(os.getpid())
            log = Log(root / "test", "offline", "self-test", 8080, False)
            log.event("input", **log.expect(os.getpid(), c.health("probe")))
            data = json.loads((log.path / "events.jsonl").read_text())
            self.assertEqual(data["runId"], "offline")
            self.assertIs(data["matched"], False)


if __name__ == "__main__":
    unittest.main()
