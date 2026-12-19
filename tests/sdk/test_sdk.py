"""Offline checker fixtures. No CLI, application, socket, verifier or installation runs here."""

import sys
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import audit
    import probes as p
    import quickstart as q
else:
    from . import audit
    from . import probes as p
    from . import quickstart as q


class OfflineChecks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_scoped_live_artifact_locations(self):
        live = {"path": str(self.root / "out/session/app")}
        self.assertEqual(
            q.dev_target(self.root, "$dir/receipt.json", live), self.root / "out/session/receipt.json"
        )
        self.assertEqual(q.dev_target(self.root, "$live", live), self.root / "out/session/app")
        self.assertEqual(
            q.dev_target(self.root, "$dir/tag", {"path": str(self.root / "app")}), self.root / "tag"
        )
        with self.assertRaises(ValueError):
            q.dev_target(self.root, "$live", {"path": "/elsewhere/program"})

    def test_exact_edits_and_safe_paths(self):
        file = self.root / "body"
        file.write_text("before")
        (self.root / "link").symlink_to("body")
        for bad in ("link", "../body", "/body", "body//child"):
            with self.assertRaises(ValueError):
                p.local(self.root, bad)
        changes = {"body": {"before": p.sha(file), "text": "after"}}
        with self.assertRaises(ValueError):
            p.edit(self.root, {**changes, "link": changes["body"]})
        self.assertEqual(file.read_text(), "before")
        p.edit(self.root, changes)
        self.assertEqual(file.read_text(), "after")
        with self.assertRaisesRegex(ValueError, "preimage"):
            p.edit(self.root, changes)

    def test_publication_tamper_and_script_refusal(self):
        target = self.root / "app"
        target.write_text("#!/usr/bin/python3")
        with self.assertRaisesRegex(ValueError, "ELF"):
            p.native(target)
        target.write_bytes(b"\x7fELF synthetic corrupt header")
        before = q.publications(self.root, ["app"])
        target.write_bytes(b"\x7fELF changed")
        self.assertFalse(q.publications(self.root, ["app"]).items() <= before.items())

    def test_json_and_dev_output(self):
        for text in ('{"x":0,"x":1}', '{"x":NaN}', "[]", "{}", '{"x":0}\nother'):
            with self.assertRaises(ValueError):
                p.parse(text)
        events = '{"phase":"build"}\n{"ready":true}\n'
        self.assertEqual(len(q.json_output(["--json"], events, True)), 2)
        with self.assertRaises(ValueError):
            q.json_output(["--json"], events, False)
        self.assertEqual(p.pointer([{"some/value": 2}], "/0/some~1value"), 2)
        line = "http://127.0.0.1:8080 " + "a" * 64
        self.assertTrue(p.advertised(line, 8080, "a" * 64))
        self.assertFalse(p.advertised(line, 808, "a" * 64))
        self.assertFalse(p.advertised(line + "b", 8080, "a" * 64))

    def test_http_and_oas(self):
        body = b'{"message":"Hello, world!"}'
        data = (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        self.assertEqual(p.response(data)[0], {"message": p.HELLO})
        for invalid in (
            data[:-1],
            data.replace(b"200", b"400"),
            data.replace(b"close", b"keep-alive"),
            data.replace(b"Connection:", b"Content-Length: 0\r\nConnection:"),
        ):
            with self.assertRaises(ValueError):
                p.response(invalid)
        doc = {
            "openapi": "3.1.0",
            "paths": {"/hello": {"get": {"operationId": "hello", "responses": {"200": {}}}}},
        }
        p.validate_oas(doc)
        doc["paths"]["/extra"] = {}
        with self.assertRaises(ValueError):
            p.validate_oas(doc)

    def test_no_tracer(self):
        (self.root / "status").write_text("TracerPid:\t9\n")
        with self.assertRaisesRegex(ValueError, "tracer"):
            p.tracer(self.root)

    def test_python_delegation(self):
        direct = {
            "rootPid": 10,
            "pid": 10,
            "argv": ["/fixture/proven", "check"],
            "kind": "native",
            "exe": "/fixture/proven",
            "sha256": "a" * 64,
            "atNs": 2,
        }
        step = {"name": "check", "argv": direct["argv"], "pid": 10, "startNs": 1, "finishNs": 8}
        audit.launches(step, "a" * 64, [direct], [])
        child = {
            **direct,
            "pid": 11,
            "exe": "/bin/python3.12",
            "argv": ["py", "cli.py"],
            "scriptSha256": "c" * 64,
        }
        for delegate in (
            child,
            {**child, "exe": "/alias", "kind": "python"},
            {**child, "argv": ["py", "-c", "pass"]},
            {**child, "pid": 10},
            {**child, "argv": ["py", "-m", "cli"]},
        ):
            with self.assertRaises(ValueError):
                audit.launches(step, "a" * 64, [direct, delegate], [])
        for bad in ({"rootPid": 11}, {"atNs": 10}, {"sha256": "b" * 64}):
            with self.assertRaises(ValueError):
                audit.launches(step, "a" * 64, [{**direct, **bad}], [])

    def test_only_reviewed_separate_helper(self):
        event = {
            "kind": "python",
            "pid": 11,
            "exe": "/bin/python3",
            "sha256": "d" * 64,
            "argv": ["python", "-IB", "/fixture/oracle.py"],
            "scriptSha256": "e" * 64,
        }
        helper = {
            "command": "test",
            "interpreterSha256": "d" * 64,
            "script": "/fixture/oracle.py",
            "scriptSha256": "e" * 64,
        }
        audit.approved_helper(event, "test", 10, [helper])
        for bad in ({"pid": 10}, {"scriptSha256": "f" * 64}, {"argv": ["python", "-c", "cli"]}):
            with self.assertRaises(ValueError):
                audit.approved_helper({**event, **bad}, "test", 10, [helper])
        with self.assertRaises(ValueError):
            audit.approved_helper(event, "new", 10, [helper])

    def test_no_credit_for_planned_or_unbound_actions(self):
        log = self.root / "incomplete"
        log.write_text("synthetic inconsistent action evidence")
        record = {"file": "incomplete", "sha256": p.sha(log)}
        event = {"inputsSha256": "x", "elfSha256": "a" * 64, "runId": "fixture"}
        steps = dict.fromkeys(audit.BOUND, event)
        link = {
            "fullProgram": True,
            "publishExecuted": True,
            "verdictExecuted": False,
            "runId": "fixture",
            "inputsSha256": "x",
            "files": dict.fromkeys(("graph", "execution", "verdict", "validation"), record),
        }
        links = dict.fromkeys(audit.BOUND | {"broken"}, link)
        with self.assertRaisesRegex(ValueError, "missing executed"):
            audit.actions(self.root, steps, links)
        link.update(verdictExecuted=True, publishVerdictSha256=record["sha256"])
        with self.assertRaisesRegex(ValueError, "verdict"):
            audit.actions(self.root, steps, links)
        log.write_text("substituted")
        with self.assertRaisesRegex(ValueError, "altered"):
            audit.actions(self.root, steps, links)


if __name__ == "__main__":
    unittest.main()
