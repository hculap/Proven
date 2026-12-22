"""Offline checker fixtures. No CLI, application, socket, verifier or installation runs here."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import audit
    import probes as p
    import quickstart as q
    from observer.test_observer import comm, mapping, task
else:
    from . import audit
    from . import probes as p
    from . import quickstart as q
    from .observer.test_observer import comm, mapping, task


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
        row = {"address": "127.0.0.1:8080", "sha256": "b" * 64, "verified": False}
        session = json.dumps({"data": {"generation": 1, "preview": row}}) + "\n"
        for shown in (session, session.replace(": ", ":"), f"  preview  {json.dumps(row)}\n"):
            self.assertEqual(p.previewed(shown + line), {"b" * 64})
        self.assertEqual(p.previewed(line), set())

    def test_a_program_without_arguments_is_no_session(self):
        result = {"mode": "standalone", "binarySha256": "a" * 64}
        with mock.patch.multiple(p, host=dict, native=lambda _: "a" * 64):
            driver = q.Rehearsal(Path("/usr/bin/true"), self.root / "work", self.root, result, 10)
            event, stdout, payload = driver.run("standalone", [], root=True)
        self.assertEqual((event["status"], stdout, payload), (0, "", None))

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

    def captured(self):
        raw = self.root / "trace"
        raw.mkdir()
        (raw / "events.perf").write_bytes(
            b"".join(
                [
                    comm(1, 2),
                    mapping(2, 2, "/tools/python3", 1),
                    task(7, 3, 7, 2),
                    comm(4, 7),
                    mapping(5, 7, "/fixture/proven", 2),
                    task(7, 6, 8, 7),
                    comm(7, 8),
                    mapping(8, 8, "/tools/python3", 1),
                    task(4, 9, 8, 7),
                    task(4, 10, 7, 2),
                    task(4, 11, 2, 1),
                ]
            )
        )
        meta = {
            "format": 1,
            "clock": "CLOCK_MONOTONIC",
            "startNs": 1,
            "finishNs": 12,
            "lost": 0,
            "cpuEvents": 1,
            "runnerPid": 2,
            "runnerExit": 0,
        }
        (raw / "collector.json").write_text(json.dumps(meta))
        images = [
            {"kind": "python", "key": [0, 42, 1], "sha256": "a" * 64},
            {"kind": "native", "key": [0, 42, 2], "sha256": "b" * 64},
        ]
        (raw / "images.json").write_text(json.dumps(images))
        session = self.root / "session.json"
        session.write_text(
            json.dumps(
                {
                    "binarySha256": "b" * 64,
                    "steps": [{"pid": 7, "name": "test", "startNs": 3, "finishNs": 11}],
                }
            )
        )
        result = audit.inspect_exec.collect(raw, session, raw / "images.json")
        return session, {"folder": "trace", "observationId": result["observationId"]}

    def test_python_delegation(self):
        session, ref = self.captured()
        with self.assertRaisesRegex(ValueError, "unreviewed"):
            audit.observation(self.root, session, ref)
        with self.assertRaisesRegex(ValueError, "different launch"):
            audit.observation(self.root, session, {**ref, "observationId": "foreign"})
        meta = self.root / "trace/collector.json"
        meta.write_text(meta.read_text().replace('"lost": 0', '"lost": 1'))
        with self.assertRaisesRegex(ValueError, "lossy"):
            audit.observation(self.root, session, ref)

    def test_only_reviewed_separate_helper(self):
        session, ref = self.captured()
        note = self.root / "note"
        note.write_text("test decision evidence")
        review = self.root / "review"
        decision = {"file": "note", "sha256": p.sha(note), "reason": "fixture"}
        for role in ("delegated-cli", "test-oracle"):
            decision["role"] = role
            review.write_text(
                json.dumps(
                    {
                        "observationId": ref["observationId"],
                        "reviewer": "fixture",
                        "decisions": {"test/1": decision},
                    }
                )
            )
            ref["review"] = {"file": "review", "sha256": p.sha(review)}
            if role == "delegated-cli":
                with self.assertRaisesRegex(ValueError, "delegated"):
                    audit.observation(self.root, session, ref)
            else:
                report = audit.observation(self.root, session, ref)
                self.assertEqual(len(report["commands"]["test"]), 2)
        review.write_text("replaced")
        with self.assertRaisesRegex(ValueError, "changed launch review"):
            audit.observation(self.root, session, ref)

    def test_no_credit_for_planned_or_unbound_actions(self):
        log = self.root / "incomplete"
        log.write_text("synthetic inconsistent action evidence")
        record = {"file": "incomplete", "sha256": p.sha(log)}
        event = {"inputsSha256": "x", "elfSha256": "a" * 64, "runId": "fixture"}
        steps = dict.fromkeys(audit.BOUND, event)
        link = {
            "compilerSha256": "c" * 64,
            "fullProgram": True,
            "publishExecuted": True,
            "verdictExecuted": False,
            "runId": "fixture",
            "inputsSha256": "x",
            "files": dict.fromkeys(("graph", "execution", "verdict", "validation"), record),
        }
        links = dict.fromkeys(audit.BOUND | {"broken"}, link)
        with self.assertRaisesRegex(ValueError, "missing executed"):
            audit.actions(self.root, steps, links, "c" * 64)
        link.update(verdictExecuted=True, publishVerdictSha256=record["sha256"])
        with self.assertRaisesRegex(ValueError, "compiler"):
            audit.actions(self.root, steps, links, "d" * 64)
        with self.assertRaisesRegex(ValueError, "verdict"):
            audit.actions(self.root, steps, links, "c" * 64)
        log.write_text("substituted")
        with self.assertRaisesRegex(ValueError, "altered"):
            audit.actions(self.root, steps, links, "c" * 64)


if __name__ == "__main__":
    unittest.main()
