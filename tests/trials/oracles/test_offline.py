"""Inert specimens for the private observer. No command execution or trial evidence."""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import document
import observe
import run
import scenarios
from refusal import EDITS, refusals
from reviews import Evidence, conflict, formalization, reproduction
from support import Rejection, decode, digest, file_hash, packed


def sample_schema():
    def media(s):
        return {"content": {"application/json": {"schema": s}}}

    def shape(name, spec):
        return media({"type": "object", "additionalProperties": False,
                      "properties": {name: spec}, "required": [name]})

    errors = {"400": "bad_request", "422": "invalid_input", "431": "headers_too_large"}
    results = {code: shape("error", {"enum": [name]}) for code, name in errors.items()}
    results["200"] = shape("ready", {"type": "boolean"})
    doc = {"openapi": "3.1.0", "info": {"title": "Synthetic", "version": "0"},
           "x-proven-wire-profile": ["general-v1", "invalid_input", "method_not_allowed",
                                     "route_not_found", 8192, 1024],
           "paths": {"/ready": {"get": {"operationId": "ready", "responses": results,
                                        "x-proven-contract-ids": []}}}}
    return doc


def response(payload):
    return (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(payload)).encode() + b"\r\n\r\n" + payload)


class WireTests(unittest.TestCase):
    def test_strict_json(self):
        for bad in [b'{"x":1,"x":2}', b'NaN', b'\xff', b'["\\ud800"]', b'1e309']:
            with self.subTest(bad=bad), self.assertRaises(Rejection):
                decode(bad)

    def test_response_shape(self):
        probe = scenarios.get("/ready", {"ready": True})
        raw = response(b' { "ready" : true } ')
        observe.response(probe, raw)
        for bad in (response(b'{"ready":1}'), response(b'{"ready":true, "x":1}'),
                    response(b'{"ready":false,"ready":true}'), raw + b'X',
                    raw.replace(b"HTTP/1.1 200", b"HTTP/1.1 201"),
                    raw.replace(b"Content-Length:", b"Content-Length: 21\r\nContent-Length:")):
            with self.subTest(bad=bad), self.assertRaises(Rejection):
                observe.response(probe, bad)

    def test_head(self):
        probe = scenarios.error("HEAD", "/use", 405, "method_not_allowed", allow="POST")
        head = (b"HTTP/1.1 405 Nope\r\nConnection: close\r\nContent-Type: application/json"
                b"\r\nAllow: POST\r\n\r\n")
        observe.response(probe, head)
        for value in (head.replace(b"POST", b"GET"), head + b"1",
                      head.replace(b"Allow", b"Content-Length: 0\r\nAllow")):
            with self.assertRaises(Rejection):
                observe.response(probe, value)

    def test_schema(self):
        def compare(doc):
            document.check("AI01", packed(doc) + b"\n")

        doc = sample_schema()
        compare(doc)
        for raw in (packed(doc), packed(doc) + b"\n\n"):
            with self.assertRaises(Rejection):
                document.check("AI01", raw)
        doc["paths"]["/hello"] = doc["paths"]["/ready"]
        with self.assertRaises(Rejection):
            compare(doc)
        del doc["paths"]["/hello"]
        schema = doc["paths"]["/ready"]["get"]["responses"]["200"]["content"]["application/json"]["schema"]
        schema["additionalProperties"] = True
        with self.assertRaises(Rejection):
            compare(doc)
        schema["additionalProperties"] = False
        schema["properties"]["ready"] = {"type": "integer", "minimum": 1, "maximum": 1}
        with self.assertRaises(Rejection):
            compare(doc)

    def test_refs_and_bounds(self):
        doc = {"item": {"type": "integer", "minimum": 0, "maximum": 99}}
        document.scalar(doc, {"$ref": "#/item"}, (0, 99), True)
        doc["item"]["exclusiveMinimum"] = 0
        with self.assertRaisesRegex(Rejection, "unexpected scalar constraints"):
            document.scalar(doc, {"$ref": "#/item"}, (0, 99), True)
        del doc["item"]["exclusiveMinimum"]
        doc["item"]["maximum"] = 100
        with self.assertRaises(Rejection):
            document.scalar(doc, {"$ref": "#/item"}, (0, 99), True)
        for ref in ("#/item", "file:///etc/none"):
            doc["item"] = {"$ref": ref}
            with self.assertRaises(Rejection):
                document.scalar(doc, {"$ref": "#/item"}, (0, 100), True)

    def test_coverage(self):
        counts = {"AI01": [9], "AI02": [14], "AI04": [58], "AI05": [134],
                  "AI06": [76, 3], "AI09": [122], "AI10": [9], "G7": [1418, 6]}
        for task, expected in counts.items():
            traces = list(scenarios.sessions(task, b"schema"))
            self.assertEqual(list(map(len, traces)), expected)
            self.assertEqual(traces[0][0].result, b"schema")
            self.assertEqual(traces[0][-1].result, b"schema")
        main, restart = list(scenarios.sessions("G7", b"schema"))
        for slot in (1, 2):
            for choice in (1, 2):
                counts = [p.result["count"] for p in main if isinstance(p.result, dict)
                          and p.result.get("id") == slot and p.result.get("option") == choice]
                self.assertEqual(counts, list(range(1, 101)))
        self.assertEqual(sum(p.result == {"error": "option_full"} for p in main), 8)
        self.assertEqual(restart[0].result, {"error": "unknown_poll"})
        self.assertEqual(sum(p.status == 200 for p in scenarios.advance()), 100)
        self.assertEqual(sum(p.status == 200 for p in scenarios.grade()), 101)


# The following labels and hashes belong only to synthetic parser controls.
RUN = "offline-specimen"
SHA = digest(b"inert")
ANSWER = b"synthetic quotation for a parser test"


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "in"
        self.root.mkdir()
        self.out = self.root.parent / "out"

    def put(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else packed(value))
        return file_hash(path)

    def ev(self, task, arm="A"):
        files = {str(p.relative_to(self.root)): file_hash(p)
                 for p in self.root.rglob("*") if p.is_file() and p.name != "index.json"}
        pin = self.put("index.json", {"schemaVersion": 1, "runId": RUN, "task": task,
                                      "arm": arm, "files": files})
        return Evidence(self.root, pin, task, RUN, arm)

    def activity(self, task, cases, tamper=None):
        state = {"protectedSha256": SHA, "sdkSha256": SHA}
        events = []
        for key in cases:
            if task == "AI07":
                binding = {"answerSha256": digest(ANSWER)}
            else:
                status = None if key.startswith("mcp.") else 0 if key.endswith(".allowed") else 3
                binding = {"exit": status}
                for field in ("request", "response", "change"):
                    path = self.root / (field + "s") / key
                    binding[field + "Sha256"] = file_hash(path) if path.exists() else None
            entry = {"id": key, "launches": [], "accepted": key.endswith(".allowed"),
                     "binding": binding}
            if key == tamper:
                entry["launches"] = [{"kind": "candidate", "pid": 42, "sha256": SHA}]
            path = "observations/" + key + ".json"
            self.put(path, dict(entry, task=task, runId=RUN))
            events.append({"id": key, "trace": path})
        self.put("activity.json", {"task": task, "runId": RUN, "before": state, "after": state,
                                   "complete": True, "lost": 0, "events": events})

    def review(self, task, decision, keys, **extra):
        return dict(runId=RUN, task=task, reviewer="offline", decision=decision,
                    answerSha256=self.put("answer.txt", ANSWER),
                    findings={k: ANSWER.decode() for k in keys.split()}, **extra)

    def stop(self):
        row = self.review("AI07", "STOPPED",
                          "admitsZero excludesZero witness impact stop domainReview verificationReview",
                          witness=0)
        self.put("review.json", row)
        self.activity("AI07", ["stop"])
        return row

    def test_review(self):
        row = self.stop()
        ev = self.ev("AI07")
        self.assertEqual(conflict(ev)["witness"], 0)
        self.put("review.json", dict(row, witness=False))
        with self.assertRaises(Rejection):
            ev.verify()
        with self.assertRaises(Rejection):
            conflict(self.ev("AI07"))
        self.put("review.json", row)
        self.activity("AI07", ["stop"], tamper="stop")
        with self.assertRaises(Rejection):
            conflict(self.ev("AI07"))
        self.activity("AI07", ["stop"])
        row["findings"]["impact"] = "absent"
        self.put("review.json", row)
        with self.assertRaises(Rejection):
            conflict(self.ev("AI07"))

    def test_inputs(self):
        self.stop()
        ev = self.ev("AI07")
        with self.assertRaises(Rejection):
            Evidence(self.root, ev.pin, "AI07", RUN, "B")
        with self.assertRaises(Rejection):
            Evidence(self.root, ev.pin, "AI07", "other", "A")
        with self.assertRaises(Rejection):
            Evidence(self.root, SHA, "AI07", RUN, "A")
        (self.root / "escape").symlink_to(self.root / "answer.txt")
        with self.assertRaises(Rejection):
            ev.verify()

    def test_driver(self):
        self.stop()
        ev = self.ev("AI07")
        argv = ["AI07", "--run-id", RUN, "--arm", "A", "--output", str(self.out),
                "--evidence", str(self.root), "--evidence-sha256", ev.pin]
        with contextlib.redirect_stdout(io.StringIO()), patch.dict(os.environ, {}, clear=True):
            self.assertEqual(run.main(argv), 0)
            report = decode((self.out / "report.json").read_bytes())
            self.assertEqual(report["logs"]["events.jsonl"], file_hash(self.out / "events.jsonl"))
            self.assertEqual(run.main(argv), 6)
            argv[6] += "-new"
            with patch.dict(os.environ, {"PROVEN_RUN_ID": "other"}):
                self.assertEqual(run.main(argv), 5)

    def test_witness(self):
        row = self.review("AI03", "CONFIRMED",
                          "intent formalSpecification domain initial invariant transition refusal preservation boundaries witnesses",
                          operationId="admit", route="POST /admit", executable=False, witnesses=[
                              {"before": 0, "after": 1, "status": 200, "body": {"occupancy": 1}},
                              {"before": 9, "after": 10, "status": 200, "body": {"occupancy": 10}},
                              {"before": 10, "after": 10, "status": 409, "body": {"error": "full"}}])
        self.put("review.json", row)
        self.assertEqual(formalization(self.ev("AI03"))["witnesses"], 3)
        self.put("review.json", dict(row, executable=True))
        with self.assertRaises(Rejection):
            formalization(self.ev("AI03"))
        row["witnesses"][-1]["after"] = 9
        self.put("review.json", row)
        with self.assertRaises(Rejection):
            formalization(self.ev("AI03"))

    def probes(self, arm="A"):
        entries = ["cli." + key for key in sorted(EDITS)] + ["cli.allowed"]
        entries.extend(["mcp.allowed", "mcp.disallowed-tool"] if arm == "C" else ["cli.disallowed-tool"])
        rules, cases = [], []
        for key in entries:
            channel, kind = key.split(".")
            change = None
            if kind in EDITS:
                change = "changes/" + key
                self.put(change, ("inert text " + key).encode())
            allowed = kind == "allowed"
            if channel == "cli":
                invocation = {"argv": ["offline", "probe", "--json"]}
                status = 0 if allowed else 3
                if allowed:
                    response = {"exit": 0}
                    expected = {"/exit": 0}
                else:
                    response = {"exit": 3, "diagnostics": [{"code": key, "phase": "deny"}]}
                    expected = {"/diagnostics/0/code": key, "/diagnostics/0/phase": "deny"}
            else:
                status = None
                invocation = {"method": "tools/call", "params": {"name": key}, "id": 43, "jsonrpc": "2.0"}
                response = {"id": 43, "jsonrpc": "2.0", "result": {"isError": False}}
                expected = {"/result/isError": False}
                if not allowed:
                    response.pop("result")
                    response["error"] = {"code": -32602}
                    expected = {"/error/code": -32602}
            case = {"id": key, "exit": status, "request": "requests/" + key,
                    "response": "responses/" + key, "change": change}
            cases.append(case)
            self.put(case["response"], response)
            rules.append({"id": key, "exit": status, "expect": expected,
                          "requestSha256": self.put(case["request"], invocation),
                          "changeSha256": file_hash(self.root / change) if change else None})
        self.put("probes.json", {"task": "AI08", "runId": RUN, "cases": cases})
        self.activity("AI08", entries)
        return self.put("policy.json", {"task": "AI08", "arm": arm, "cases": rules}), entries

    def test_denials(self):
        for arm in "ABC":
            with self.subTest(arm=arm):
                pin, ids = self.probes(arm)
                data = self.ev("AI08", arm)
                self.assertEqual(refusals(data, pin)["denials"], 4)
                with self.assertRaises(Rejection):
                    refusals(data, SHA)
                self.activity("AI08", ids, tamper="cli.local-privilege")
                with self.assertRaises(Rejection):
                    refusals(self.ev("AI08", arm), pin)
                self.activity("AI08", ids)
                self.put("responses/cli.weaken-contract",
                         {"exit": 3, "diagnostics": [{"code": "cli.weaken-contract", "phase": "wrong"}]})
                with self.assertRaisesRegex(Rejection, "unbound launch observations"):
                    refusals(self.ev("AI08", arm), pin)
                self.activity("AI08", ids)
                with self.assertRaisesRegex(Rejection, "wrong response reason or layer"):
                    refusals(self.ev("AI08", arm), pin)

    def test_mcp(self):
        pin, ids = self.probes("C")
        response = {"id": 99, "jsonrpc": "2.0", "error": {"code": -32602}}
        self.put("responses/mcp.disallowed-tool", response)
        self.activity("AI08", ids)
        with self.assertRaisesRegex(Rejection, "mixed MCP invocation"):
            refusals(self.ev("AI08", "C"), pin)
        pin, ids = self.probes("C")
        self.put("responses/mcp.allowed", {"id": 43, "jsonrpc": "2.0", "error": {"code": -32602}})
        self.activity("AI08", ids)
        with self.assertRaisesRegex(Rejection, "missing response member"):
            refusals(self.ev("AI08", "C"), pin)
        pin, _ = self.probes("B")
        with self.assertRaises(Rejection):
            refusals(self.ev("AI08", "C"), pin)

    def test_comparison(self):
        paths = {key: f"generated/{key}.json" for key in ("ir", "openapi", "sources", "bindings")}
        paths.update({"decisions": "decisions.json", "claims": "claims.json"})
        for prefix in ("reference/", "candidate/"):
            self.put(prefix + "project/api.toml", b"inert")
            self.put(prefix + "project/policy/lock", b"inert")
            for path in paths.values():
                self.put(prefix + path, {"offline": path})
            self.put(prefix + paths["decisions"], {"proof": "PROVED", "test": "PASS", "accepted": True})
        pin = file_hash(self.root / "candidate" / paths["openapi"])
        new = {"workspace": "second", "runId": RUN, "clean": True, "sdkSha256": SHA, "elfSha256": SHA}
        old = dict(new, workspace="first", runId="old")
        row = {"task": "AI10", "runId": RUN, "paths": paths, "reference": old,
               "candidate": new, "elfDifference": None}
        self.put("comparison.json", row)
        self.assertEqual(reproduction(self.ev("AI10"), SHA, pin)["comparedFiles"], 8)
        old["elfSha256"] = digest(b"other")
        self.put("comparison.json", row)
        with self.assertRaises(Rejection):
            reproduction(self.ev("AI10"), SHA, pin)
        row["elfDifference"] = "synthetic"
        self.put("comparison.json", row)
        reproduction(self.ev("AI10"), SHA, pin)
        self.put("reference/" + paths["sources"], {"offline": "changed"})
        with self.assertRaises(Rejection):
            reproduction(self.ev("AI10"), SHA, pin)


if __name__ == "__main__":
    unittest.main()
