"""Independent controls for the G7 fixtures only. Does not launch an application."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "general"

from wire.local import Stale
from wire.response import Mismatch

from .boundaries import declarations
from .cases import BASE, coverage, vectors
from .expect import (
    HERE,
    MANIFEST,
    canonical,
    check_declaration,
    decoded,
    exact_response,
)
from .openapi import compare
from .run import _observed


# A handwritten specimen for exercising the oracle. No generated schema, SDK
# output, product result or verifier verdict is used to establish expectations.
def specimen() -> dict:
    i32 = {"type": "integer", "minimum": -2147483648, "maximum": 2147483647}
    u32 = {"type": "integer", "minimum": 0, "maximum": 4294967295}
    probe = {
        "type": "object", "additionalProperties": False,
        "required": ["text", "active", "delta", "offset", "serial", "counter", "mode", "samples", "detail"],
        "properties": {
            "text": {"type": "string", "maxLength": 256}, "active": {"type": "boolean"},
            "delta": i32,
            "offset": {"type": "integer", "minimum": -9223372036854775808, "maximum": 9223372036854775807},
            "serial": u32,
            "counter": {"type": "integer", "minimum": 0, "maximum": 18446744073709551615},
            "mode": {"type": "string", "enum": ["busy", "ready"]}, "revision": u32.copy(),
            "samples": {"type": "array", "maxItems": 4, "items": i32.copy()},
            "detail": {"type": "object", "additionalProperties": False, "required": ["enabled", "note", "marks"],
                       "properties": {"enabled": {"type": "boolean"}, "note": {"type": "string"},
                                      "marks": {"type": "array", "maxItems": 64, "items": i32.copy()}}},
        },
    }

    def content(schema):
        return {"content": {"application/json": {"schema": schema}}}

    def error(*codes):
        return {"description": codes[0], **content({
            "type": "object", "properties": {"error": {"type": "string", "enum": list(codes)}},
            "additionalProperties": False, "required": ["error"],
        })}

    op = {
        "operationId": "echo", "x-proven-contract-ids": [],
        "requestBody": {"required": True, **content({"$ref": "#/components/schemas/Packet"})},
        "responses": {
            "200": {"description": "Identity", **content(deepcopy(probe))},
            "400": error("bad_request", "invalid_json_profile"),
            "411": error("length_required"), "413": error("body_too_large"),
            "415": error("unsupported_media_type"), "422": error("invalid_input"),
            "431": error("headers_too_large"),
        },
    }
    op["requestBody"]["content"]["application/json"]["example"] = deepcopy(BASE)
    op["responses"]["200"]["content"]["application/json"]["examples"] = {
        "identity": {"value": deepcopy(BASE)}}
    profile = {
        "name": "general-v1",
        "limits": {"bodyBytes": 1024, "headerBytes": 8192, "receiveSeconds": 5, "sendSeconds": 5},
        "preDispatchErrors": {
            "400": ["bad_request", "invalid_json_profile"], "404": ["route_not_found"],
            "405": ["method_not_allowed"], "411": ["length_required"], "413": ["body_too_large"],
            "415": ["unsupported_media_type"], "422": ["invalid_input"], "431": ["headers_too_large"],
        },
        "body": "UTF-8 JSON with canonical integers, distinct properties and no explicit null.",
        "http": "HTTP/1.1 with Host and one request per connection.",
        "path": "Use the literal /echo.",
        "query": "No query parameters.",
    }
    return {
        "openapi": "3.1.0", "info": {"title": "Wire Echo", "version": "1.0.0"},
        "x-proven-wire-profile": profile, "paths": {"/echo": {"post": op}},
        "components": {"schemas": {"Packet": probe}},
    }


def serialized(doc: dict) -> bytes:
    return canonical(doc) + b"\n"


class Declaration(unittest.TestCase):
    def test_exact_fixture_and_uncovered_additions(self):
        raw = MANIFEST.read_bytes()
        self.assertEqual(list(check_declaration(raw)["route"]), ["echo"])
        for extra in (
            b'\n[route.extra]\nget="/other"\nok="Probe"\naccess="none"\n',
            b'\n[model.More]\nvalue="u32"\n',
        ):
            with self.assertRaises(Mismatch):
                check_declaration(raw + extra)
        with self.assertRaises(Mismatch):
            check_declaration(raw.replace(b"max = 64", b"max = 65"))
        with self.assertRaises(Mismatch):
            check_declaration(raw + b"\n[")

    def test_fixture_coverage(self):
        cases = vectors()
        result = coverage(cases)
        self.assertEqual((len(cases), result["valid"], len(result["fieldPaths"])), (218, 50, 15))
        for reduced in (
            [x for x in cases if x.field != "detail.marks[]"],
            [x for x in cases if x.name != "alternate"],
            [x for x in cases if x.name != "counter-max"],
            [x for x in cases if x.name != "samples[]-high"],
            [x for x in cases if x.name != "detail.marks-overflow"],
            [x for x in cases if x.name != "detail.note-missing"],
            [replace(x, field="active") if x.name == "mode-null" else x for x in cases],
            cases + [replace(cases[0], name="uncovered", operation="unknown")],
        ):
            with self.assertRaises(Mismatch):
                coverage(reduced)

    def test_declaration_boundary_inputs(self):
        rows = declarations()
        self.assertEqual(len({x["sha256"] for x in rows}), 4)
        for row in rows:
            data = tomllib.loads(row["apiToml"])
            self.assertEqual(row["sha256"], hashlib.sha256(row["apiToml"].encode()).hexdigest())
            bound = data["model"]["Detail"]["marks"]["max"]
            depth = 1
            layer = data["model"]["Probe"].get("stack")
            while layer:
                depth += 1
                layer = data["model"][layer].get("child")
            self.assertEqual(row["accept"], depth <= 8 and bound <= 64)
            self.assertEqual(row["case"], f"object-depth-{depth}" if depth > 1 else f"list-cap-{bound}")
            self.assertEqual(row["accept"], "echoWitness" in row)
            if row["accept"]:
                self.assertLessEqual(len(canonical(row["echoWitness"])), 1024)
                if depth == 8:
                    obj = row["echoWitness"]["stack"]
                    for _ in range(6):
                        obj = obj["child"]
                    self.assertEqual(obj, {"value": "last"})

    def test_raw_json_syntax_and_frame_sizes(self):
        for case in vectors():
            head, body = case.wire.split(b"\r\n\r\n", 1)
            if case.name == "max-headers":
                self.assertEqual(len(head) + 4, 8192)
            if case.name == "transport-headers":
                self.assertEqual(len(head) + 4, 8193)
            if case.name == "transport-oversized":
                self.assertEqual(len(body), 1025)
            if case.name == "max-body":
                self.assertEqual(len(body), 1024)
            if case.name.startswith(("transport-", "method-")):
                continue
            self.assertEqual([x for x in head.split(b"\r\n") if x.lower().startswith(b"content-length:")],
                             [b"Content-Length: " + str(len(body)).encode()], case.name)
            with self.subTest(case=case.name):
                if case.status == 400:
                    with self.assertRaises(ValueError):
                        json.loads(body.decode("utf-8"))
                else:
                    # In particular, lexical duplicate, lone surrogate escape,
                    # fraction and -0 inputs are valid JSON outside this profile.
                    json.loads(body.decode("utf-8"))

    def test_unsigned_and_signed_boundaries(self):
        cases = {x.name: x for x in vectors()}
        for name, lo, hi in (("delta", -(2**31), 2**31 - 1), ("offset", -(2**63), 2**63 - 1),
                             ("serial", 0, 2**32 - 1), ("counter", 0, 2**64 - 1)):
            for mode, value, status in (("low", lo - 1, 422), ("min", lo, 200),
                                        ("max", hi, 200), ("high", hi + 1, 422)):
                case = cases[name + "-" + mode]
                self.assertEqual((json.loads(case.payload)[name], case.status), (value, status))

    def test_unicode_and_shape(self):
        cases = {x.name: x for x in vectors()}
        for name in ("text-ascii", "text-utf8", "text-astral", "escaped-256"):
            self.assertEqual(len(cases[name].body["text"].encode()), 256)
        self.assertEqual(len(decoded(cases["escaped-overflow"].payload)["text"].encode()), 257)
        self.assertEqual(decoded(cases["pair"].payload)["text"], "🌽")
        self.assertEqual(decoded(cases["nested-escapes"].payload)["detail"]["note"], "🍒\0\n")
        self.assertNotIn("revision", cases["alternate"].body)
        self.assertIsNone(decoded(cases["revision-null"].payload)["revision"])
        for name in ("duplicate", "duplicate-decoded", "duplicate-nested"):
            with self.assertRaises(Mismatch):
                decoded(cases[name].payload)

    def test_response_sensitivity(self):
        exact_response(json.dumps(dict(reversed(BASE.items()))).encode(), BASE)
        wrong = deepcopy(BASE)
        wrong["detail"]["enabled"] = 0  # equal in Python
        for body in (
            canonical(wrong), canonical(BASE).replace(b"[1,-3,0]", b"[true,-3,0]"),
            canonical(BASE).replace(b"[1,-3,0]", b"[1,-3,-0]"),
            canonical(BASE).replace(b"[1,-3,0]", b"[1,-3,0.0]"),
            canonical(BASE).replace(b"9007199254740993", b"9007199254740992"),
            canonical(BASE).replace(b'"enabled":', br'"en\u0061bled":1,"enabled":'),
            canonical({**BASE, "extra": False}),
        ):
            with self.assertRaises(Mismatch):
                exact_response(body, BASE)


class Contract(unittest.TestCase):
    def reject(self, doc):
        with self.assertRaises(Mismatch):
            compare(serialized(doc))

    def test_positive_and_canonical(self):
        raw = serialized(specimen())
        _, shapes = compare(raw)
        self.assertEqual(set(shapes), {"input", "200", "400", "411", "413", "415", "422", "431"})
        for bad in (raw[:-1], raw + b"\n", b"\xef\xbb\xbf" + raw,
                    raw.replace(b'"openapi":', b'"openapi":"3.1.0","openapi":')):
            with self.assertRaises(Mismatch):
                compare(bad)

    def test_untested_routes_or_bindings(self):
        for reason in ("extra", "rename", "get", "missing", "errors", "body", "orphan", "query"):
            doc = specimen()
            item = doc["paths"]["/echo"]
            op = item["post"]
            if reason == "extra":
                doc["paths"]["/openapi.json"] = {}
            elif reason == "rename":
                op["operationId"] = "send"
            elif reason == "get":
                item["get"] = {}
            elif reason == "missing":
                del op["responses"]["422"]
            elif reason == "errors":
                op["responses"]["400"] = op["responses"]["415"]
            elif reason == "body":
                op["requestBody"]["required"] = False
            elif reason == "orphan":
                doc["components"]["schemas"]["Extra"] = {"type": "boolean"}
            elif reason == "query":
                op["parameters"] = [{"name": "field", "in": "query"}]
            with self.subTest(reason=reason):
                self.reject(doc)

    def test_shape_on_both_sides(self):
        for direction in ("input", "output"):
            for mistake in ("bool", "enum", "missing", "extra", "optional", "null", "u64", "nesting",
                            "i64", "i32", "u32", "item-type", "list", "byte-limit", "unknown", "open"):
                doc = specimen()
                op = doc["paths"]["/echo"]["post"]
                node = (doc["components"]["schemas"]["Packet"] if direction == "input"
                        else op["responses"]["200"]["content"]["application/json"]["schema"])
                fields = node["properties"]
                match mistake:
                    case "bool":
                        fields["active"]["type"] = "integer"
                    case "enum":
                        fields["mode"]["enum"].append("other")
                    case "missing":
                        del fields["serial"]
                    case "extra":
                        fields["unused"] = {"type": "string"}
                    case "optional":
                        node["required"].append("revision")
                    case "null":
                        fields["revision"]["type"] = ["integer", "null"]
                    case "u64":
                        fields["counter"]["maximum"] -= 1
                    case "i64":
                        fields["offset"]["minimum"] += 1
                    case "i32":
                        fields["delta"]["minimum"] -= 1
                    case "u32":
                        fields["revision"]["minimum"] = -1
                    case "nesting":
                        fields["detail"]["properties"]["enabled"]["type"] = "string"
                    case "item-type":
                        fields["samples"]["items"]["type"] = "number"
                    case "list":
                        fields["samples"]["maxItems"] += 1
                    case "byte-limit":
                        fields["text"]["maxLength"] = 255
                    case "unknown":
                        fields["text"]["type"] = "binary"
                    case "open":
                        fields["detail"]["additionalProperties"] = True
                with self.subTest(direction=direction, mistake=mistake):
                    self.reject(doc)

    def test_reference_boundaries(self):
        for ref in ("#/components/schemas/Unknown", "https://example.invalid/bad", "file:///etc/hosts",
                    "#/components/schemas/Packet"):
            doc = specimen()
            doc["components"]["schemas"]["Packet"] = {"$ref": ref}
            self.reject(doc)

    def test_wire_profile(self):
        for fault in ("name", "limit", "missing", "errors", "ids"):
            doc = specimen()
            profile = doc["x-proven-wire-profile"]
            if fault == "name":
                profile["name"] = "not-general-v1"
            elif fault == "limit":
                profile["limits"]["bodyBytes"] += 1
            elif fault == "missing":
                del profile["body"]
            elif fault == "errors":
                profile["preDispatchErrors"]["400"].pop()
            else:
                doc["paths"]["/echo"]["post"]["x-proven-contract-ids"] = [{"verdict": "PASS"}]
            with self.subTest(fault=fault):
                self.reject(doc)


class Integrity(unittest.TestCase):
    def test_refuse_incomplete_logs(self):
        labels = {"runId": "failure-control", "pid": 42, "suite": "G7"}
        digest = "f" * 64
        prefix = canonical({**labels, "event": "live-identity", "sha256": digest}) + b"\n"
        schedule = vectors()[:1]
        for missing in (b"", prefix * 2, prefix.replace(b"failure-control", b"other")):
            with self.assertRaises(Stale):
                _observed(missing, 42, "failure-control", digest, schedule)
        with self.assertRaises(Mismatch):
            _observed(prefix, 42, "failure-control", digest, schedule)
        wrong = canonical({**labels, "event": "exchange", "case": "other", "matched": False})
        with self.assertRaises(Mismatch):
            _observed(prefix + wrong, 42, "failure-control", digest, schedule)

    def test_conflict_and_no_execution(self):
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            args = [sys.executable, "-I", "-B", str(HERE / "run.py"), "--openapi", str(MANIFEST),
                    "--logs", tmp, "--run-id", "one"]
            for extra, env, code in (
                (["--oas-only"], {"PROVEN_RUN_ID": "two"}, 3),
                (["--oas-only", "--elf", str(MANIFEST)], {}, 2),
                ([], {}, 2),
            ):
                proc = subprocess.run([*args, *extra], check=False, capture_output=True, env=env)
                self.assertEqual(proc.returncode, code)
                self.assertEqual(os.listdir(tmp), [])


if __name__ == "__main__":
    unittest.main()
