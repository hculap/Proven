"""Recorder unit controls only. None of these test bytes are release evidence."""

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pathorder.observe import EXAMPLE, RANGES, TEMPLATE, check_document, replay, vectors
from wire.response import Mismatch


def document():
    params = [{"name": name, "in": "path", "required": True, "schema": RANGES[name], "example": EXAMPLE[name]}
              for name in ("z", "a")]
    media = {"example": EXAMPLE, "schema": {"$ref": "#/components/schemas/PairValue"}}
    operation = {"operationId": "pair", "x-proven-contract-ids": ["PairRead"], "parameters": params,
                 "responses": {"200": {"content": {"application/json": media}}}}
    shape = dict(type="object", required=["a", "z"], additionalProperties=False, properties=RANGES)
    return {"openapi": "3.1.0", "paths": {TEMPLATE: {"get": operation}},
            "components": {"schemas": {"PairValue": shape}}, "x-proven-wire-profile": {"name": "general-v1"}}


def b64(data):
    return base64.b64encode(data).decode("ascii")


def synthetic(oas):
    identity = dict(role="production", sha256="test-only")
    listener = [dict(local="0100007F:1F90", state="0A", inode="1")]
    rows = [
        dict(event="launch", port=8080, blockedAtLaunch=[], **identity),
        dict(event="sockets", stage="start", rows=listener),
        dict(event="live-identity", **identity),
        dict(event="machine-premises", scheduler=0,
             process=dict(TracerPid="0", Threads="1", SigBlk="0", SigIgn="1000"),
             fds=[dict(target="/dev/null"), dict(mode="-"), dict(mode="-")]),
    ]
    for case in vectors(oas):
        body = case.body if isinstance(case.body, bytes) else json.dumps(case.body).encode()
        headers = [f"HTTP/1.1 {case.status} test", "Connection: close", "Content-Type: application/json"]
        if case.allow:
            headers.append("Allow: " + case.allow)
        if case.head:
            body = b""
        else:
            headers.append("Content-Length: " + str(len(body)))
        response = "\r\n".join(headers).encode() + b"\r\n\r\n" + body
        rows.append(dict(event="exchange", matched=True, close="eof", case=case.name,
                         requestBase64=b64(case.wire), responseBase64=b64(response)))
    rows.extend([dict(event="sockets", stage="stop", processSocketCount=1, rows=listener),
                 dict(event="stop", exit=-15, role="production")])
    return [dict(row, runId="fixture", suite="pathorder", pid=42) for row in rows]


class ObservationControls(unittest.TestCase):
    def setUp(self):
        self.oas = json.dumps(document()).encode()

    def review(self, rows):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "synthetic.jsonl"
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return replay(path, "fixture", "test-only", self.oas)

    def test_closed(self):
        result = self.review(synthetic(self.oas))
        self.assertEqual(len(result["cases"]), 31)
        self.assertEqual(result["cases"][1:4], ["order", "swapped", "wide"])

    def test_document_types(self):
        doc = document()
        z, a = doc["paths"][TEMPLATE]["get"]["parameters"]
        z["schema"], a["schema"] = a["schema"], z["schema"]
        with self.assertRaises(Mismatch):
            check_document(json.dumps(doc).encode())

    def test_stale_or_reordered(self):
        for field in ("requestBase64", "responseBase64", "case"):
            with self.subTest(field=field), self.assertRaises(Mismatch):
                rows = synthetic(self.oas)
                by_name = {r["case"]: r for r in rows if r["event"] == "exchange"}
                by_name["order"][field] = by_name["swapped"][field]
                self.review(rows)

    def test_identity_and_coverage(self):
        rows = synthetic(self.oas)
        rows[2]["sha256"] = "elsewhere"
        with self.assertRaises(Mismatch):
            self.review(rows)
        with self.assertRaises(Mismatch):
            self.review([r for r in synthetic(self.oas) if r.get("case") != "z-overflow"])


if __name__ == "__main__":
    unittest.main()
