"""Offline diagnostic reader tests. No fixture response is real service evidence."""

import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from membernames.observe import inspect, vectors
from wire.response import Mismatch


def simulated(case, status, body):
    label, request, _ = case
    raw = json.dumps(body).encode()
    response = (f"HTTP/1.1 {status} test\r\nConnection: close\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(raw)}\r\n\r\n").encode() + raw
    return dict(case=label, close="eof", requestBase64=base64.b64encode(request).decode(),
                responseBase64=base64.b64encode(response).decode())


class Diagnostic(unittest.TestCase):
    def setUp(self):
        rows = list(vectors(b"{}"))
        self.cases = {row[0]: row for row in rows}
        self.assertEqual(len(self.cases), len(rows))

    def test_sizes_and_decoded_spelling(self):
        for size in (256, 257):
            def body(kind):
                return self.cases[f"key-{size}-{kind}"][1].split(b"\r\n\r\n", 1)[1]

            self.assertEqual(len(body("literal")), size + 9)
            self.assertEqual(len(body("escaped")), size + 14)
            for form in ("literal", "escaped", "1024", "1025"):
                self.assertEqual(json.loads(body(form)), {"k" * size: True})
            self.assertEqual(len(body("1024")), 1024)
            self.assertEqual(len(body("1025")), 1025)
            self.assertEqual(json.loads(body("duplicate"), object_pairs_hook=list),
                             [("k" * size, True)] * 2)
            self.assertEqual(json.loads(body("near")), {"k" * (size - 1) + "K": True})

    def test_no_assessment_of_wider_requests(self):
        wider = [c for c in self.cases.values() if c[2] is None]
        self.assertEqual(len(wider), 11)
        self.assertTrue(all(c[1].startswith(b"POST /keys/257 ") for c in wider))
        case = self.cases["key-257-literal"]
        for code, payload in ((200, {"k" * 257: True}), (422, {"error": "invalid_input"})):
            record = inspect(case, simulated(case, code, payload))
            self.assertEqual((record["status"], record["response"], record["assessment"]),
                             (code, payload, "OBSERVED"))

    def test_wrong_boundary_answer_and_request_substitution(self):
        edge, wider = self.cases["key-256-literal"], self.cases["key-257-literal"]
        for status, body in ((422, {"error": "invalid_input"}), (200, {"k" * 256: 1})):
            with self.assertRaises(Mismatch):
                inspect(edge, simulated(edge, status, body))
        row = simulated(wider, 422, {"error": "invalid_input"})
        row["requestBase64"] = base64.b64encode(edge[1]).decode()
        with self.assertRaises(Mismatch):
            inspect(wider, row)


if __name__ == "__main__":
    unittest.main()
