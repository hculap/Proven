"""Synthetic unit controls for the post-decision overlay. No hosted evidence."""

import base64
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from membernames.compare import compare, requests
from membernames.observe import vectors
from wire.response import Mismatch


def response(status, data):
    payload = data if isinstance(data, bytes) else json.dumps(data).encode()
    header = (f"HTTP/1.1 {status} test\r\nConnection: close\r\nContent-Type: application/json\r\n"
              f"Content-Length: {len(payload)}\r\n\r\n").encode()
    return base64.b64encode(header + payload).decode()


def pairs():
    old, new = {}, {}
    for case, request, status, body in requests(b"{}"):
        row = dict(case=case, requestBase64=base64.b64encode(request).decode(), close="eof",
                   responseBase64=response(status, body))
        new[case] = row
        old[case] = dict(row)
        if case.startswith("key-257-") and status == 200:
            old[case]["responseBase64"] = response(422, {"error": "invalid_input"})
    return old, new


class Overlay(unittest.TestCase):
    def test_independent_bytes(self):
        actual = [(case, raw) for case, raw, _ in vectors(b"{}")]
        self.assertEqual(actual, [(case, raw) for case, raw, _, _ in requests(b"{}")])
        old, new = pairs()
        rows = compare(b"{}", old.values(), new.values())
        self.assertEqual(len(rows), 29)
        self.assertEqual([x["bodyBytes"] for x in rows if x["before"]["status"] != x["after"]["status"]],
                         [266, 271, 267, 1024])

    def test_unchanged_or_swapped_input_refused(self):
        old, new = pairs()
        for earlier, later in ((old, old), (new, new), (new, old)):
            with self.assertRaises(Mismatch):
                compare(b"{}", earlier.values(), later.values())
        new["key-257-escaped"]["requestBase64"] = old["key-257-literal"]["requestBase64"]
        with self.assertRaises(Mismatch):
            compare(b"{}", old.values(), new.values())

    def test_no_other_relaxation(self):
        for case, reply in (
            ("key-257-literal", response(200, {"k" * 257: 1})),
            ("key-257-duplicate", response(200, {"k" * 257: True})),
            ("key-257-malformed", response(422, {"error": "invalid_input"})),
            ("key-256-escaped", response(422, {"error": "invalid_input"})),
            ("key-257-1025", response(200, {"k" * 257: True})),
            ("long-wide", response(200, {"mode": "ok", "text": "é" * 128 + "x"})),
        ):
            old, new = pairs()
            new[case]["responseBase64"] = reply
            with self.subTest(case=case), self.assertRaises(Mismatch):
                compare(b"{}", old.values(), new.values())


if __name__ == "__main__":
    unittest.main()
