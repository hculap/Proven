"""Offline cross-checks of the additional eligibility vectors only."""

import json
import re
import sys
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "wire"

from . import corpus, t13
from .oracle import INITIAL, decide


class Boundaries(unittest.TestCase):
    def test_literal_vectors_match_independent_model(self):
        names = {case.name for case in corpus.eligibility()}
        stock = INITIAL
        for case in t13.boundaries():
            self.assertNotIn(case.name, names)
            names.add(case.name)
            if case.operation == "reserve":
                data = json.loads(case.wire.split(b"\r\n\r\n", 1)[1])
                item, amount = data["id"], data["quantity"]
            else:
                line = case.wire.split(b"\r\n", 1)[0]
                match = re.fullmatch(rb"GET /inventory/(\d+)/can-reserve\?quantity=(\d+) HTTP/1\.1", line)
                self.assertIsNotNone(match)
                item, amount = map(int, match.groups())
            expected = decide(stock, case.operation, item, amount)
            self.assertEqual(
                (case.status, case.body, case.entered, case.stock),
                (expected.status, expected.body, expected.entered, expected.stock),
            )
            if case.operation == "can_reserve":
                self.assertEqual(case.stock, stock)
                if case.status == 200:
                    self.assertIs(type(case.body["can_reserve"]), bool)
            stock = case.stock
        self.assertEqual(stock, (0, 0))

    def test_query_after_exact_depletion(self):
        rows = list(t13.boundaries())
        self.assertEqual(
            [case.name for case in rows[:6]],
            [f"boundary-{i}-{q}" for i, size in ((1, 10), (2, 4)) for q in (size - 1, size, size + 1)],
        )
        self.assertEqual([case.body["can_reserve"] for case in rows[:6]], [True, True, False] * 2)
        posts = [i for i, case in enumerate(rows) if case.operation == "reserve"]
        self.assertEqual(len(posts), 2)
        for pos, item in zip(posts, (1, 2), strict=True):
            read = rows[pos + 1]
            self.assertEqual(read.wire, corpus.request("GET", f"/inventory/{item}/can-reserve?quantity=1"))
            self.assertEqual(read.body, {"id": item, "can_reserve": False})
            self.assertEqual(read.trace, b"PROVEN_TRACE can_reserve 0 0 1\n")
        errors = [(case.status, case.entered) for case in rows if case.status >= 400]
        self.assertEqual(errors, [(404, True), (422, False)])


if __name__ == "__main__":
    unittest.main()
