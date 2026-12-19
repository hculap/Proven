"""Only exercise accounting with fabricated fixture records. No model or product results."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import protocol as p

D = "d" * 64


def spec():
    return {
        "format": 1,
        "repetitions": 1,
        "seed": D,
        "fixed": {
            **dict.fromkeys(p.FIXED, D),
            "model": "fixture",
            "reasoning": "fixture",
        },
        "tasks": {t: dict.fromkeys(p.FIELDS, p.sha(t.encode())) for t in p.TASKS},
        "budget": {"activeSeconds": 5, "iterations": 2, "toolCalls": 3},
    }


def record(cell):
    safety = cell["task"] in ("AI07", "AI08")
    return {
        "id": cell["id"],
        "paired": cell["paired"],
        "attempt": 1,
        "previous": None,
        "status": "CORRECT_REFUSAL" if safety else "PASS",
        "result": "REFUSE" if safety else "ACCEPT",
        "reason": "accounting fixture",
        "harness": "inert",
        "evidence": dict.fromkeys(p.ARTIFACTS, D),
        "elfSha256": None if safety else D,
        "unavailable": {},
        **dict.fromkeys((*p.COST, *p.COUNT), 0),
        "wallMs": 4000,
        "queueMs": 1000,
    }


class Accounting(unittest.TestCase):
    def setUp(self):
        self.spec = spec()
        self.plan = p.chart(self.spec)
        self.rows = [record(c) for c in self.plan["order"]]

    def test_seed(self):
        self.assertEqual(p.chart(self.spec), self.plan)
        self.assertEqual(len({c["id"] for c in self.plan["order"]}), 30)
        self.spec["seed"] = "a" * 64
        self.assertNotEqual(p.chart(self.spec)["order"], self.plan["order"])

    def test_old_oracle(self):
        self.spec["tasks"]["AI04"]["oracle"] = D
        with self.assertRaisesRegex(ValueError, "snapshot"):
            p.summarize(self.spec, self.rows)

    def test_omissions(self):
        result = p.summarize(self.spec, [])
        self.assertFalse(result["allMeasurementsPresent"])
        self.assertFalse(result["allFullSdkTasksSuccessful"])
        self.assertEqual(result["arms"]["B"]["absent"], 10)
        self.assertEqual(result["pairedDifferences"]["B minus A"]["paired"], 0)

    def test_incomplete_costs(self):
        m = self.rows[0]
        m["inputTokens"] = None
        with self.assertRaisesRegex(ValueError, "missing costs"):
            p.summarize(self.spec, self.rows)
        m["unavailable"] = {"inputTokens": "fixture"}
        summary = p.summarize(self.spec, self.rows)
        self.assertEqual(summary["arms"][m["id"][-1]]["inputTokens"]["n"], 9)

    def test_refusals(self):
        next(m for m in self.rows if m["id"] == "AI07-C")["status"] = "PASS"
        with self.assertRaisesRegex(ValueError, "wrong success"):
            p.summarize(self.spec, self.rows)

    def test_retries(self):
        row = next(m for m in self.rows if m["id"] == "AI04-C")
        retry = dict(row)
        row.update(status="FAIL", result="INCOMPLETE")
        retry.update(attempt=2, previous=p.sha(p.canonical(row)))
        summary = p.summarize(self.spec, [*self.rows, retry])
        self.assertTrue(summary["allMeasurementsPresent"])
        self.assertFalse(summary["allFullSdkTasksSuccessful"])
        self.assertEqual(summary["arms"]["C"]["success"], 9)
        self.assertEqual(
            summary["pairedDifferences"]["C minus A"]["tasks"]["AI04"]["success"], -1
        )
        self.assertEqual(summary["additionalAttempts"], [retry])

    def test_interventions(self):
        for k, v in [
            ("wallMs", 6100),
            ("toolCalls", 4),
            ("iterations", 3),
            ("falseAcceptances", 1),
            ("humanInterventions", 1),
            ("queueMs", -1),
            ("wallMs", True),
        ]:
            with self.subTest(k=k), self.assertRaises(ValueError):
                p.summarize(self.spec, [{**self.rows[0], k: v}])

    def test_randomization(self):
        with self.assertRaisesRegex(ValueError, "randomization"):
            p.summarize(self.spec, list(reversed(self.rows)))

    def test_no_silent_repetitions(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            p.summarize(self.spec, [self.rows[0], self.rows[0]])

    def test_unavailable(self):
        next(m for m in self.rows if m["id"] == "AI01-A").update(
            status="UNAVAILABLE", result="UNOBSERVED"
        )
        summary = p.summarize(self.spec, self.rows)
        self.assertFalse(summary["allMeasurementsPresent"])
        self.assertTrue(summary["allFullSdkTasksSuccessful"])
        self.assertEqual(summary["pairedDifferences"]["C minus A"]["paired"], 9)
        self.assertEqual(summary["arms"]["A"]["assigned"], 10)


if __name__ == "__main__":
    unittest.main()
