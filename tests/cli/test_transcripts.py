"""Artificial failure fixtures for the transcript checker only. No CLI is run."""

import json
import sys
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import transcripts as t
else:
    from . import transcripts as t


def fault(name):
    """Minimal controlled refusal with unknown locations explicitly absent."""
    detail = dict.fromkeys(t.DIAGNOSTIC)
    detail.update(
        phase="fixture",
        code="SAME_CODE",
        severity="error",
        goal=name,
        message="simulated failure",
        facts=[],
        logRef="fixture.log",
    )
    return detail


def raw(*records):
    return "".join(json.dumps(item) + "\n" for item in records)


class TranscriptChecks(unittest.TestCase):
    def test_inventory(self):
        cases = t.inventory()
        for cmd in ("check", "prove", "dev", "test", "mutate", "openapi", "report"):
            for view in ("text", "json"):
                self.assertIn(f"{cmd}.help.{view}", cases)
                self.assertIn(f"{cmd}.ok.{view}", cases)
                self.assertTrue(
                    any(c["argv"][1] == cmd and c["view"] == view and c["errors"] for c in cases.values())
                )
        self.assertEqual(t.priority([5, 2, 4, 3, 6]), 6)
        for low, high in ((3, 6), (2, 3), (4, 2), (5, 4)):
            self.assertEqual(t.priority([low, high]), high)
        self.assertEqual(t.priority([]), 0)

    def test_bad_json_and_events(self):
        for bad in (
            "null",
            "[]",
            "{}",
            '{"a":1,"a":2}',
            '{"a":NaN}',
            '{"a":1}\nwarn',
            '{"a":1}\n{"b":2}',
            "stdout logs",
        ):
            with self.assertRaises(ValueError):
                t.parse(bad)
        self.assertEqual(len(t.lines(raw({"event": "a"}, {"event": "b"}))), 2)
        with self.assertRaises(ValueError):
            t.lines(raw({"event": "a"}) + "\n")
        self.assertEqual(t.pointer([{"x/y": {"~": 2}}], "/0/x~1y/~0"), 2)

    def test_wrong_exit_view_cwd_or_identity(self):
        ctrl = {
            "launcher": "proven",
            "repo": "/repo",
            "app": "/repo/app",
            "other": "stale",
            "json": {"runId": "current"},
            "fields": {"test.failed": {"reason": ["/reason", "T04"]}},
        }
        spec = t.inventory()["test.failed.json"]
        row = {
            "argv": ["proven", "test", "--app", "/repo/app", "--json"],
            "cwd": "/repo",
            "envRunId": "current",
            "status": 5,
            "stdout": '{"reason":"T04"}',
            "stderr": "",
        }
        t.verify_one(spec, row, ctrl)
        for key, bad in (
            ("status", 0),
            ("status", True),
            ("stdout", '{"reason":"T09"}'),
            ("envRunId", None),
            ("cwd", "/wrong"),
            ("argv", ["proven", "test"]),
        ):
            with self.assertRaises(ValueError):
                t.verify_one(spec, {**row, key: bad}, ctrl)
        with self.assertRaises(ValueError):
            t.project({**spec, "view": "text"}, {**row, "stdout": "T040 failed"}, None, ctrl, {})

    def test_unknown_status_or_draft_claim(self):
        for bad in ({"proofStatus": "TESTED"}, {"testStatus": "OK"}, {"proofStatus": "PROVED"}):
            with self.assertRaises(ValueError):
                t.statuses({"nested": [bad]}, draft=True)

    def test_mixed_and_swapped_reports(self):
        doc = {key: [] for key in ("inputs", "build", "operations", "checks", "diagnostics")}
        doc.update(
            run={"runId": "current", "status": "FAIL"},
            properties=[
                {"propertyId": "V01", "proofStatus": "OPEN", "testStatus": "FAIL"},
                {"propertyId": "V02", "proofStatus": "UNVERIFIED", "testStatus": "NOT_RUN"},
            ],
        )
        row = {"reportJson": json.dumps(doc), "reportMd": "V01 OPEN FAIL\nV02 UNVERIFIED NOT_RUN"}
        run = {"runId": "current"}
        t.report_views(row, run, "base", False)
        with self.assertRaises(ValueError):
            t.report_views(row, {"runId": "different"}, "base", False)
        with self.assertRaises(ValueError):
            t.report_views({**row, "reportMd": "V01 OPEN NOT_RUN\nV02 UNVERIFIED FAIL"}, run, "base", False)
        row["diagnostics"] = raw(fault("a"), fault("b"))
        with self.assertRaisesRegex(ValueError, "lost diagnostic"):
            t.report_views(row, run, "base", False)
        doc["diagnostics"] = [fault("b"), fault("a")]
        t.report_views({**row, "reportJson": json.dumps(doc)}, run, "base", False)

    def test_zero_diagnostic_records_are_distinct_from_blank_records(self):
        doc = {key: [] for key in ("inputs", "build", "operations", "properties", "checks", "diagnostics")}
        doc["run"] = {"runId": "current", "status": "WORKING"}
        row = {"reportJson": json.dumps(doc), "reportMd": "No diagnostics", "diagnostics": ""}
        t.report_views(row, doc["run"], "base", False)
        for invalid in ("\n", " ", "\t\n", "\r\n", None, [], False, raw(fault("a"))):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                t.report_views({**row, "diagnostics": invalid}, doc["run"], "base", False)
        for reported in ([fault("a")], None, {}, ""):
            with self.subTest(reported=reported), self.assertRaises(ValueError):
                t.report_views(
                    {**row, "reportJson": json.dumps({**doc, "diagnostics": reported})}, doc["run"], "base", False
                )
        with self.assertRaises(ValueError):
            t.lines("")

    def test_dropped_details_and_priority(self):
        a, b = fault("a"), fault("b")
        spec = t.inventory()["priority.45.json"]
        ctrl = {"unions": {"priority.45": {"failures": [{"exit": 4, "detail": a}, {"exit": 5, "detail": b}]}}}
        t.diagnostic_union(spec, {"diagnostics": raw(b, a), "status": 4}, ctrl)
        for text, status in (
            (raw(a, b), 5),
            (raw(a, a), 4),
            (raw(a, {**b, "facts": ["changed"]}), 4),
            (raw(a, {"code": "SAME_CODE"}), 4),
        ):
            with self.assertRaises(ValueError):
                t.diagnostic_union(spec, {"diagnostics": text, "status": status}, ctrl)

    def test_recovery_and_ambiguous_truncation(self):
        a, b, lost = fault("emitted"), fault("recoverable"), fault("unknown")
        spec = t.inventory()["truncation.json"]
        ctrl = {
            "unions": {
                "truncation": {
                    "firstEmitted": 1,
                    "unresolved": lost,
                    "failures": [{"exit": 4, "detail": item} for item in (a, b)],
                }
            }
        }
        t.diagnostic_union(spec, {"diagnostics": raw(a, b), "status": 4}, ctrl)
        t.diagnostic_union(spec, {"diagnostics": raw(a, lost), "status": 6}, ctrl)
        for text, status in ((raw(a), 4), (raw(a, lost), 4), (raw(a, b), 6), (raw(lost), 6)):
            with self.assertRaises(ValueError):
                t.diagnostic_union(spec, {"diagnostics": text, "status": status}, ctrl)


if __name__ == "__main__":
    unittest.main()
