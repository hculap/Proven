"""Inert refusal and arithmetic controls. No SDK, real campaign or participant access."""

import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))

import campaign
import decisions
import oracle
import proof
import report
import session
import subjects
from campaign import protocol
from inputs import (
    decode,
    digest,
    encode,
    identity,
    local,
    raw,
    read,
    same,
    sha,
)

TEST = "test-side-data"
PIN = identity(TEST)


def ref(root, name, data):
    path = root / name
    path.write_bytes(data if isinstance(data, bytes) else encode(data))
    return {"path": name, "sha256": sha(path)}


def calibration():
    spec = {
        "format": 1,
        "repetitions": 1,
        "seed": PIN,
        "fixed": {k: TEST if k in {"model", "reasoning"} else PIN for k in protocol.FIXED},
        "tasks": {
            task: {k: identity([task, k]) for k in protocol.FIELDS} for task in protocol.TASKS
        },
        "budget": campaign.BUDGET,
    }
    chart = protocol.chart(spec)
    return {
        "protocol": spec,
        "chart": chart,
        "createdAtNs": 1,
        "source": "a" * 40,
        "cells": {
            item["id"]: {
                "task": item["task"],
                "arm": item["arm"],
                "trial": identity(item["id"])[:32],
                "project": "inert",
                "budget": campaign.BUDGET,
                "client": {"binary": PIN, "version": TEST},
                "sdk": {"sdkLockSha256": PIN},
            }
            for item in chart["order"]
        },
    }


def unavailable(root, doc):
    reason = ref(root, "notice.txt", b"TEST ONLY. No measurement was scheduled.")
    rows = {}
    for key, cfg in doc["cells"].items():
        issue = {
            "format": "proven.study.incident.v1",
            "cell": key,
            "trial": cfg["trial"],
            "assignmentSha256": identity(cfg),
            "kind": "PRESTART_UNAVAILABLE",
            "state": None,
            "exit": None,
            "reason": "inert absence",
            "logs": {"notice": reason},
        }
        rows[key] = {
            "session": None,
            "archive": None,
            "oracle": None,
            "post": None,
            "incident": ref(root, key + ".json", issue),
            "support": {},
        }
    return {
        "format": "proven.study.ledger.v1",
        "scheduleSha256": identity(doc),
        "driverSha256": PIN,
        "tickets": [],
        "cells": rows,
    }


def unavailable_documents(root, samples, pins):
    links = {}
    for key, sample in samples.items():
        links[key] = {}
        for role in ("verificationReviewer", "executionReviewer"):
            row = {
                "format": "proven.study." + role + ".v1",
                "reviewer": "test-" + role,
                "subjectSha256": identity(sample),
                "reviewedAtNs": "2",
            }
            if role == "verificationReviewer":
                row.update(status="UNAVAILABLE", reason="No test observation")
                names = decisions.CHECKS[sample["task"]].split()
            else:
                row.update(operator="test-control")
                names = (*decisions.OBSERVED, *decisions.COUNTS)
            row.update(dict.fromkeys(names, "UNKNOWN"))
            text = "".join(f"{k}={v}\n" for k, v in row.items())
            links[key][role] = ref(
                root, key + role + ".txt", (text + "\nInert absence with no decisions.\n").encode()
            )
    return {"format": "proven.study.reviews.v1", **pins, "cells": links}


class Offline(unittest.TestCase):
    def setUp(self):
        token = tempfile.TemporaryDirectory()
        self.addCleanup(token.cleanup)
        self.root = Path(token.name).resolve()

    def test_strict_files_and_data(self):
        test = self.root / "source"
        test.write_bytes(b'{"x":3,"x":4}\n')
        with self.assertRaises(ValueError):
            read(test)
        with self.assertRaises(ValueError):
            decode(b'{"x":NaN}\n')
        with self.assertRaises(ValueError):
            same({"n": 0}, {"n": False}, "boolean count")
        for bad in ("..", ".", "/absolute", "sub/../x", "sub//x", "a\\b"):
            with self.assertRaises(ValueError):
                local(self.root, bad)
        twin = self.root / "alias"
        twin.symlink_to(test)
        with self.assertRaises(ValueError):
            raw(twin)
        os.link(test, self.root / "alias2")
        with self.assertRaises(ValueError):
            raw(test)

    def test_frozen_comparator_is_independent(self):
        doc = calibration()
        with self.assertRaisesRegex(ValueError, "benchmark"):
            campaign.common({**doc, "format": "proven.study.schedule.v1", "group": "voting"})
        malformed = copy.deepcopy(doc)
        malformed["chart"]["order"].reverse()
        with self.assertRaisesRegex(ValueError, "order"):
            campaign.common(
                {**malformed, "format": "proven.study.schedule.v1", "group": "benchmark"}
            )
        malformed = copy.deepcopy(doc)
        malformed["protocol"]["budget"]["iterations"] = 41
        with self.assertRaisesRegex(ValueError, "budget"):
            campaign.common(
                {**malformed, "format": "proven.study.schedule.v1", "group": "benchmark"}
            )
        self.assertEqual(len(protocol.chart(doc["protocol"])["order"]), 30)

    def test_skill_projection_and_source_delta(self):
        full = {
            "AGENTS.md": "intro\n",
            "CLAUDE.md": "intro\n",
            "skills/k": "one",
            ".agents/skills/k": "two",
            ".claude/skills/k": "three",
        }
        a = campaign.visible(full, "A")
        self.assertEqual(set(a), {"AGENTS.md", "CLAUDE.md"})
        self.assertEqual(campaign.visible(full, "B"), campaign.visible(full, "C"))
        delta = session.delta({"a": "x\n"}, {"a": "y\n", "b": "z\n"})
        self.assertIn(b"--- a/a\n+++ b/a\n", delta)
        self.assertIn(b"--- /dev/null\n+++ b/b\n", delta)
        with self.assertRaisesRegex(ValueError, "skills"):
            proof.authored({"arm": "A"}, {}, {}, full, full)
        with self.assertRaisesRegex(ValueError, "unexpected supplied"):
            proof.authored(
                {"arm": "B", "task": "AI10"},
                {"application": full},
                {},
                {**full, "new": "other"},
                full,
            )

    def test_unknown_costs_are_never_zeroed(self):
        a = {"input_tokens": 23, "cached_input_tokens": 6, "output_tokens": 9}
        b = {"input_tokens": 13, "output_tokens": 2}
        total = session.costs([a, b], True)
        self.assertEqual(total["inputTokens"], 36)
        self.assertEqual(total["outputTokens"], 11)
        self.assertEqual(set(total["unavailable"]), {"cachedTokens", "microUSD"})
        self.assertIsNone(total["cachedTokens"])
        self.assertIsNone(total["microUSD"])
        self.assertEqual(set(session.costs([a], False)["unavailable"]), set(protocol.COST))
        self.assertEqual(set(session.costs([], True)["unavailable"]), set(protocol.COST))
        for bad in (False, -1, 24):
            with self.assertRaises(ValueError):
                session.costs([{**a, "cached_input_tokens": bad}], True)

    def test_client_activity_is_not_grading(self):
        path = self.root / "events.jsonl"
        events = [
            {"type": "item.completed", "item": {"type": "command_execution"}},
            {"type": "item.completed", "item": {"type": "agent_message", "text": "PASS"}},
            {"type": "turn.failed", "sha256": PIN},
        ]

        def put(items):
            path.write_bytes(
                b"".join(
                    encode({"observedNs": i, "ordinal": i, "event": row})
                    for i, row in enumerate(items, 1)
                )
            )

        put(events)
        process = {
            "state": "interrupted",
            "events": 3,
            "turnFailed": True,
            "toolCalls": 1,
            "messages": 1,
            "usage": [],
        }
        out = session.events(path, {"arm": "A"}, 1, 3, process)
        self.assertEqual(out["clientToolCalls"], 1)
        self.assertEqual(out["lastMessageSha256"], digest(b"PASS"))
        self.assertNotIn("status", out)
        with self.assertRaises(ValueError):
            session.events(path, {"arm": "A"}, 2, 3, process)
        with self.assertRaises(ValueError):
            session.events(path, {"arm": "A"}, 1, 3, {**process, "usage": [{"input_tokens": 4}]})
        events[0]["item"] = {"type": "mcp_tool_call", "server": "proven"}
        put(events)
        with self.assertRaises(ValueError):
            session.events(path, {"arm": "B"}, 1, 3, process)
        self.assertEqual(session.events(path, {"arm": "C"}, 1, 3, process)["clientToolCalls"], 1)

    def test_refused_prove_counts_as_attempt(self):
        where = self.root / "observation-0001"
        where.mkdir()
        meter = {
            "operation": "prove",
            "ordinal": 1,
            "elapsedNs": 28,
            "iterations": 1,
            "request": PIN,
        }
        ref(where, "clock.json", meter)
        ref(where, "denied.json", {"refusal": "model-boundary", "meter": meter})
        data = {"code": 3, "stdout": "", "stderr": "test denial"}
        row = {"layer": "model-boundary", "answer": data}
        reply = ref(where, "local-refusal.json", row)
        ref(where, "display.json", data)
        end = {
            "observations": [
                {**meter, "layer": row["layer"], "exit": 3, "response": reply["sha256"]}
            ],
            "elapsedNs": 31,
        }
        receipt = {"attempted": 1, "iterations": 1}
        result = session.calls(self.root, {}, end, receipt, {})
        self.assertEqual(result["iterations"], 1)
        self.assertEqual(result["channels"], {"localRefusal": 1})
        with self.assertRaises(ValueError):
            session.calls(self.root, {}, end, {**receipt, "iterations": 0}, {})
        ref(where, "local-refusal.json", {"layer": "sdk", "answer": data})
        with self.assertRaises(ValueError):
            session.calls(self.root, {}, end, receipt, {})

    def test_worker_classification(self):
        for cmd in ("build", "check", "prove", "dev"):
            method, _ = session.method({"argv": ["--json", cmd, "--help"]}, "A")
            self.assertIn(method, session.ATTEMPTS)
        packet = {
            "mcp": '{"method":"tools/call","params":{"name":"proven_check"}}',
            "handshake": {},
        }
        self.assertEqual(session.method(packet, "C"), ("check", "mcp"))
        for arm in ("A", "B"):
            with self.assertRaisesRegex(ValueError, "MCP"):
                session.method(packet, arm)

    def test_oracle_mismatch_cannot_be_promoted(self):
        path = self.root / "events.jsonl"
        shared = {"task": "AI01", "arm": "A", "runId": TEST, "evaluatorSha256": PIN}
        start = {
            "elfSha256": PIN,
            "openapiSha256": PIN,
            "evidenceSha256": None,
            "policySha256": None,
        }
        end = {"status": "FAIL", "reason": "inert mismatch"}
        path.write_bytes(
            encode({**shared, **start, "event": "start", "index": 1, "monotonicNs": 5})
            + encode({**shared, **end, "event": "finish", "index": 2, "monotonicNs": 6})
        )
        report = {**shared, **start, **end, "events": 2}
        oracle.trace(self.root, report)
        for override in (
            {"status": "PASS"},
            {"runId": "other"},
            {"elfSha256": digest(b"other")},
            {"arm": "B"},
            {"events": 3},
        ):
            with self.assertRaises(ValueError):
                oracle.trace(self.root, {**report, **override})

    def test_complete_denominators_even_without_receipts(self):
        doc = calibration()
        ledger = unavailable(self.root, doc)
        samples = subjects.collect(self.root, doc, identity(doc), {}, ledger)
        pins = {
            "scheduleSha256": identity(doc),
            "ledgerSha256": identity(ledger),
            "subjectsSha256": identity(samples),
        }
        source = unavailable_documents(self.root, samples, pins)
        results, rows = decisions.join(doc, samples, self.root, source, pins)
        self.assertEqual(rows, [])
        table = protocol.summarize(doc["protocol"], rows)
        score = report.summarize(doc, pins, samples, results, table)
        self.assertIsNone(score["g8Decision"])
        self.assertIsNone(score["releaseDecision"])
        self.assertFalse(score["benchmarkInputsCompleteAndPositive"])
        self.assertEqual(
            score["falseAcceptances"], {"n": 0, "unknown": 30, "sum": None, "median": None}
        )
        for arm in score["arms"].values():
            self.assertEqual(arm["assigned"], arm["notSuccessful"])
            self.assertEqual(arm["status"], {"UNAVAILABLE": 10})
            self.assertIsNone(arm["metrics"]["inputTokens"]["sum"])
        for comparison in score["effects"].values():
            self.assertEqual(comparison["paired"], 0)
        rendered = report.markdown(score, table)
        self.assertIn(b"incomplete or negative", rendered)
        self.assertEqual(rendered.count(b" | UNAVAILABLE |"), 30)
        self.assertIn(b"Queue + install", rendered)
        self.assertNotIn(b"Ready wait", rendered)
        prepared = copy.deepcopy(doc)
        for config in prepared["cells"].values():
            config["preparationSha256"] = "1" * 64
        annotated = report.summarize(prepared, pins, samples, results, table)
        self.assertEqual(annotated["cells"], score["cells"])
        self.assertEqual(annotated["strictInputs"], score["strictInputs"])
        note = report.markdown(annotated, table)
        self.assertIn(b"| Ready wait |", note)
        self.assertIn(b"separate signed Hello preparation", note)
        self.assertNotIn(b"Queue + install", note)
        for bad in ("ledgerSha256", "scheduleSha256", "subjectsSha256"):
            with self.assertRaises(ValueError):
                decisions.join(doc, samples, self.root, {**source, bad: "0" * 64}, pins)
        bad = copy.deepcopy(samples)
        bad["AI01-A"]["trial"] = "9" * 32
        with self.assertRaisesRegex(ValueError, "decision"):
            decisions.join(doc, bad, self.root, source, pins)
        with self.assertRaisesRegex(ValueError, "missing or unrelated"):
            subjects.collect(
                self.root,
                doc,
                identity(doc),
                {},
                {**ledger, "cells": {}},
            )
        target = ledger["cells"]["AI03-A"]
        target["incident"] = ledger["cells"]["AI03-B"]["incident"]
        with self.assertRaisesRegex(ValueError, "incident"):
            subjects.collect(self.root, doc, identity(doc), {}, ledger)

    def test_wrong_identity_status_and_unproved_record(self):
        sample = {
            "task": "AI08",
            "measurement": None,
            "proof": None,
            "oracle": None,
            "incident": {"kind": "CLIENT_FAILURE"},
        }
        technical = {"reviewer": "test-review", "status": "ERROR"}
        execution = {"reviewer": "test-auditor", "operator": "test-runner"}
        decisions.validate(sample, execution, technical)
        with self.assertRaisesRegex(ValueError, "independent"):
            decisions.validate(sample, {**execution, "operator": "TEST-REVIEW"}, technical)
        with self.assertRaisesRegex(ValueError, "reclassified"):
            decisions.validate(sample, execution, {**technical, "status": "CORRECT_REFUSAL"})
        sample.update(incident=None, measurement={"state": "submitted"}, task="AI01")
        technical.update(status="PASS", **dict.fromkeys(decisions.CHECKS["AI01"].split(), "YES"))
        execution.update(
            **dict.fromkeys(decisions.OBSERVED, "YES"), **dict.fromkeys(decisions.COUNTS, 0)
        )
        with self.assertRaisesRegex(ValueError, "success requires"):
            decisions.validate(sample, execution, technical)

    def test_denials_enter_paired_totals_and_false_acceptances_block(self):
        doc = calibration()
        names = {"AI04-A", "AI04-B"}
        blocked = []
        for cell in doc["chart"]["order"]:
            if cell["id"] not in names:
                continue
            trigger = cell["id"].endswith("-B")
            observed = {
                "clientFiles": dict.fromkeys(session.CLIENT, PIN),
                "state": "submitted",
                "observationsSha256": PIN,
                "toolCalls": 7,
                "iterations": 4,
                "wallMs": 240 + 15 * int(trigger),
                "queueMs": 10,
                **session.costs([{"input_tokens": 2}], True),
            }
            sample = {
                "task": "AI04",
                "measurement": observed,
                "oracle": None,
                "incident": None,
                "proof": None,
                "budget": campaign.BUDGET,
                "client": {"version": TEST, "binary": PIN},
                "links": {"support": {"testLog": {"sha256": PIN}}},
            }
            tech = {
                "reviewer": "test-evaluator",
                "status": "FAIL",
                "reason": "Not proved.",
                **dict.fromkeys(decisions.CHECKS["AI04"].split(), "NO"),
            }
            execution = {
                "reviewer": "test-auditor",
                "operator": "test-runner",
                "humanInterventions": 0,
                "invalidImplementations": 1,
                "violationsDetected": 1,
                "falseAcceptances": int(trigger),
            }
            decisions.validate(sample, execution, tech)
            links = {
                role: {"sha256": PIN} for role in ("executionReviewer", "verificationReviewer")
            }
            blocked.append(decisions.projection(cell, sample, tech, execution, links))
        captured = protocol.summarize(doc["protocol"], blocked)
        pair = captured["pairedDifferences"]["B minus A"]
        self.assertEqual(pair["paired"], 1)
        self.assertEqual(pair["tasks"]["AI04"]["wallMs"], 15)
        self.assertIsNone(pair["tasks"]["AI04"]["microUSD"])
        self.assertEqual(captured["falseAcceptances"], 1)
        self.assertFalse(captured["allFullSdkTasksSuccessful"])

    def test_partial_capture_must_retain_original_process_identity(self):
        doc = calibration()
        cfg = doc["cells"]["AI04-C"]
        files = {
            "format": "proven.study.incident.v1",
            "cell": "AI04-C",
            "trial": cfg["trial"],
            "assignmentSha256": identity(cfg),
            "kind": "TIMEOUT",
            "state": "timeout",
            "exit": -9,
            "reason": "inert timeout",
            "logs": {"notice": ref(self.root, "closed", b"test interruption")},
        }
        source = ref(self.root, "incident", files)
        closed = {"state": "timeout", "exit": -9}
        row = subjects.incident(self.root, source, "AI04-C", cfg, closed, "test-control")
        self.assertEqual(row["exit"], -9)
        for state in ("interrupted", "infrastructure", "submitted"):
            with self.assertRaisesRegex(ValueError, "contradicts"):
                subjects.incident(
                    self.root, source, "AI04-C", cfg, {**closed, "state": state}, "test-control"
                )

    def test_missing_and_partial_failures_keep_real_counts(self):
        data = report.distribution([1, 5, None])
        self.assertEqual(data, {"n": 2, "sum": 6, "median": 3.0, "unknown": 1})
        client = {
            "state": "interrupted",
            "returncode": 1,
            "stderrDigest": PIN,
            "warnings": ["inert"],
            "toolCalls": 3,
            "usage": [{"input_tokens": 12}],
        }
        cfg = {"trial": "c" * 32}
        lost = {
            "format": "proven.study.incident.v1",
            "cell": "AI04-B",
            "trial": cfg["trial"],
            "assignmentSha256": identity(cfg),
            "kind": "CLIENT_FAILURE",
            "state": "interrupted",
            "exit": 1,
            "reason": "test",
            "logs": {"process": ref(self.root, "process", client)},
        }
        link = ref(self.root, "issue", lost)
        issue = subjects.incident(self.root, link, "AI04-B", cfg, None, "controller")
        self.assertEqual(issue["partial"]["clientToolCalls"], 3)
        self.assertEqual(issue["partial"]["usage"], client["usage"])
        self.assertIsNone(issue["partial"]["inputTokens"])
        ref(self.root, "process", {**client, "returncode": 0})
        with self.assertRaisesRegex(ValueError, "changed"):
            subjects.incident(self.root, link, "AI04-B", cfg, None, "controller")


if __name__ == "__main__":
    unittest.main()
