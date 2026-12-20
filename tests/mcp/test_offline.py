"""Independent client guard tests. These fixtures never issue a product verdict."""

import itertools
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import modern as client
else:
    from . import modern as client


def refusal():
    issue = dict.fromkeys(client.FIELDS)
    issue.update(
        phase="fixture",
        code="OPEN",
        severity="error",
        exit=4,
        message="Open fixture",
        facts=[],
        goal="goal",
        logRef="out/r/a.log",
        suggestedAction="Read the fixture.",
    )
    document = dict.fromkeys(("proof", "decision", "description", "complete", "elf", "sha256"))
    return dict(
        document,
        schemaVersion=1,
        result="REJECTED",
        command="check",
        projectId="a",
        snapshot="c" * 64,
        diagnostics=[issue],
        runId="r",
        invocationId="first",
        elapsedMs=17,
        exit=4,
        limitations=["fixture"],
        artifacts=[{"path": "file", "sha256": "a" * 64}],
        freshness="INCOMPLETE",
        contracts=[],
    )


class Guards(unittest.TestCase):
    def test_strict_json(self):
        for raw in (b'{"id":1,"id":2}', b'{"x":NaN}', b"{}{}", b"\xff"):
            with self.assertRaises((ValueError, UnicodeError)):
                client.decode(raw)

    def test_local_schemas_only(self):
        with self.assertRaises(ValueError):
            client.local_schema(
                {
                    "$schema": "https://json-schema.org/draft/2020-12/schema",
                    "items": {"$ref": "https://example.invalid/x"},
                }
            )

    def test_control_plan_requires_all_pins(self):
        plan = {
            "schemaVersion": 1,
            "session": "s",
            "mode": "deny",
            "projectId": "p",
            "operations": ["o"],
            "writable": [],
            "snapshot": "c" * 64,
            "cliSha256": "a" * 64,
            "runId": "run",
            "foreignRunId": "other",
        }
        client.inspect_plan(plan)
        for key in plan:
            with self.assertRaises(ValueError):
                client.inspect_plan({name: value for name, value in plan.items() if name != key})
        for fault in (
            {"mode": "shell"},
            {"runId": "../r"},
            {"foreignRunId": "run"},
            {"snapshot": "A" * 64},
            {"policy": "yes"},
        ):
            with self.assertRaises(ValueError):
                client.inspect_plan(plan | fault)

    def test_wrong_exit_escaped_artifact_and_lost_detail(self):
        client.check_result(refusal(), 4)
        for fault in (
            {"exit": 0},
            {"artifacts": [{"path": "../file", "sha256": "a" * 64}]},
            {"diagnostics": []},
            {"diagnostics": [{"exit": 4}]},
        ):
            with self.assertRaises(ValueError):
                client.check_result(refusal() | fault, 4)

    def test_parity_allows_elapsed_and_invocation_only(self):
        left = refusal()
        right = deepcopy(left)
        right.update(invocationId="second", elapsedMs=100)
        client.compare(left, right)
        for fault in (
            {"invocationId": "first"},
            {"runId": "other"},
            {"freshness": "STALE"},
            {"exit": 6},
            {"diagnostics": []},
            {"artifacts": []},
        ):
            with self.assertRaises(ValueError):
                client.compare(left, right | fault)

    def test_new_run_never_rewrites_facts_or_hashes(self):
        left = refusal()
        right = deepcopy(left)
        right.update(invocationId="second", runId="other")
        right["diagnostics"][0]["logRef"] = "out/other/a.log"
        client.compare(left, right, distinct_runs=True)
        for key in ("facts", "message", "goal"):
            left["diagnostics"][0][key] = "out/r/a.log"
            right["diagnostics"][0][key] = "out/other/a.log"
            with self.assertRaises(ValueError):
                client.compare(left, right, distinct_runs=True)
            left["diagnostics"][0][key] = right["diagnostics"][0][key]
        right["artifacts"][0]["sha256"] = "b" * 64
        with self.assertRaises(ValueError):
            client.compare(left, right, distinct_runs=True)


class HistoricalGuards(unittest.TestCase):
    """Rejection controls for the frozen history. No server or verdict."""

    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.app = Path(area.name).resolve()
        root = self.app / "out/r"
        root.mkdir(parents=True)
        (root / "goals.log").write_bytes(b"client fixture only\n")
        first = refusal()["diagnostics"][0] | {
            "phase": "proof",
            "code": "OPEN_GOAL",
            "goal": "one",
            "operationId": "op",
            "propertyId": "P",
            "expectedClause": "unchanged clause",
            "logRef": "goals.log",
            "facts": ["context"],
            "protectedDependencies": ["specs/Contract.antt"],
            "permittedEdits": ["bodies/op.rt"],
        }
        selected = first | {"goal": "two", "message": "Second fixture"}
        self.rows = [first, selected]
        self.report = root / "report.json"
        self.stream = root / "diagnostics.jsonl"
        self.plan = {
            "runId": "r",
            "mode": "read",
            "decision": "REJECTED",
            "index": 1,
            "goal": "two",
            "operationId": "op",
            "propertyId": "P",
            "diagnosticCode": "OPEN_GOAL",
        }
        self.publish()

    def publish(self, run_id="r", decision="REJECTED"):
        # Minimal report projection, used only to isolate the client's checks.
        subject = {"schemaVersion": 1, "runId": run_id, "status": decision}
        self.report.write_bytes(client.compact({"run": subject, "diagnostics": self.rows}) + b"\n")
        self.stream.write_bytes(b"".join(client.compact(row) + b"\n" for row in self.rows))
        self.plan["reportSha256"] = client.file_digest(self.report)

    def document(self, op):
        return refusal() | {
            "command": op,
            "result": "READ",
            "exit": 0,
            "diagnostics": deepcopy(self.rows if op == "goals" else self.rows[1:]),
        }

    def test_only_exact_history_passes_a_successful_read(self):
        history = client.ReadHistory(self.app, self.plan)
        for op in ("goals", "explain"):
            doc = self.document(op)
            client.check_result(doc, 0, operation=op, history=history)
            self.assertTrue(all(d["exit"] == 4 for d in doc["diagnostics"]))
            with self.assertRaises(ValueError):
                client.check_result(doc, 0, operation=op)
            for broken in (
                {"runId": "x"},
                {"command": "check"},
                {"freshness": "STALE"},
                {"freshness": "UNKNOWN"},
                {"exit": 4},
                {"diagnostics": []},
                {"diagnostics": self.rows[::-1]},
                {"diagnostics": [self.rows[0]]},
                {"diagnostics": doc["diagnostics"] + [self.rows[0]]},
                {"diagnostics": doc["diagnostics"] + [self.rows[0] | {"exit": 6}]},
            ):
                with self.assertRaises(ValueError):
                    client.check_result(doc | broken, 0, operation=op, history=history)
            for field in client.FIELDS:
                edited = deepcopy(doc)
                edited["diagnostics"][-1][field] = 0 if field == "exit" else "changed"
                with self.assertRaises(ValueError):
                    client.check_result(edited, 0, operation=op, history=history)

    def test_subject_report_index_and_sidecar_are_pinned(self):
        for bad in (
            {"mode": "execute"},
            {"goal": "other"},
            {"operationId": "x"},
            {"propertyId": "x"},
            {"diagnosticCode": "x"},
            {"index": 0},
            {"index": -1},
            {"index": True},
            {"index": 2},
            {"decision": "PASS"},
            {"reportSha256": "f" * 64},
        ):
            with self.assertRaises(ValueError):
                client.ReadHistory(self.app, self.plan | bad)
        self.stream.write_bytes(b"")
        with self.assertRaises(ValueError):
            client.ReadHistory(self.app, self.plan)

    def test_current_history_matches_schema_and_rejects_drift(self):
        schema = Path(__file__).absolute().parents[2] / "schemas/report-v1.json"
        report = client.decode(schema.read_bytes())
        self.assertEqual(set(report["$defs"]["diagnostic"]["required"]), client.FIELDS)
        client.Draft202012Validator(
            {"$defs": report["$defs"], **report["properties"]["diagnostics"]}
        ).validate(self.rows)
        history = client.ReadHistory(self.app, self.plan)
        for path in history.pins:
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.assertRaises(ValueError):
                client.check_result(self.document("goals"), 0, operation="goals", history=history)
            path.write_bytes(original)
        self.publish("different")
        with self.assertRaises(ValueError):
            client.ReadHistory(self.app, self.plan)
        self.publish(decision="PASS")
        with self.assertRaises(ValueError):
            client.ReadHistory(self.app, self.plan | {"decision": "PASS"})
        self.rows[1]["logRef"] = "../escape"
        self.publish()
        with self.assertRaises(ValueError):
            client.ReadHistory(self.app, self.plan)

    def test_all_foreground_error_priorities_remain_enforced(self):
        history = client.ReadHistory(self.app, self.plan)
        order = (6, 3, 2, 4, 5)
        for size in range(1, len(order) + 1):
            for codes in itertools.combinations(order, size):
                rows = [self.rows[0] | {"exit": code} for code in reversed(codes)]
                for op in (*client.READ, *client.RUN, "read-report", None):
                    doc = self.document("goals") | {"exit": codes[0], "diagnostics": rows}
                    client.check_result(doc, codes[0], operation=op, history=history)
                    for wrong in {0, *order} - {codes[0]}:
                        with self.assertRaises(ValueError):
                            client.check_result(doc | {"exit": wrong}, wrong, operation=op, history=history)


if __name__ == "__main__":
    unittest.main()
