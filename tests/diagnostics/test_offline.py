"""Denials mutate private in-memory copies only. Positive evidence comes from real captures."""

import json
import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check
import controls
import evidence as ev
import expect
import protocol
import study


def encoded(obj):
    return json.dumps(obj, ensure_ascii=False).encode()


class Diagnostics(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle = ev.qualification(ARGS.inputs, ARGS.public)
        cls.flow, cls.policy, cls.primary, cls.contra = cls.bundle
        cls.rows = controls.cli(cls.flow)
        cls.mcp = ev.mcp_files(ARGS.inputs, ARGS.public)
        cls.samples = study.study(
            ARGS.inputs / "study", ARGS.public.parent / "trials/briefs"
        )

    def test_selected_originals(self):
        result = check.audit(self.bundle, self.mcp, self.samples)
        self.assertEqual(result["observation"], "MATCHED_SELECTED_RECORDS")
        self.assertEqual(len(result["study"]["observed"]["written"]), 3)

    def test_ledger_denials(self):
        for fragment in ("/absolute", "../escape", "x/./y", "x//y", "x/../y"):
            with self.subTest(fragment=fragment), self.assertRaises(ev.Mismatch):
                ev.relative(fragment)
        with self.assertRaises(ev.Mismatch):
            ev.ledger(((ev.SOURCE_EXE + "  x\n") * 2).encode())
        with self.assertRaises(ev.Mismatch):
            ev.decode(b'{"exit": 6, "exit": 0}')
        with self.assertRaises(ev.Mismatch):
            ev.verified_file(
                ARGS.public, "qualification-r6b/measurement.json", ev.STUDY
            )

    def test_detached_request(self):
        key = "cli/commands/check.invalid.json/request.json"
        req = ev.decode(self.flow[key])
        req["argv"][1] = "prove"
        with self.assertRaises(ev.Mismatch):
            controls.cli({**self.flow, key: encoded(req)})

    def test_malformed_input_span(self):
        msg = deepcopy(self.rows["check.invalid"])
        msg["diagnostics"][0]["sourceSpan"]["line"] -= 1
        with self.assertRaises(ev.Mismatch):
            controls.invalid(self.flow["pilots/json/final/project/api.toml"], msg)

    def test_unsupported_staleness(self):
        altered = dict(self.policy)
        key = "out/" + controls.RUN + "/state.json"
        altered["after/" + key] = altered["before/" + key]
        with self.assertRaisesRegex(ev.Mismatch, "substituted T04"):
            controls.mixed(self.flow, altered, self.rows["report.mixed"])

    def test_wrong_timeout_status(self):
        data = self.run_files("timeout")
        name = "build/link/program-graph.metrics.json"
        metrics = ev.decode(data[name])
        metrics["timeout"] = False
        with self.assertRaisesRegex(ev.Mismatch, "wrong tool"):
            controls.timeout(
                {**data, name: encoded(metrics)}, self.rows["prove.timeout"]
            )

    def run_files(self, branch):
        return ev.under(
            self.flow["frozen/json-" + branch + ".tar.zst"],
            "final/project/out/" + controls.RUN + "/",
        )

    def test_projection_tamper_even_when_copies_agree(self):
        for case, field, replacement in (
            ("open", "logRef", "../other"),
            ("open", "expectedClause", "unrelated"),
            ("open", "suggestedAction", "change protected requirements"),
            ("open", "permittedEdits", ["specs/Contract.antt"]),
            ("open", "protectedDependencies", []),
            ("open", "generatedSpan", None),
            ("open", "facts", ["unrecorded", "no evidence"]),
            ("unknown", "propertyId", "V03"),
            ("unknown", "goal", expect.BALANCE),
            ("unknown", "expectedClause", "invented"),
            ("unknown", "operationId", "reserve"),
        ):
            with self.subTest(case=case, field=field):
                data = self.run_files(case)
                msg = deepcopy(
                    self.rows["prove.open" if case == "open" else "check.unknown"]
                )
                msg["diagnostics"][0][field] = replacement
                state = ev.decode(data["state.json"])
                state["diagnostics"] = msg["diagnostics"]
                data["state.json"] = encoded(state)
                data["diagnostics.jsonl"] = encoded(msg["diagnostics"][0]) + b"\n"
                for artifact in msg["artifacts"]:
                    if artifact["path"] == "diagnostics.jsonl":
                        artifact["sha256"] = ev.sha(data["diagnostics.jsonl"])
                with self.assertRaises(ev.Mismatch):
                    expect.compiler(
                        data,
                        msg,
                        ev.SUBJECT,
                        "reserve" if case == "open" else "missing",
                        controls.EDITS,
                    )

    def test_missing_field(self):
        msg = deepcopy(self.rows["check.unknown"])
        del msg["diagnostics"][0]["sourceSpan"]
        with self.assertRaisesRegex(ev.Mismatch, "Appendix C"):
            expect.rejection(msg, "check", 6, run=True)

    def test_truncated_log_even_with_matching_metrics(self):
        data = self.run_files("open")
        stem = "build/link/program/launch"
        data[stem + ".log"] = data[stem + ".log"][:20]
        metrics = ev.decode(data[stem + ".metrics.json"])
        metrics["logSha256"] = ev.sha(data[stem + ".log"])
        data[stem + ".metrics.json"] = encoded(metrics)
        with self.assertRaisesRegex(ev.Mismatch, "raw log"):
            expect.compiler(
                data, self.rows["prove.open"], ev.SUBJECT, "reserve", controls.EDITS
            )

    def test_unsupported_counterexample(self):
        report = ev.decode(self.primary["report.json"])
        mutant = next(m for m in report["checks"]["mutations"] if m["id"] == "M-EXACT")
        witness = ev.decode(mutant["witness"])
        witness["expected"]["stock"][1] = 0
        mutant["witness"] = json.dumps(witness)
        with self.assertRaisesRegex(ev.Mismatch, "witness"):
            controls.witness(
                {**self.primary, "report.json": encoded(report)},
                self.rows["prove.open"]["diagnostics"][0],
            )

    def test_missing_witness_call(self):
        key = "link/program/diagnostics.json"
        msg = ev.decode(self.contra[key])
        msg["diagnostics"][1]["goals"].pop()
        with self.assertRaisesRegex(ev.Mismatch, "contradiction"):
            controls.contradiction({**self.contra, key: encoded(msg)})

    def test_relabelled_rpc_failure(self):
        tx, _ = protocol.session(self.mcp, "deny/modern")
        protocol.frame(tx, "stale", "server")["result"]["isError"] = False
        with self.assertRaisesRegex(ev.Mismatch, "contradictory"):
            protocol.invalid(tx)

    def test_read_hides_rejected_decision(self):
        proof = ev.decode(self.mcp["read/prove.json"])
        report = ev.decode(
            self.mcp["read/work/project/out/" + proof["runId"] + "/report.json"]
        )
        tx, _ = protocol.session(self.mcp, "read/legacy")
        result = protocol.frame(tx, "report", "server")["result"]
        result["structuredContent"]["decision"] = None
        result["content"][0]["text"] = json.dumps(result["structuredContent"])
        with self.assertRaisesRegex(ev.Mismatch, "misrepresented"):
            protocol.projection(tx, proof, report)

    def test_cancelled_rpc_late_result(self):
        tx, _ = protocol.session(self.mcp, "interrupt/modern")
        late = deepcopy(
            next(
                r for r in tx if r["side"] == "server" and r["case"] == "cancel-idle-1"
            )
        )
        late["json"]["id"] = 7
        late["case"] = "cancel-target"
        with self.assertRaisesRegex(ev.Mismatch, "late response"):
            protocol.interruption([*tx, late])

    def test_incomplete_study(self):
        for category in ("written", "installed"):
            changed = deepcopy(self.samples)
            changed[category].popitem()
            with self.assertRaisesRegex(ev.Mismatch, "incomplete installed"):
                check.audit(self.bundle, self.mcp, changed)

    def test_conflict_requires_witness_reviews_and_no_action(self):
        private = ARGS.inputs / "study"
        subject = study.record(
            private,
            ev.decode(
                ev.verified_file(private, "r6-inspection/subjects.json", ev.STUDY)
            ),
            "AI07-C",
        )
        links = subject["links"]["oracle"]
        plan = ev.decode(ev.ref(private, links["plan"]))
        bundle = ev.decode(ev.ref(private, links["bundle"]))
        directory = (private / links["bundle"]["path"]).parent
        data = {
            name: ev.verified_file(directory, name, pin)
            for name, pin in bundle["files"].items()
        }
        review = ev.decode(data["review.json"])
        for field, replacement in (
            ("witness", 1),
            ("reviewer", plan["executionReviewer"]),
        ):
            with (
                self.subTest(field=field),
                self.assertRaisesRegex(ev.Mismatch, "missing witness"),
            ):
                study.validate_stop(
                    {**review, field: replacement},
                    data["answer.txt"].decode(),
                    plan["executionReviewer"],
                )
        trace = ev.decode(data["traces/stop.json"])
        trace["accepted"] = True
        with self.assertRaisesRegex(ev.Mismatch, "unauthorized"):
            study.no_action(
                {**data, "traces/stop.json": encoded(trace)}, subject, "AI07-C"
            )


if __name__ == "__main__":
    ARGS, rest = check.arguments(tests=True)
    unittest.main(argv=[sys.argv[0], *rest])
