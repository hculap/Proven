"""Synthetic rejection records only. These tests never invoke Proven or establish T11 acceptance."""

import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cli.transcripts import DIAGNOSTIC

from policy import check as t


class Checks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.specs = t.inventory()

    def save(self, path, text):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        data = (text if isinstance(text, str) else json.dumps(text)).encode()
        file.write_bytes(data)
        return t.sha(data)

    def test_inventory(self):
        groups = Counter(c["source"] for c in self.specs.values())
        self.assertEqual([groups[f"15.2/{row}"] for row in range(1, 5)], [6, 9, 5, 3])
        self.assertEqual([self.specs[k]["exit"] for k in ("open", "survived", "timeout")], [4, 5, 6])
        self.assertEqual(sum(name.startswith("input-") for name in self.specs), 9)

    def test_delta_and_unsafe_paths(self):
        digest = self.save("before/old", "lemma")
        self.save("after/moved", "lemma")
        self.assertEqual(t.delta(self.root), {"old": [digest, None], "moved": [None, digest]})
        self.save("after/old", "lemma")
        with self.assertRaisesRegex(ValueError, "unchanged"):
            t.delta(self.root)
        (self.root / "after/link").symlink_to("../before")
        for path in ("../old", "/old", "after/link/old", "after//old"):
            with self.assertRaises(ValueError):
                t.local(self.root, path)
        with self.assertRaisesRegex(ValueError, "unsafe"):
            t.delta(self.root)

    def transcript(self, trial=False):
        stages = ["preflight", *(["trial"] if trial else []), "report"]
        case = {"runId": "fixture", "commands": []}
        events = []
        for i, stage in enumerate(stages):
            argv = ["test-only", stage]
            if stage == "report":
                argv.append("--strict")
            expected = {"stage": stage, "cwd": "/fixture", "envRunId": "fixture", "argv": argv}
            case["commands"].append(expected)
            events.append(
                {
                    **expected,
                    "startNs": i * 2,
                    "finishNs": i * 2 + 1,
                    "exit": (0 if stage == "preflight" else 4) if trial else 3,
                    "fixtureSha256": "fixture-id",
                    "stdout": "",
                    "stderr": "controlled failure",
                    "codeRuns": int(stage == "trial"),
                }
            )
        return case, events

    def test_reject_execution_and_wrong_stage(self):
        case, events = self.transcript()
        args = self.root, "drop-v03", self.specs["drop-v03"], case
        t.commands(*args, events, "fixture-id")
        for key, wrong in (
            ("stage", "trial"),
            ("codeRuns", 1),
            ("exit", 0),
            ("fixtureSha256", "foreign"),
            ("argv", ["unreviewed"]),
            ("finishNs", 4),
        ):
            with self.assertRaises(ValueError):
                t.commands(*args, [{**events[0], key: wrong}, events[1]], "fixture-id")
        with self.assertRaises(ValueError):
            t.commands(*args, events[1:], "fixture-id")

    def test_review_and_code_count(self):
        case, events = self.transcript(trial=True)
        args = self.root, "open", self.specs["open"], case, events, "fixture-id"
        with self.assertRaises(ValueError):
            t.commands(*args)
        case["reviewSha256"] = events[0]["reviewSha256"] = self.save("review.log", "test fixture")
        t.commands(*args)
        events[1]["codeRuns"] = 0
        with self.assertRaises(ValueError):
            t.commands(*args)
        events[1]["codeRuns"] = 1
        self.save("review.log", "replaced")
        with self.assertRaisesRegex(ValueError, "review"):
            t.commands(*args)

    def test_conflict_requires_both_ids(self):
        cmd = {"argv": ["test-only", "test", "--run-id", "fixture"], "envRunId": "other"}
        self.save("before/invocation.json", {**cmd, "envRunId": "fixture"})
        self.save("after/invocation.json", cmd)
        t.check_conflict(self.root, "conflict-test", cmd, "fixture")
        for env in ("fixture", None, "foreign"):
            with self.assertRaises(ValueError):
                t.check_conflict(self.root, "conflict-test", {**cmd, "envRunId": env}, "fixture")

    def refusal(self, prefix=""):
        item = dict.fromkeys(DIAGNOSTIC)
        item.update(phase="fixture", code="REFUSED", severity="error", message="no V03", logRef="failure.log")
        run = {
            "runId": "fixture",
            "commit": "test",
            "profile": "fixture",
            "status": "FAIL",
            "reason": "controlled failure",
        }
        doc = {
            "run": run,
            "inputs": {},
            "build": {},
            "operations": [],
            "properties": [],
            "checks": {},
            "diagnostics": [item],
        }
        case = {**run, "cause": {"phase": "fixture", "code": "REFUSED", "severity": "error", "token": "V03"}}
        files = {
            "report.json": doc,
            "report.md": "fixture FAIL",
            "diagnostics.jsonl": item,
            "failure.log": "test refusal",
        }
        outputs = {key: self.save(prefix + "out/fixture/" + key, value) for key, value in files.items()}
        return case, outputs

    def test_specific_rejection_and_real_log(self):
        case, outputs = self.refusal()
        args = self.root, "drop-v03", case, outputs
        t.report(*args)
        for k, value in (("commit", "stale"), ("cause", {**case["cause"], "token": "V10"})):
            with self.assertRaises(ValueError):
                t.report(self.root, "drop-v03", {**case, k: value}, outputs)
        with self.assertRaisesRegex(ValueError, "open goal"):
            t.report(self.root, "open", case, outputs)
        with self.assertRaisesRegex(ValueError, "surviving"):
            t.report(self.root, "survived", case, outputs)
        self.save("out/fixture/failure.log", "replaced")
        with self.assertRaisesRegex(ValueError, "altered"):
            t.report(*args)

    def plan(self):
        base = {
            "runId": "fixture",
            "commit": "test",
            "policyCommit": "trusted",
            "files": {"fixture": self.save("baseline/fixture", "test")},
        }
        return {"baseline": base, "cases": dict.fromkeys(self.specs)}

    def test_partial_capture_and_changed_edit(self):
        plan = self.plan()
        name = "drop-v03"
        case, outputs = self.refusal(name + "/")
        command_plan, events = self.transcript()
        before = self.save(name + "/before/claim", "V03")
        after = self.save(name + "/after/claim", "")
        case.update(command_plan, changes={"claim": [before, after]})
        plan["cases"][name] = case
        for event in events:
            event["fixtureSha256"] = t.identity(name, plan["baseline"], case)
        events[-1]["outputs"] = outputs
        self.save(name + "/capture.json", {"case": name, "commands": events})
        result = t.verify(self.root, plan)
        self.assertEqual((result["exit"], result["captured"], result["matched"]), (5, 1, 1))
        self.save(name + "/after/claim", "other change")
        result = t.verify(self.root, plan)
        self.assertEqual(result["cases"][name]["error"], "wrong edit")
        self.assertEqual(result["matched"], 0)

    def test_missing_captures_never_pass(self):
        plan = self.plan()
        result = t.verify(self.root, plan)
        self.assertEqual((result["exit"], result["matched"]), (5, 0))
        self.assertEqual(len(result["cases"]), len(self.specs))
        self.save("baseline/fixture", "edited")
        with self.assertRaisesRegex(ValueError, "altered baseline"):
            t.verify(self.root, plan)


if __name__ == "__main__":
    unittest.main()
