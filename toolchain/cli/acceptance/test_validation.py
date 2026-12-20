"""Static observer tests only. No project, model or Rattle execution.

Run with python3 -IBS toolchain/cli/acceptance/test_validation.py -v
Add --capture out/input/study/ai06-validation for the separately authenticated
R2 evidence extracted by the procedure in docs/operator/diagnostics.md.
"""

from __future__ import annotations

import argparse
import copy
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import validation as v

INVENTORY = v.cap.REPO / "examples/inventory"
CLOSURE = "04c9c3514068c8a330a2cfa3c7f603be82a14acd9c64383ad25838a27cf155fe"
LINK = "state/guest/credits-api/out/p-b83e1863c3353172113c596c86c54461/build/link/"
CAPTURE = None


class Controls(unittest.TestCase):
    def test_isolated_append(self):
        before = v.snapshot(INVENTORY)
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            app, bundle = work / "project", work / "bundle"
            baseline = bundle / "examples/inventory"
            for dst in (app, baseline):
                shutil.copytree(INVENTORY, dst)
            v.extend(app, bundle)
            after = v.snapshot(app)
            self.assertEqual(after, v.snapshot(baseline))
            self.assertEqual(before.keys(), after.keys())
            self.assertEqual(
                {k for k in before if before[k] != after[k]},
                {"tests/caller.rt", "policy/unit.json"},
            )
            self.assertEqual(
                (app / v.CALLER).read_bytes(),
                (INVENTORY / v.CALLER).read_bytes() + v.APPEND,
            )
            self.assertEqual(
                v.read(app / v.UNIT)[v.TARGET],
                [
                    *v.read(INVENTORY / v.UNIT)[v.TARGET],
                    "inventory::witnesses::validation_precondition",
                ],
            )
            with self.assertRaises(ValueError):
                v.extend(app, bundle)
        self.assertEqual(v.snapshot(INVENTORY), before)

    def test_fixture_has_one_boundary_violation(self):
        stock = (INVENTORY / "specs/Contract.antt").read_text()
        self.assertIn("ValidStock s = (s.a ≤ 1000000) × (s.b ≤ 1000000)", stock)
        self.assertIn(b"if n > 1000001 { return false; }", v.APPEND)
        self.assertIn(b"dispatch(Stock { a: n, b: 0 }", v.APPEND)
        self.assertIn(b"assert!(check_outside_stock(1000001));", v.APPEND)
        self.assertEqual(v.APPEND.count(b"#[test]"), 1)
        self.assertNotIn(b"requires", v.APPEND)

    def test_workflow_pins_pilot(self):
        workflow = (v.cap.REPO / ".github/workflows/cli.yml").read_text()
        self.assertEqual(
            re.findall(r"^ +pin=([a-f0-9]{64})$", workflow, re.MULTILINE),
            [v.sha(v.HERE / "validation.py")],
        )
        self.assertLess(
            workflow.index('probe.py" qualify'), workflow.index("validation.py")
        )
        self.assertLess(
            workflow.index("validation.py"), workflow.index('probe.py" collect')
        )
        self.assertIn("path: out/build/cli.tar.zst", workflow)
        self.assertIn("path: out/build/validation.tar.zst", workflow)

    def test_wrong_layer_or_eligibility(self):
        for command in ("check", "prove"):
            expected = {
                "command": command,
                "projectId": "inventory",
                "result": "REJECTED",
                "freshness": "CURRENT",
                "exit": 4,
                "diagnostics": [{}],
                "proof": None,
                "elf": None,
                "sha256": None,
                "decision": None,
                "complete": False,
            }

            def read(status=4, expected=expected, command=command, **overrides):
                return v.reply(
                    {"stdout": v.compact(expected | overrides), "status": status},
                    command,
                )

            self.assertEqual(read(), expected)
            for change in (
                {"exit": 6},
                {"status": 6},
                {"exit": 2, "status": 2},
                {"result": "PROVED"},
                {"decision": "PASS"},
                {"complete": True},
                {"proof": "PROVED"},
                {"elf": "bin/app"},
                {"sha256": "0" * 64},
                {"diagnostics": []},
                {"diagnostics": [{}, {}]},
                {"freshness": "STALE"},
            ):
                with (
                    self.subTest(command=command, change=change),
                    self.assertRaises(ValueError),
                ):
                    read(**change)

    def test_wrong_source_goal_witness_or_log(self):
        # Minimal inert renderer excerpts exercise rejection paths. They are
        # deliberately incomplete and cannot be accepted by the flight path.
        source = v.APPEND.decode()
        generated = "use crate::*;\n\n" + source
        declaration = 5
        line = 7
        ref = "check/link/dev/1/launch.log"
        formula = "⟦specs.ValidStock s⟧ where s = args.s"
        details = (
            f"error: {v.MESSAGE}\n  --> app/src/witnesses.rt:{declaration}:1\n"
            f"    goal {v.GOAL}, line {line} : {formula}\n"
            "      -- the goal does not follow. Rattle.inventory.contracts.dispatch-requires-stock\n"
            f"{v.WITNESS}\n"
        )
        issue = {
            "exit": 4,
            "severity": "error",
            "phase": "proof",
            "code": "OPEN_GOAL",
            "sourceSpan": v.span("tests/caller.rt", 5),
            "generatedSpan": v.span("app/src/witnesses.rt", line),
            "logRef": ref,
            "message": v.MESSAGE,
            "goal": v.GOAL,
            "facts": [details, formula],
            "operationId": None,
            "propertyId": None,
        }

        def check(log=details, **overrides):
            v.witness(issue | overrides, log, source, generated, ref)

        check()
        for change in (
            {"exit": 2},
            {"code": "SYNTAX"},
            {"code": "BUILD_FAILURE"},
            {"goal": "unrelated"},
            {"sourceSpan": None},
            {"sourceSpan": v.span("tests/caller.rt", 6)},
            {"generatedSpan": v.span("app/src/main.rt", line)},
            {"propertyId": "V02"},
            {"logRef": "check/link/dev/0/launch.log"},
            {"log": details + details},
            {"log": details + "error: tool failed\n"},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(**change)
        for altered in (
            details.replace("1000001", "1000000"),
            details.replace("known.args.n", "known.args.q"),
            details.replace("line 7", "line 5"),
            details.replace("dispatch-requires-stock", "reserve-requires-stock"),
            details.replace(v.WITNESS, "timeout"),
        ):
            with self.assertRaises(ValueError):
                check(log=altered, facts=[altered, formula])


class Authentic(unittest.TestCase):
    """Use only the original archived failed build, never compile the submission."""

    @classmethod
    def setUpClass(cls):
        if CAPTURE is None:
            raise unittest.SkipTest("requires trusted R2 capture via --capture")
        sums = CAPTURE / "checksums.txt"
        if v.sha(sums) != CLOSURE:
            raise ValueError("unapproved historical fixture")
        cls.link = CAPTURE / LINK
        expected = {}
        for line in sums.read_text().splitlines():
            sha, path = line.split("  ", 1)
            if path.startswith(LINK):
                expected[v.cap.key(path[len(LINK) :])] = sha
        if expected != v.snapshot(cls.link):
            raise ValueError("changed historical capture")
        launch = v.read(cls.link / "program/launch.command.json")
        cls.work = Path(launch["cwd"])
        cls.remote = Path(
            "/work/guest/credits-api/out/p-b83e1863c3353172113c596c86c54461/build/link"
        )
        cls.sources = {
            f"{area}/{k}": value
            for area, files in v.read(cls.link / "inputs.json").items()
            for k, value in files.items()
        }
        cls.nodes = v.proofs.graph(v.read(cls.link / "program.json"), "credits")
        cls.events = v.proofs.events(
            cls.link / "program", "credits", cls.work, cls.remote / "program", True
        )
        cls.rows = list(v.proofs.logs(cls.link / "program/spawns.json"))

    def test_exact_native_spawns(self):
        observed = v.program(self.link, "credits", self.work, self.remote)
        v.launcher(
            self.link / "program",
            self.work,
            self.remote / "program",
            "//app:credits",
            observed["invocation"],
            1,
        )
        self.assertEqual(observed["actions"], 11)
        self.assertEqual(observed["failed"], v.proofs.BIN + "app/credits.tests.theorem")
        self.assertEqual(observed["siblingPublishSha256"], observed["verdictSha256"])
        self.assertEqual(
            observed["verdictSha256"],
            "b83529342573d357f529cd19178b767b7f203e6a8eb4bc0bf990098c7d294b4e",
        )

    def test_mixed_evidence_is_rejected(self):
        def refuse(rows=None, events=None, sources=None):
            with self.assertRaises(ValueError):
                v.failure(
                    self.rows if rows is None else rows,
                    "credits",
                    self.nodes,
                    self.sources if sources is None else sources,
                    self.events if events is None else events,
                )

        refuse(events=self.events | {"failed": {}})
        refuse(sources=self.sources | {v.GENERATED: "0" * 64})
        for suffix in (".tests.theorem", ".theorem", ".verdict", ""):
            target = v.proofs.BIN + "app/credits" + suffix
            row = v.only((r for r in self.rows if target in r["listedOutputs"]), target)
            remaining = [r for r in self.rows if r is not row]
            with self.subTest(suffix=suffix):
                refuse(remaining)
                refuse([*remaining, row | {"cacheHit": True}])
                refuse([*remaining, row | {"exitCode": 124}])
                refuse([*remaining, row, row])
                if not suffix:
                    changed = copy.deepcopy(row)
                    changed["actualOutputs"][0]["digest"]["hash"] = "0" * 64
                    refuse([*remaining, changed])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", type=Path)
    parser.add_argument("-v", action="store_true")
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    if args.capture:
        CAPTURE = args.capture.absolute()
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(Authentic))
    outcome = unittest.TextTestRunner(verbosity=2 if args.v else 1).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
