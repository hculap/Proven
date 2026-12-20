"""Static observer tests only. No project, model or Rattle execution.

Run with python3 -IBS toolchain/cli/acceptance/test_validation.py -v
Add --capture out/input/study/ai06-validation for the separately authenticated
R2 evidence extracted by the procedure in docs/operator/diagnostics.md.
Add --pilot out/input/50594270485-validation/source/validation.tar.zst
for the original supplementary R4 failure, including its non-qualifying
strict response. This test never executes an archived file.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import validation as v

INVENTORY = v.cap.REPO / "examples/inventory"
CLOSURE = "04c9c3514068c8a330a2cfa3c7f603be82a14acd9c64383ad25838a27cf155fe"
LINK = "state/guest/credits-api/out/p-b83e1863c3353172113c596c86c54461/build/link/"
CAPTURE = None
PILOT = None
PILOT_SHA = "fcf2931b11945dfce71a9f99f1a339dc679319cf1b3af0f17d094b4f27eef075"
PILOT_SUMS = "532cd340e520ee166dd244e5a4fef8b674a4456430e5bc03af17fd57f70b4daa"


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
        formula = "⟦specs.ValidStock s⟧ where s = { a = args.n; b = 0; }"
        details = (
            f"error: {v.MESSAGE}\n --> app/src/witnesses.rt:{declaration}:1\n"
            "  |\n5 | fn check_outside_stock(n: u32) -> bool {\n  | ^\n"
            "      if-n-gt1000001 : { is : args.n ≤ 1000001; }\n"
            f"    goal {v.GOAL}, line {line} : {formula}\n"
            "      -- the goal does not follow.\n"
            "      -- The hypotheses hold, and the goal fails, where it asks for "
            "`Prim.Native.Nat.◌≤◌ known.args.n 1000000`, at `known.args.n` = `1000001`\n"
            "      from Rattle.inventory.crate.needs use "
            "witnesses-check_outside_stock-dispatch-trial-requires-clause-stock-goal\n"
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
            {"log": details + "      -- at `known.args.n` = `1`\n"},
            {"facts": [details, formula.replace("b = 0", "b = 1")]},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(**change)
        for altered in (
            details.replace("1000001", "1000000"),
            details.replace("known.args.n", "known.args.q"),
            details.replace("line 7", "line 5"),
            details.replace("1000000`", "1000001`"),
            details.replace("◌≤◌", "◌<◌"),
            details.replace("args.n ≤", "args.n ≥"),
            details.replace("clause-stock-goal", "clause-other-goal"),
            details.replace(v.WITNESS, "timeout"),
        ):
            with self.assertRaises(ValueError):
                check(log=altered, facts=[altered, formula])

    def test_exact_dispatch_precondition_and_checked_definition(self):
        source = (INVENTORY / "specs/Contract.antt").read_text()
        main = (
            "#[total]\npub fn dispatch(s: Stock, cmd: Command) -> Transition\n"
            "    requires stock { specs.ValidStock s }\n"
        )
        v.obligation(source, source, main)
        changed = source.replace("s.a ≤ 1000000", "s.a ≤ 1000001")
        for edit in (
            (changed, changed, main),
            (source, changed, main),
            (source, source + source, main),
            (source, source, main.replace("dispatch", "reserve")),
            (source, source, main.replace("requires stock", "requires weaker")),
            (source, source, main.replace("specs.ValidStock s", "true")),
        ):
            with self.assertRaises(ValueError):
                v.obligation(*edit)


class InventoryCapture(unittest.TestCase):
    """Recheck the raw R4 archive while preserving both original failures."""

    @classmethod
    def setUpClass(cls):
        if PILOT is None:
            raise unittest.SkipTest("requires trusted R4 pilot via --pilot")
        if v.sha(PILOT) != PILOT_SHA:
            raise ValueError("unapproved inventory archive")
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name) / "validation-pilot"
        actual = {}
        with subprocess.Popen(
            ["zstd", "-qdc", "--", PILOT], stdout=subprocess.PIPE
        ) as process:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                for member in archive:
                    if member.isdir():
                        continue
                    name = v.cap.key(member.name)
                    if not member.isfile() or name in actual:
                        raise ValueError("unsafe inventory archive")
                    stream = archive.extractfile(member)
                    if name == "validation.sha256":
                        sums = stream.read()
                        if v.digest(sums) != PILOT_SUMS:
                            raise ValueError("unexpected inventory manifest")
                        continue
                    if not name.startswith("validation-pilot/"):
                        raise ValueError("unrelated inventory file")
                    if (
                        name.startswith(
                            (
                                "validation-pilot/work/project/out/",
                                "validation-pilot/calls/",
                            )
                        )
                        and "/link/upstream/" not in name
                    ):
                        # Only data files, with no executable mode or link restoration.
                        destination = cls.root.parent / name
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        with destination.open("xb") as target:
                            shutil.copyfileobj(stream, target)
                        actual[name] = v.sha(destination)
                    else:
                        actual[name] = hashlib.file_digest(stream, "sha256").hexdigest()
            if process.wait(timeout=10) != 0:
                raise ValueError("inventory decompression failed")
        expected = {line[66:]: line[:64] for line in sums.decode().splitlines()}
        if len(expected) != 476 or expected != actual:
            raise ValueError("changed inventory pilot")

    def call(self, cmd, stage):
        saved = self.root / "calls" / cmd
        record = v.read(saved / "observed.json")
        self.assertEqual((saved / "stdout").read_text(), record["stdout"])
        self.assertEqual((saved / "stderr").read_text(), record["stderr"])
        run = (
            self.root
            / "work/project/out"
            / v.cap.identifier(v.cap.decode(record["stdout"])["runId"])
        )
        request = v.read(run / stage / "request.json")
        module = Path(request["root"])
        link = run / stage / "link"
        remote = Path(request["link"])
        self.assertEqual(
            remote, Path(record["cwd"]) / "out" / run.name / stage / "link"
        )
        v.obligation(
            (run / "source/specs/Contract.antt").read_text(),
            (run / "generated/app/specs/Lib.antt").read_text(),
            (run / "generated/app/src/main.rt").read_text(),
        )
        self.assertFalse((link / "products").exists())
        self.assertFalse((run / "bin").exists())
        return record, run, link, module, remote

    def test_exact_native_check(self):
        record, run, link, module, remote = self.call("check", "check")
        answer = v.reply(record, "check")
        self.assertEqual(answer["runId"], "p-b03856c9bf954b4851dd23a7bf2f09eb")
        issue = answer["diagnostics"][0]
        ref = "check/link/dev/1/launch.log"
        v.witness(
            issue,
            (run / ref).read_text(),
            (run / "source/tests/caller.rt").read_text(),
            (run / "generated/app/src/witnesses.rt").read_text(),
            ref,
        )
        attempts = [v.development(link, module, remote, "inventory", i) for i in (0, 1)]
        observed = answer["data"]["development"]
        self.assertEqual(observed["status"], "OPEN")
        self.assertEqual(observed["phase"], "proof")
        self.assertEqual(observed["attempts"], attempts[:1])
        self.assertEqual(observed["validationAttempts"], attempts[1:])
        self.assertEqual(observed["diagnostics"], attempts[1]["diagnostics"])
        self.assertEqual(issue["facts"][0], observed["diagnostics"][0]["details"])
        self.assertEqual(issue["sourceSpan"], v.span(v.CALLER, 122))
        self.assertEqual(issue["generatedSpan"], v.span(v.GENERATED, 124))

    def test_reject_original_strict_result_despite_matching_native_failure(self):
        record, run, link, module, remote = self.call("prove", "build")
        self.assertEqual(run.name, "p-da735d2bc10f8822f879a8211cf4e4af")
        self.assertEqual(record["status"], 6)
        issue = v.cap.decode(record["stdout"])["diagnostics"][0]
        self.assertEqual(issue["code"], "BUILD_FAILURE")
        self.assertIn("unexpected existing artifact", issue["message"])
        with self.assertRaisesRegex(ValueError, "missing validation-only rejection"):
            v.reply(record, "prove")
        # Compare original native diagnostics directly. No synthetic CLI record.
        check = v.read(self.root / "calls/check/stdout")
        details = check["diagnostics"][0]["facts"][0]
        self.assertEqual((link / "program/launch.log").read_text().count(details), 1)
        siblings = v.program(link, "inventory", module, remote)
        self.assertEqual(siblings["actions"], 11)
        self.assertEqual(siblings["invocation"], "25749d83-340a-4c53-8ae8-98e5e18d7a97")
        self.assertEqual(
            siblings["failed"], v.proofs.BIN + "app/inventory.tests.theorem"
        )
        self.assertEqual(siblings["siblingPublishSha256"], siblings["verdictSha256"])
        self.assertEqual(
            siblings["verdictSha256"],
            "b4a7535a8ab52f5c5ced9570a50708cde8b726b4a92598cac691e9c253d31fd3",
        )
        v.launcher(
            link / "program",
            module,
            remote / "program",
            "//app:inventory",
            siblings["invocation"],
            1,
        )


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
    parser.add_argument("--pilot", type=Path)
    parser.add_argument("-v", action="store_true")
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Controls)
    if args.capture:
        CAPTURE = args.capture.absolute()
        suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(Authentic))
    if args.pilot:
        PILOT = args.pilot.absolute()
        suite.addTests(
            unittest.defaultTestLoader.loadTestsFromTestCase(InventoryCapture)
        )
    outcome = unittest.TextTestRunner(verbosity=2 if args.v else 1).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)
