"""Source and refusal checks only. These tests never invoke Bazel or produce release evidence."""

from copy import deepcopy
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.sensitivity.cases import CASES, MAIN, prepare
from toolchain.sensitivity.probe import PROJECTS, audit, check_diagnostic, generate, observed


class Checks(unittest.TestCase):
    def test_inventory(self):
        names = {c.name for c in CASES}
        self.assertEqual(len(names), len(CASES))
        self.assertEqual(names, {"shared", "route", "handler", "argument", "write", "contradiction",
                                 "equality", "branch", "clause", "induction", "stutter", "refusal",
                                 "witness-link", "stateless-write"})
        self.assertEqual(set(PROJECTS), {c.project for c in CASES})

    def test_ambiguous_edit(self):
        case = next(c for c in CASES if c.name == "argument")
        with tempfile.TemporaryDirectory() as area:
            root = Path(area)
            source = root / "reference" / MAIN
            source.parent.mkdir(parents=True)
            source.write_text(case.edits[0][1] * 2)
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                prepare(root / "reference", root, case)

    def test_missing_and_other_goals_fail(self):
        case = next(c for c in CASES if c.name == "refusal")
        fixture = {"generatedSpan": {"path": MAIN}, "phase": "proof", "logRef": "program/launch.log",
                   "message": "offline parser fixture", "kind": "openGoal", "function": "reserve",
                   "goals": [{"id": "returns-clause-reject", "statement": "specs.RejectSame", "line": 1}]}
        check_diagnostic(case, [fixture], {})
        for fault in ("duplicate", "absent", "invalid", "infrastructure", "function", "clause", "statement"):
            item = deepcopy(fixture)
            if fault == "invalid":
                item["kind"] = "rejectedProof"
            elif fault == "infrastructure":
                item["phase"] = "tool"
            elif fault == "function":
                item["function"] = "dispatch"
            elif fault == "clause":
                item["goals"][0]["id"] = "returns-clause-balance"
            elif fault == "statement":
                item["goals"][0]["statement"] = "specs.Balance"
            entries = {"duplicate": [item, item], "absent": []}.get(fault, [item])
            with self.subTest(fault=fault), self.assertRaises((ValueError, AssertionError, RuntimeError)):
                check_diagnostic(case, entries, {})


def binding_rehearsal(driver, work):
    """Use a locked local Rust libtest build for generation and binding only."""
    work.mkdir(mode=0o700)
    shutil.copyfile(driver, work / "engine-tests")
    (work / "engine-tests").chmod(0o500)
    for name in PROJECTS:
        project = work / name
        project.mkdir()
        original = generate(work, project, name)
        reference = project / "generated"
        clean = project / "unchanged"
        clean.mkdir()
        if audit(work, clean, name, reference)["violation"] is not None:
            raise AssertionError(f"unchanged {name} refused")
        for case in (c for c in CASES if c.project == name):
            folder = project / case.name
            folder.mkdir()
            candidate, sites = prepare(reference, folder, case)
            active = observed(candidate)
            if active.keys() != original.keys() or {p for p in active if active[p] != original[p]} != set(sites):
                raise AssertionError(f"unrelated edit {case.name}")
            result = audit(work, folder, name, candidate)["violation"]
            if result is None or result["kind"] != case.binding:
                raise AssertionError(f"wrong refusal {case.name}: {result}")
            print(f"{name}/{case.name} binding refusal {result['kind']}")
        if observed(reference) != original:
            raise AssertionError(f"regeneration drift {name}")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--binding-only":
        binding_rehearsal(Path(sys.argv[2]).resolve(strict=True), Path(sys.argv[3]).absolute())
    else:
        unittest.main()
