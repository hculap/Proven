"""ARM-safe fixture tests. No verifier, shell, server, SDK, downloads or archive extraction."""

import argparse
import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(REPO / "tests/iteration-rejection"), str(REPO)]

from claims import LIMITS, MAIN, TARGET, cases, check_goal
from observe import authority, build_files, isolated_change, refused, retained
from records import VALIDATION, WORK, producers

from toolchain.actions import spawns
from toolchain.cli.prepare import read, sha, snapshot
from toolchain.invoke import write
from toolchain.sensitivity.cases import prepare
from toolchain.sensitivity.diagnostics import confirm_transcripts


def simulation(case, source):
    """Minimal renderer fixture for testing the reader, without an engine receipt."""
    line = 41 if case.function == "admit" else 49
    text = source.read_text().splitlines()[line - 1]
    diagnostic = {
        "phase": "proof",
        "kind": "openGoal",
        "logRef": "program/launch.log",
        "function": case.function,
        "message": f"`{case.function}` has goals that its tactic doesn't prove",
        "generatedSpan": {"path": MAIN, "line": line, "column": 1, "endLine": line, "endColumn": 2},
        "goals": [{"id": case.goal, "line": case.goal_line, "statement": case.statement}],
    }
    diagnostic["details"] = (
        f"error: {diagnostic['message']}\n --> {MAIN}:{line}:1\n   |\n{line} | {text}\n   | ^\n"
        f"    goal {case.goal}, line {case.goal_line} : {case.statement}\n"
    )
    return diagnostic


class ReaderTests(unittest.TestCase):
    def test_isolated_contents_cache_is_the_only_build_file_difference(self):
        private = WORK / "rejection-equality-abc12345"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            module = (REPO / "MODULE.bazel").read_bytes().replace(
                b'path = "upstream/rattle"', b'path = "../../upstream/rattle"'
            )
            (folder / "MODULE.bazel").write_bytes(module)
            config = (
                "build --define checked=off\n"
                "build --incompatible_strict_action_env\n"
                "build --sandbox_default_allow_network=false\n"
                "build --jobs=4\nbuild --keep_going\n"
                "test --nocache_test_results\ntest --test_output=all\n"
                f"common --repository_cache={WORK}/home/.cache/bazel/_bazel_runner/cache/repos/v1\n"
                f"common --repo_contents_cache={private}/home/repos\n"
                "common --repository_disable_download\n"
            ).encode()
            path = folder / ".bazelrc"
            path.write_bytes(config)
            self.assertTrue(build_files(folder, private))
            self.assertFalse(build_files(folder, WORK / "admission"))
            self.assertFalse(build_files(folder, WORK / "rejection-equality-abc12346"))
            for other in (
                config.replace(b"checked=off", b"checked=take"),
                config.replace(b"/repos/v1", b"/repos/v2"),
                config.replace(b"home/repos", b"home/../home/repos"),
                config + f"common --repo_contents_cache={private}/home/repos\n".encode(),
                config + b"build --jobs=5\n",
            ):
                path.write_bytes(other)
                self.assertFalse(build_files(folder, private))
            path.write_bytes(config)
            (folder / "MODULE.bazel").write_bytes(module + b"\n")
            self.assertFalse(build_files(folder, private))

    def test_domain_and_effects(self):
        for view, limit in {"baseline": 4, "edited": 6, "repair": 8}.items():
            _, data = authority(view)
            table = {c.name: c for c in cases(view)}
            self.assertEqual(LIMITS[view], limit)
            self.assertEqual(
                {name: case.line for name, case in table.items()},
                {
                    "contradiction": 42,
                    "equality": 42,
                    "missing-allow": 45,
                    "missing-deny": 45,
                    "commit-invalid": 57,
                    "commit-valid": 60,
                },
            )
            self.assertIn("a.now.units ≤ 0", table["contradiction"].changed)
            self.assertIn(f"a.now.units ≢ {limit}", table["equality"].changed)
            self.assertEqual(table["missing-allow"].changed, "allowed: false")
            self.assertEqual(table["missing-deny"].changed, "allowed: true")
            self.assertEqual(table["commit-invalid"].changed, "commit: true, effect: Effect::NoCall")
            self.assertEqual(table["commit-valid"].changed, "commit: true, effect: Effect::Ran_admit(a, o)")
            domain = set(range(1, 101))
            self.assertFalse({x for x in domain if x <= 0})
            self.assertEqual(domain - {x for x in domain if x != limit}, {limit})
            for case in table.values():
                wanted = case.expectation(limit)["required"]
                self.assertIs(wanted["commit"], False)
                self.assertEqual(wanted["after"], "Seed")
                if case.sample in domain:
                    self.assertIs(wanted["allowed"], data["witnesses"][str(case.sample)])
                    self.assertEqual(wanted["effect"], "Ran_admit")
                else:
                    self.assertIsNone(wanted["allowed"])
                    self.assertEqual(wanted["effect"], "NoCall")
            self.assertIs(table["missing-allow"].expectation(limit)["required"]["allowed"], True)
            self.assertIs(table["missing-deny"].expectation(limit)["required"]["allowed"], False)
        with self.assertRaises(KeyError):
            list(cases("broken"))

    def test_goal_requires_source_and_both_renderers(self):
        with tempfile.TemporaryDirectory() as space:
            folder = Path(space)
            source = folder / "input" / MAIN
            source.parent.mkdir(parents=True)
            source.write_text("synthetic renderer test\n" * 70)
            log = folder / "link/program/launch.log"
            log.parent.mkdir(parents=True)
            for view in LIMITS:
                for case in cases(view):
                    with self.subTest(view=view, case=case.name):
                        item = simulation(case, source)
                        self.assertEqual(check_goal(case, [item]), item["goals"][0])
                        block = item["details"] + "\nfound 1 error\n"
                        text = "".join(
                            f"ERROR: Checking the theorem of {label} failed: (Exit 1):\n{block}"
                            for label in (TARGET, VALIDATION)
                        )
                        failure = {
                            "sites": {MAIN: sha(source)},
                            "validationFailed": True,
                            "transcript": block,
                        }
                        log.write_text(text)
                        confirm_transcripts(folder, case, failure, [item])
                        log.write_text(text.replace(VALIDATION, "//app:other.tests"))
                        with self.assertRaises(ValueError):
                            confirm_transcripts(folder, case, failure, [item])
                        for change in (
                            {"phase": "syntax"},
                            {"function": "other"},
                            {"goals": []},
                            {"kind": "rejectedProof"},
                            {"details": item["details"] * 2},
                            {"generatedSpan": item["generatedSpan"] | {"line": 1}},
                        ):
                            with self.assertRaises(ValueError):
                                check_goal(case, [item | change])
                        for key, value in (
                            ("id", "returns"),
                            ("line", 1),
                            ("statement", case.statement + " false"),
                        ):
                            altered = copy.deepcopy(item)
                            altered["goals"][0][key] = value
                            with self.assertRaises(ValueError):
                                check_goal(case, [altered])
                        with self.assertRaises(ValueError):
                            check_goal(case, [item, item])


class HistoricalTests(unittest.TestCase):
    """Only original expanded archives whose complete SHA-256 ledger matches the frozen study."""

    archives = None

    @classmethod
    def setUpClass(cls):
        if not cls.archives:
            raise unittest.SkipTest("use --archives for authenticated historical inputs")
        cls.inputs = {}
        for view in LIMITS:
            _, data = authority(view)
            evidence = cls.archives / f"iteration-domain-{view}/evidence"
            result = retained(evidence, view, None, None, data["evidence"]["checksumsSha256"])
            if result["scope"] != "historical positive only" or result["releaseCredit"] is not False:
                raise ValueError("unexpected historical scope")
            cls.inputs[view] = evidence / "domain"

    def test_all_isolated_deltas(self):
        for view, folder in self.inputs.items():
            reference = folder / "reference"
            _, data = authority(view)
            for case in cases(view):
                with self.subTest(view=view, case=case.name), tempfile.TemporaryDirectory() as scratch:
                    target = Path(scratch)
                    candidate, sites = prepare(reference, target, case)
                    self.assertEqual(sites, {MAIN: case.line})
                    write(target / "candidate.json", snapshot(candidate))
                    write(target / "expectation.json", case.expectation(LIMITS[view]))
                    altered = isolated_change(target, reference, data, case)
                    self.assertNotEqual(altered[MAIN], data["generated"][MAIN])
                    clean_diff = (target / "change.diff").read_bytes()
                    (target / "change.diff").write_text("different change\n")
                    with self.assertRaises(ValueError):
                        isolated_change(target, reference, data, case)
                    (target / "change.diff").write_bytes(clean_diff)
                    (candidate / "instance.json").write_text("{}")
                    with self.assertRaises(ValueError):
                        isolated_change(target, reference, data, case)

    def test_require_exact_policy_refusal(self):
        for view, folder in self.inputs.items():
            clean = read(folder / "before.report.json")
            for case in cases(view):
                violation = case.violation
                for other in (None, violation | {"line": 1}, violation | {"message": "unrelated"}):
                    with (
                        self.subTest(view=view, case=case.name, other=other),
                        patch("observe.comparison", return_value=clean | {"violation": other}),
                        self.assertRaisesRegex(ValueError, "different policy result"),
                    ):
                        refused(folder.parent, view, case)

    def test_reject_incomplete_manifest(self):
        for view, folder in self.inputs.items():
            with self.assertRaisesRegex(ValueError, "incomplete or wrong acquisition"):
                retained(folder.parent, view, None, None, "0" * 64)

    def test_spawns_and_rejection_shape(self):
        folder = self.inputs["baseline"]
        path = folder / "link/program/spawns.json"
        actions = read(folder / "link/engine.json")["program"]
        raw = list(spawns(path))
        with patch("records.spawns", return_value=raw):
            producers(path, actions, True)
            body = next(
                row for row in raw if row["targetLabel"] == TARGET and row["mnemonic"] == "RattleBodies"
            )
            for edit in (
                {"cacheHit": True},
                {"runner": "other"},
                {"commandArgs": body["commandArgs"] + ["--only"]},
            ):
                with patch.dict(body, edit), self.assertRaises(ValueError):
                    producers(path, actions, True)
            with patch.dict(actions["sources"], {MAIN: "0" * 64}), self.assertRaises(ValueError):
                producers(path, actions, True)
            with self.assertRaises(ValueError):
                producers(path, actions | {"validationFailed": True}, False)

        # Exercise the rejection predicate in memory only. There is deliberately
        # no native rejection, renderer or complete receipt in this unit test.
        skip = {"RattleVerdict", "RattlePublish"}
        actions["actions"] = [x for x in actions["actions"] if x["mnemonic"] not in skip]
        actions["validationFailed"] = True
        truncated = [row for row in raw if row["mnemonic"] not in skip]
        for group, label, key, empty in (
            (actions["actions"], "target", "outputs", {}),
            (truncated, "targetLabel", "actualOutputs", []),
        ):
            for row in group:
                if row[label] in (TARGET, VALIDATION) and row["mnemonic"] == "RattleTheorem":
                    row["exitCode"] = 1
                    row[key] = empty
        with patch("records.spawns", return_value=truncated):
            producers(path, actions, False)
            with self.assertRaises(ValueError):
                producers(path, actions | {"validationFailed": False}, False)
            with patch.dict(body, {"exitCode": 1}), self.assertRaises(ValueError):
                producers(path, actions, False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--archives", type=Path)
    options, rest = parser.parse_known_args()
    HistoricalTests.archives = options.archives
    unittest.main(argv=[sys.argv[0], *rest])
