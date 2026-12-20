"""Observer self-checks only. None of these supplies a T11 or T12 result.

Run with python3 -IB toolchain/cli/acceptance/test_offline.py -v.
Optional --link and --generated refer to authentic prior build artifacts.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).absolute().parent))
import capture

capture.verified_review()
import expectations
import pilots
import run
import tamper

INPUT = capture.REPO / "toolchain/cli/inputs"
ROOT = capture.REPO / "examples/inventory"


class Observer(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.scratch = Path(folder.name).resolve(strict=True)

    def test_inventory(self):
        cli = expectations.cli_inventory()
        policy = expectations.policy_inventory()
        self.assertEqual(len(cli), 68)
        self.assertEqual(len(policy), 55)
        self.assertEqual(
            {name for name, row in policy.items() if row["flow"] == "trial"}, set(expectations.TRIALS)
        )
        expected = expectations.controls(
            "base", self.scratch / "slot/project", {"text": "T", "json": "J"}, "inventory"
        )
        for name, spec in cli.items():
            with self.subTest(case=name):
                self.assertEqual(set(expectations.FIELDS.get(spec["scenario"], {})), set(spec["fields"]))
                cmd = expectations.substitutions(spec, expected)
                self.assertEqual(cmd["argv"][0], str(capture.BIN))
                self.assertFalse(any(variable.startswith("$") for variable in cmd["argv"]))
                self.assertTrue(cmd["cwd"].startswith("/"))
        self.assertTrue(run.Operator.affects("operator", "T12"))
        self.assertTrue(run.Operator.affects("json-open", "T11"))
        self.assertTrue(run.Operator.affects("json-open", "T12"))
        self.assertFalse(run.Operator.affects("policy-escape-symlink", "T12"))
        self.assertFalse(run.Operator.affects("priority.32", "T11"))

    def test_bytes(self):
        self.assertEqual(capture.compact({"b": 1, "a": "≥"}), '{"a":"≥","b":1}'.encode())
        for unsafe in ("", ".", "../foo", "/a", "foo//b", "foo\\bar", "\x00"):
            with self.assertRaises(ValueError):
                capture.key(unsafe)
        for malformed in ('{"x":0,"x":1}', '{"y":Infinity}', '{"z":NaN}'):
            with self.assertRaises(ValueError):
                capture.decode(malformed)

    def test_isolated_edits(self):
        self.assertIn(capture.PILOTS.encode(), capture.verified_review())
        original = capture.snapshot(ROOT, skip=("out",))
        for role, affected in (
            ("open", {"bodies/reserve.rt"}),
            ("unknown", {"bodies/reserve.rt"}),
            ("truncation", {"state/Stock.rt"}),
            ("failed", {"tests/caller.rt", "policy/unit.json"}),
            ("survived", set()),
            ("normal", set()),
            ("priority", set()),
            ("timeout", set()),
            ("unproved", set()),
        ):
            with self.subTest(role=role):
                target = self.scratch / role
                rules = capture.read(INPUT / "reviews/inventory.json")
                bundle, project = target / "bundle", target / "project"
                for key in ("tests", "mutations"):
                    capture.copy(INPUT / rules[key], bundle / rules[key])
                for path in (project, bundle / rules["baseline"]):
                    shutil.copytree(ROOT, path, ignore=shutil.ignore_patterns("out"))
                tests = capture.read(bundle / rules["tests"])
                mutants = capture.read(bundle / rules["mutations"])
                self.assertEqual(pilots.controls(rules, bundle), [])
                self.assertTrue(min(rules["required"]) > 1000)
                pilots.negative(role, rules, project, bundle)
                post = capture.snapshot(project)
                self.assertEqual(set(post), set(original))
                self.assertEqual({k for k in post if post[k] != original[k]}, affected)
                self.assertEqual(capture.read(bundle / rules["tests"]), tests)
                now = capture.read(bundle / rules["mutations"])
                if role == "survived":
                    self.assertEqual(now["cases"][:-1], mutants["cases"])
                    self.assertEqual(now["cases"][-1]["id"], "C-SURVIVES")
                else:
                    self.assertEqual(now, mutants)
                if role == "truncation":
                    self.assertEqual((project / "state/Stock.rt").read_text().count("pub fn fragile_"), 101)
                if role == "failed":
                    added = project / "tests/caller.rt"
                    self.assertTrue(added.read_bytes().startswith((ROOT / "tests/caller.rt").read_bytes()))
                    self.assertIn("fn negative_control", added.read_text())
                if role not in {"open", "unknown"}:
                    self.assertEqual(post, capture.snapshot(bundle / rules["baseline"]))
        self.assertEqual(original, capture.snapshot(ROOT, skip=("out",)))

    def test_archive(self):
        source = self.scratch / "logs"
        dest = self.scratch / "records.tar.zst"
        capture.put(source / "command/empty", b"")
        capture.put(source / "command/long", bytes(range(256)) * 10000)
        capture.put(source / "nested/µ", b"opaque\n\x00")
        recorded = capture.snapshot(source)
        self.assertEqual(run.pack(source, dest), capture.sha(dest))
        self.assertEqual(capture.read(self.scratch / "records.tar.zst.files.json"), recorded)
        os.link(source / "nested/µ", source / "shared")
        with self.assertRaises(ValueError):
            capture.snapshot(source)
        (source / "shared").unlink()
        (source / "link").symlink_to(dest)
        with self.assertRaises(ValueError):
            run.pack(source, self.scratch / "forbidden.tar.zst")
        self.assertFalse((self.scratch / "forbidden.tar.zst").exists())

    def test_link_evidence(self):
        slot = self.scratch / "slot"
        target = slot / "project/api.toml"
        link = slot / "project/out/inert/report.md"
        capture.put(target, b"controller self-check")
        link.parent.mkdir(parents=True)
        link.symlink_to(target)
        with self.assertRaises(ValueError):
            run.preserve_links(slot, "unexpected", self.scratch / "failed")
        self.assertTrue(link.is_symlink())
        run.preserve_links(slot, "json-report.escape", self.scratch / "failed")
        self.assertEqual(
            capture.read(self.scratch / "failed/json-report.escape.links.json"),
            {"project/out/inert/report.md": str(target)},
        )
        self.assertFalse(link.is_symlink())
        self.assertEqual(target.read_bytes(), b"controller self-check")

    def test_interrupted_archive(self):
        root = self.scratch / "incomplete"
        incident = self.scratch / "incident"
        trace = "failures/setup.log"
        capture.put(root / "observations" / trace, b"local observer test")
        capture.put(root / "slot/incomplete.stderr", b"interrupted")
        run.incident(root, incident, "self-check only", crash=True)
        self.assertEqual((incident / trace).read_bytes(), b"local observer test")
        self.assertEqual(capture.read(incident / "observer-crash.tar.zst.files.json"), capture.snapshot(root))
        with self.assertRaises(FileExistsError):
            run.incident(root, incident, "repeated", crash=True)

    def test_guest_binary_measurements(self):
        private = self.scratch / "tools.jsonl"
        tools = {run.ZSTD, capture.STRACE}
        rows = [
            [str(path), "0o755", "file", path.stat().st_size, capture.sha(path)] for path in sorted(tools)
        ]
        capture.put(private, b"".join(capture.compact(row) + b"\n" for row in rows))
        plan = {"image": "self-check@sha256:" + capture.sha(private)}
        capture.measured_tools(private, plan, tools)
        with self.assertRaises(ValueError):
            capture.measured_tools(private, plan, tools | {Path("/usr/bin/true")})
        with private.open("ab") as out:
            out.write(capture.compact(rows[-1]) + b"\n")
        with self.assertRaises(ValueError):
            capture.measured_tools(private, plan, tools)
        with self.assertRaises(ValueError):
            capture.measured_tools(private, {"image": "self-check@sha256:" + capture.sha(private)}, tools)

    def test_real_process_trace(self):
        executable = "/usr/bin/python3"
        for code, count, checkers in (
            ("pass", 0, 0),
            ('import subprocess;subprocess.run(["/usr/bin/true"],check=True,env={})', 1, 0),
            (
                'import os;f=os.open("/usr/bin/true",os.O_RDONLY);os.execve(f"/proc/self/fd/{f}",["true"],{})',
                0,
                1,
            ),
        ):
            with self.subTest(work=code):
                trace = self.scratch / f"trace-{count}-{checkers}"
                subprocess.run(
                    [
                        capture.STRACE,
                        "-f",
                        "--seccomp-bpf",
                        "-qq",
                        "-s",
                        "512",
                        "-e",
                        "trace=execve,execveat",
                        "-o",
                        trace,
                        executable,
                        "-IB",
                        "-c",
                        code,
                    ],
                    env=capture.BASE_ENV,
                    stdin=subprocess.DEVNULL,
                    check=True,
                    timeout=30,
                )
                measured = capture.observe(trace, range(checkers), launcher=executable)
                self.assertEqual(measured[0], count)
                with self.assertRaises(ValueError):
                    capture.observe(trace, range(checkers + 1), launcher=executable)
                with self.assertRaises(ValueError):
                    capture.observe(trace, range(checkers))
                with trace.open("ab") as output:
                    output.write(b"unexpected unclassified line\n")
                with self.assertRaises(ValueError):
                    capture.observe(trace, range(checkers), launcher=executable)


class ArchivedInputs(unittest.TestCase):
    link = generated = None

    def test_inert_generation_edits(self):
        if not (self.link and self.generated):
            self.skipTest("optional independent generation and link archives were not supplied")
        with tempfile.TemporaryDirectory() as work:
            app = Path(work).resolve() / "project"
            shutil.copytree(ROOT, app, ignore=shutil.ignore_patterns("out"))
            pilot = SimpleNamespace(app=app, run_id="inert", selected=app / "out/inert")
            root = pilot.selected
            shutil.copytree(self.generated, root / "generated")
            for name in ("ir.json", "bindings.json", "openapi.json"):
                capture.copy(self.generated / name, root / name)
            for name in ("program.json", "program/launch.command.json", "program/spawns.json"):
                capture.copy(self.link / name, root / "build/link" / name)
            # Merely an empty scratch input for stateless edit construction.
            capture.save(root / "state.json", {})
            original = capture.snapshot(app)
            static = [k for k, v in expectations.policy_inventory().items() if v["flow"] == "static"]
            additional = [
                "graph-only",
                "publish",
                "exclusion",
                "stale-goal",
                "stale-bindings",
                "stale-ir",
                "stale-oas",
                "input-source",
                "input-test",
                "input-policy",
                "input-proof",
                "input-spec-import",
                "input-generated",
            ]
            self.assertEqual(len(static), 19)
            for name in static + additional:
                with self.subTest(case=name):
                    changes, cause = tamper.specific(name, pilot, None, None, None)
                    self.assertTrue(changes)
                    self.assertEqual(cause["phase"], "policy")
                    for path, data in changes.items():
                        initial = original.get(path)
                        self.assertNotEqual(initial, capture.digest(data) if data is not None else None)
                        self.assertEqual(
                            cause["code"], "EVIDENCE_DRIFT" if path.startswith("out/") else "REVIEW_DRIFT"
                        )
            self.assertEqual(original, capture.snapshot(app))


if __name__ == "__main__":
    options = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    options.add_argument("--link", type=Path)
    options.add_argument("--generated", type=Path)
    args, rest = options.parse_known_args()
    ArchivedInputs.link = args.link.resolve(strict=True) if args.link else None
    ArchivedInputs.generated = args.generated.resolve(strict=True) if args.generated else None
    unittest.main(argv=[sys.argv[0], *rest])
