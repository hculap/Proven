"""Observer self-checks only. None of these supplies a T11 or T12 result.

Run with python3 -IB toolchain/cli/acceptance/test_offline.py -v.
Optional --link and --generated refer to authentic prior build artifacts.
"""

from __future__ import annotations

import argparse
import copy
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).absolute().parent))
import capture

capture.verified_review()
import expectations
import pilots
import run
import tamper
import workflow

INPUT = capture.REPO / "toolchain/cli/inputs"
ROOT = capture.REPO / "examples/inventory"


class Calibration(unittest.TestCase):
    """Local timing fixtures only. No submitted capture or subprocess result."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.scratch = Path(folder.name).resolve(strict=True)

    def sample(self, view, launch, *, edit=None):
        second = view == "json"
        origin = 1_700_000_000_123 + (60_000 if second else 0)
        start = (70 if second else 10) * 10**9
        args = ["proven", "prove", "--strict"] + (["--json"] if second else [])
        event = {"argv": args, "status": 0, "startNs": start, "finishNs": start + 45 * 10**9}
        request = {"runId": "p-" + view, "name": "inventory", "revision": "b" * 40}
        proof = {
            "directory": "build",
            "name": "inventory",
            "identity": "e" * 64,
            "inputSha256": "a" * 64,
            "status": "PROVED",
            "elapsedMs": 42_000,
        }
        state = dict(request, started=origin, sourceId="f" * 64, proof=proof)
        program = {
            "target": "//app:inventory",
            "archivedSha256": proof["identity"],
            "logs": {},
            "invocation": {"invocationId": view, "status": "SUCCESS"},
        }
        link = Path(tempfile.mkdtemp(dir=self.scratch)) / request["runId"] / "build/link"
        engine = {"kind": "BUILT", "program": program, "upstream": {"logs": {}}}

        def stamp(ns):
            epoch, part = divmod(origin * 10**6 + ns, 10**9)
            utc = datetime.fromtimestamp(epoch, UTC)
            return f"{utc:%Y-%m-%dT%H:%M:%S}.{part:09d}Z"

        for owner, name, (first, last) in (
            ("program", "program-graph", (10**9, 4 * 10**9)),
            ("upstream", "upstream/upstream", (5 * 10**9, 9 * 10**9)),
            ("program", "program/launch", launch),
        ):
            metric = {
                "start": stamp(first),
                "end": stamp(last),
                "elapsedSeconds": (last - first) / 10**9,
                "exitCode": 0,
                "timeout": False,
            }
            if edit and name == "program/launch":
                metric.update(edit)
            path = name + ".metrics.json"
            capture.save(link / path, metric)
            engine[owner]["logs"][path] = capture.sha(link / path)
        capture.save(link.parent / "request.json", request)
        capture.save(link / "engine.json", engine)
        return view, state, event, link, workflow.build_pins(link)

    def test_signed_whole_second(self):
        # A one-nanosecond overlap on each side of the sole admissible instant.
        a = self.sample("text", (11_000_000_000, 20_000_000_001))
        b = self.sample("json", (19_999_999_999, 37_000_000_000))
        choice = workflow.timeout_calibration([a, b])
        self.assertEqual(choice["intersectionNs"], [19_999_999_999, 20_000_000_001])
        self.assertEqual(choice["timeoutSeconds"], 20)
        self.assertNotEqual(choice["timeoutSeconds"], a[1]["proof"]["elapsedMs"] // 2000)

    def test_missing_or_unordered(self):
        a = self.sample("text", (11_001_000_000, 29_000_000_000))
        b = self.sample("json", (12_000_000_000, 25_100_000_000))
        self.assertEqual(workflow.timeout_calibration([a, b])["timeoutSeconds"], 19)
        for pair in ([a], [b, a], [a, a], [a, b, b]):
            with self.assertRaisesRegex(ValueError, "timeout calibration failed"):
                workflow.timeout_calibration(pair)
        graph = b[3] / "program-graph.metrics.json"
        graph.write_bytes(graph.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "unbound program-graph"):
            workflow.timeout_calibration([a, b])
        graph.unlink()
        with self.assertRaisesRegex(ValueError, "timeout calibration failed"):
            workflow.timeout_calibration([a, b])

    def test_inconsistent_evidence(self):
        a = self.sample("text", (11_000_000_000, 27_000_000_000))
        b = self.sample("json", (12_000_000_000, 29_000_000_000))
        for field, update in (
            (1, {"runId": "p-text"}),
            (1, {"sourceId": "0" * 64}),
            (1, {"revision": "1" * 40}),
            (1, {"started": b[1]["started"] + 2000}),
            (1, {"proof": dict(b[1]["proof"], elapsedMs=2000)}),
            (1, {"proof": dict(b[1]["proof"], inputSha256="1" * 64)}),
            (1, {"proof": dict(b[1]["proof"], identity="2" * 64)}),
            (2, {"status": 6}),
            (2, {"startNs": a[2]["startNs"]}),
            (2, {"startNs": 60 * 10**9, "finishNs": 105 * 10**9}),
        ):
            altered = copy.deepcopy(b)
            altered[field].update(update)
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, "timeout calibration"):
                workflow.timeout_calibration([a, altered])
        engine = b[3] / "engine.json"
        engine.write_bytes(engine.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "changed after verification"):
            workflow.timeout_calibration([a, b])

    def test_no_fallback(self):
        a = self.sample("text", (11_000_000_000, 21_000_000_000))
        for first, last, edit in (
            (22, 30, None),
            (21, 32, None),
            (20, 33, None),
            (20.1, 20.9, None),
            (8, 24, None),
            (25, 16, None),
            (13, 46, None),
            (12, 27, {"elapsedSeconds": 14}),
            (12, 27, {"exitCode": 124}),
            (12, 27, {"timeout": True}),
            (12, 27, {"start": "yesterday"}),
        ):
            b = self.sample("json", (round(first * 10**9), round(last * 10**9)), edit=edit)
            with (
                self.subTest(first=first, last=last, edit=edit),
                self.assertRaisesRegex(ValueError, "timeout calibration failed"),
            ):
                workflow.timeout_calibration([a, b])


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

    def test_b15_private_projection(self):
        """Real protected definitions and pilot control code, no product invocation."""
        primary = self.scratch / "primary"
        for name in capture.B15_INSPECT:
            capture.copy(INPUT / name, primary / name)
        before = capture.snapshot(primary)
        rows, local = capture.inventory_rosters(primary)
        self.assertEqual(len(rows), 12)
        self.assertEqual([x["key"] for x in local], list(range(1001, 1009)))
        self.assertEqual([x["id"] for x in local], [f"T{x:02}" for x in range(3, 11)])
        op = SimpleNamespace(
            root=self.scratch,
            records=self.scratch / "observations",
            parent_id="offline",
            template={
                "rules": capture.B15_RULES,
                "bundle": str(primary),
                "application": str(ROOT),
                "bundleFiles": before,
                "reviewed": capture.snapshot(ROOT, skip=("out",)),
                "revision": "parser-control",
            },
            qualification={
                "pilotRoles": local,
                "pilotScope": "STANDALONE",
                "externalRoles": ["T01", "T02", "T11", "T12"],
            },
        )
        for role in ("normal", "open", "survived"):
            p = pilots.Pilot(op, role, role, "example")
            with self.subTest(role=role), p.fresh():
                capture.check_pilot(p)
                self.assertEqual(
                    capture.read(p.bundle / capture.B15_TESTS), capture.read(primary / capture.LOCAL_TESTS)
                )
                self.assertEqual(capture.snapshot(primary), before)
                p.diff["externalRoles"] = ["T11", "T12"]
                with self.assertRaisesRegex(ValueError, "diagnostic scope"):
                    capture.check_pilot(p)
                p.diff["externalRoles"] = op.qualification["externalRoles"]
        standalone = dict(op.template, rules=capture.LOCAL_RULES)
        self.assertIsNone(capture.qualification("inventory", standalone, {}, {}))
        with self.assertRaisesRegex(ValueError, "B15 grant"):
            capture.qualification("inventory-ci", standalone, {}, {})
        with self.assertRaisesRegex(ValueError, "wrong slot"):
            capture.qualification("inventory", op.template, {}, {})
        capture.check_pilot(SimpleNamespace())  # SI03 capture-only client
        self.assertEqual(capture.snapshot(primary), before)
        rows[10]["kind"] = "wire"
        pilots.replace_json(primary / capture.B15_TESTS, {"cases": rows})
        with self.assertRaisesRegex(ValueError, "protected test schedule"):
            capture.inventory_rosters(primary)

    def test_b15_parent_rows(self):
        """Synthetic row parser controls. No sealed state, verdict or executable."""
        rows, _ = capture.inventory_rosters(INPUT)
        probes = capture.read(INPUT / "mutations/inventory.json")["cases"]
        anchor = {
            "inputsSha256": "inputs",
            "files": {
                "receipt": "file",
                "evidence": "file",
                "tests/counts/link/products/inventory": "counts",
                "mutations/observations.json": "results",
            },
        }

        def row(label, **detail):
            return {
                "id": label,
                "runId": "parent",
                "passed": True,
                "complete": True,
                "evidence": ["evidence"],
                "inputSha256": "inputs",
                "detail": detail,
            }

        tests = {f"T{i:02}": row(f"T{i:02}", executedSha256="prod") for i in (4, 5, 6, 7, 9)}
        tests.update(
            T03=row("T03", checkedSha256="prod"),
            T08=row("T08", probeSha256="counts"),
            T10=row("T10", baseline="prod", mutationsSha256="results"),
        )
        statuses = {
            "M-UNCHANGED": "PASSED",
            "M-EXACT": "KILLED",
            "M-DEADLINE": "ERROR",
            "M-BIND": "REJECTED",
            "M-GUARD": "REJECTED",
            "M-SYNTAX": "INVALID",
        }
        mutants = {p["id"]: row(p["id"], kind=p["kind"], status=statuses[p["id"]]) for p in probes}
        mutants["M-UNCHANGED"]["detail"]["controlSha256"] = "prod"
        goal = next(p["edit"]["goal"] for p in probes if p["id"] == "M-EXACT")
        mutants["M-EXACT"]["detail"].update(
            operationId="reserve", propertyId="V03", goal=goal["goal"], witness=goal["witness"]
        )
        state = {
            "runId": "parent",
            "proof": {"identity": "prod", "name": "inventory", "receipt": "receipt"},
            "tests": tests,
            "mutations": mutants,
        }
        capture.b15_rows(state, anchor, rows, probes)
        # Test the distinction between the inventory-ci slot and the
        # inventory application in the grant, state and private anchor.
        pins = {k: capture.sha(INPUT / k) for k in capture.B15_INSPECT}
        app = str(self.scratch / "operator/cli/inventory-ci/work/project")
        plan = {
            "bundle": str(INPUT),
            "application": app,
            "rules": capture.B15_RULES,
            "bundleFiles": pins,
            "reviewed": {"api.toml": "source"},
            "revision": "rev",
            "cliSha256": "cli",
        }
        source_id = capture.digest(
            capture.compact(["inventory", "base", plan["reviewed"], pins, "rev", "cli"])
        )
        private_id = capture.digest(capture.compact([app, "inventory", "base", pins, "rev"]))
        inputs = {"toolchain/cli": "cli", **{"authority/" + k: v for k, v in pins.items()}}
        anchor.update(project="inventory", sourceId=source_id, privateId=private_id)
        state.update(project="inventory", profile="base", sourceId=source_id, inputs=inputs)
        scope = capture.qualification("inventory-ci", plan, state, anchor)
        self.assertEqual(scope["parentScope"], "B15")
        self.assertEqual(scope["externalRoles"], ["T01", "T02", "T11", "T12"])
        self.assertEqual(scope["project"], "inventory")
        self.assertEqual(scope["controllerInputs"], pins)
        with self.assertRaisesRegex(ValueError, "different B15 application"):
            capture.qualification("inventory-ci", plan, state, dict(anchor, privateId="other"))
        with self.assertRaisesRegex(ValueError, "different B15 application"):
            capture.qualification("inventory-ci", plan, dict(state, project="inventory-ci"), anchor)
        altered = inputs | {"authority/" + capture.B15_TESTS: "different"}
        with self.assertRaisesRegex(ValueError, "input closure"):
            capture.qualification("inventory-ci", plan, dict(state, inputs=altered), anchor)
        for alter, reason in [
            (lambda s: s["tests"].pop("T04"), "local test"),
            (lambda s: s["tests"].update(T11=row("T11")), "recursive"),
            (lambda s: s["tests"]["T05"].update(runId="foreign"), "unbound"),
            (lambda s: s["tests"]["T08"]["detail"].update(probeSha256="prod"), "instrumentation"),
            (lambda s: s["tests"]["T09"].update(evidence=["missing"]), "unbound"),
            (lambda s: s["mutations"].pop("M-SYNTAX"), "mutation roster"),
            (lambda s: s["mutations"]["M-EXACT"]["detail"].update(status="INVALID"), "classification"),
            (lambda s: s["mutations"]["M-EXACT"]["detail"].update(witness={}), "witness"),
            (lambda s: s["mutations"]["M-UNCHANGED"]["detail"].update(controlSha256="counts"), "unchanged"),
        ]:
            changed = copy.deepcopy(state)
            alter(changed)
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                capture.b15_rows(changed, anchor, rows, probes)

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

    def test_completed_trial_launches_with_concurrent_exits(self):
        executable = "/usr/bin/python3"
        trace = self.scratch / "completed"
        program = """
import concurrent.futures, subprocess, sys
def trial(i):
    try:
        subprocess.run(["/nonexistent-proven-observer-target"], check=True, env={})
    except FileNotFoundError:
        pass
    else:
        raise RuntimeError("expected failed launch")
    subprocess.run(["/usr/bin/true"], check=True, env={})
    child = subprocess.Popen([sys.executable, "-IB", "-c",
        "import os, threading, time; [threading.Thread(target=time.sleep,args=(60,),daemon=True).start() for _ in range(12)]; os.kill(os.getpid(),9)"],
        env={})
    assert child.wait(timeout=10) == -9
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    list(pool.map(trial, range(16)))
"""
        subprocess.run(
            [*capture.observer_argv(trace, "trial"), executable, "-IB", "-c", program],
            env=capture.BASE_ENV, stdin=subprocess.DEVNULL, check=True, timeout=60,
        )
        count, launches = capture.observe(trace, [], launcher=executable, stage="trial")
        self.assertEqual(count, 32)
        self.assertEqual(sum(r["path"] == "/usr/bin/true" for r in launches), 16)
        self.assertEqual(trace.read_text().count("ENOENT"), 16)
        for stage in ("preflight", "report", "test"):
            self.assertFalse(any("status=" in a for a in capture.observer_argv(trace, stage)))
        # A supplied unresolved event remains inadmissible in any trace.
        with trace.open("a") as out:
            out.write("777 ???( <detached ...>\n")
        with self.assertRaises(ValueError):
            capture.observe(trace, [], launcher=executable, stage="trial")

    def test_require_corroborated_thread_death(self):
        trace = self.scratch / "worker.trace"
        starter = '41 execve("/usr/bin/true", [], NULL) = 0\n'
        flags = "CLONE_VM|CLONE_SIGHAND|CLONE_THREAD"
        creation = f"41 clone3({{flags={flags}, exit_signal=0}}, 88) = 78\n"
        end = "78 ???( <detached ...>\n"
        begin = f"41 clone(child_stack=NULL, flags={flags} <unfinished ...>\n"
        resume = "41 <... clone resumed>) = 78\n"
        # strace 6.8 captured these flags at the end of real Bazel workers
        # on gh-50594270485-1. Retain the numeric bit without treating it
        # as sufficient to recognize a thread.
        linux = (
            "41 clone(child_stack=0x7ff3cd1a8698, flags=CLONE_VM|CLONE_FS|CLONE_FILES|"
            "CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|"
            "CLONE_CHILD_CLEARTID|0x400000, parent_tid=[78], tls=0x7ff3cd1a8b38, "
            "child_tidptr=0x7ff3ba0ec4e8) = 78\n"
        )
        for sample in [creation + end, begin + end + resume, linux + end]:
            trace.write_text(starter + sample)
            for stage in (None, "preflight", "report", "test"):
                with self.assertRaises(ValueError):
                    capture.observe(trace, [], launcher="/usr/bin/true", stage=stage)
            count, launches = capture.observe(trace, [], launcher="/usr/bin/true", stage="trial")
            self.assertEqual((count, len(launches)), (0, 1))
        for sample in (
            end + creation,
            creation + end + "78 clone(child_stack=NULL, flags=0) = 42\n",
            creation + end + end,
            creation.replace("THREAD", "PARENT") + end,
            linux.replace("CLONE_THREAD|", "") + end,
            linux.replace("0x400000", "0x400001") + end,
            linux.replace("CLONE_SIGHAND", "0x400000") + end,
            creation.replace("= 78", "= -1 ENOENT") + end,
            creation + end.replace("78", "77"),
            creation + '78 execve("/bin/x", [], NULL) = 0\n' + end,
            creation + '78 execve("/bin/x", [] <unfinished ...>\n' + end,
            begin + end + resume.replace("clone", "execve"),
            begin + end,
        ):
            trace.write_text(starter + sample)
            with self.subTest(sample=sample), self.assertRaises(ValueError):
                capture.observe(trace, [], launcher="/usr/bin/true", stage="trial")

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
