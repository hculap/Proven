"""Inert parser controls. No SDK, verifier, namespace operation, application or model calls."""

import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

from audit import command, initial_scope, once
from cache_log import cache_events, launcher, module_file, observations, terminal
from capture import Tape
from cases import envelope, no_verdict, over_budget, parity, proof_hole, wire
from incremental import TARGETS, native_command, origins, unit_cache
from jobs import status
from probes import parse, sha
from subjects import (
    FIXTURE,
    GOAL,
    PROOF,
    STALE,
    changed,
    digest,
    direct,
    encode,
    files,
    identity,
    read,
    token,
    write,
)

KEY = "p-" + "0" * 32
ONE = "1" * 64
TWO = "2" * 64
PLACEHOLDER = dict.fromkeys(("proof", "sha256", "elf", "address", "port", "decision"))
FIXTURE_FILE = HERE.parents[2] / "toolchain/cli/hello-control.json"


class Offline(unittest.TestCase):
    def setUp(self):
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.root = Path(cache.name)

    def test_existing_timing_fixture(self):
        sample = read(
            FIXTURE_FILE,
            "a43d45132daeb613d4200ddec8c8fd454de668756e1f60fbb4c63b9a747f0035",
        )
        self.assertEqual(identity(sample), FIXTURE)
        starter = HERE.parents[2] / "examples/hello"
        initial = {key: sha(starter / key) for key in (*sample["edit"], PROOF)}
        restored = changed(initial, sample["edit"])
        broken = changed(restored, sample["broken"])
        self.assertEqual([k for k in restored if restored[k] != broken[k]], [PROOF])
        self.assertNotEqual(initial[STALE], restored[STALE])
        lines = (starter / PROOF).read_text().splitlines()
        failed = sample["broken"][PROOF]["text"].splitlines()
        self.assertEqual(
            [
                i + 1
                for i, pair in enumerate(zip(lines, failed, strict=True))
                if pair[0] != pair[1]
            ],
            [9],
        )
        self.assertEqual(failed[8], GOAL + " known = ?")
        with self.assertRaisesRegex(ValueError, "preimage"):
            changed(broken, sample["broken"])

    def test_budget_is_per_sample(self):
        self.assertEqual(over_budget({"edit": 5_000_000_000, "repair": 1}), [])
        self.assertEqual(over_budget({"edit": 5_000_000_001, "repair": 1}), ["edit"])
        for bad in (-1, 0, True, 2.5):
            with self.assertRaises(ValueError):
                over_budget({"edit": bad})

    def test_paths_and_envelopes_fail_closed(self):
        first = self.root / "first"
        first.write_text("test")
        (self.root / "alias").symlink_to(first)
        for key in ("../file", "/file", "alias"):
            with self.assertRaises(ValueError):
                direct(self.root, key)
        with self.assertRaises(ValueError):
            files(self.root)
        os.link(first, self.root / "second")
        with self.assertRaises(ValueError):
            direct(self.root, "first")
        for value in ("p-", "p-../", "p-" + "z" * 32):
            with self.assertRaises(ValueError):
                token(value)
        with self.assertRaises(ValueError):
            parse('{"proof":null,"proof":"PROVED"}')

    def test_no_old_verdict(self):
        for key in (*PLACEHOLDER, "complete"):
            with self.assertRaises(ValueError):
                no_verdict({**PLACEHOLDER, "data": {}, "complete": False, key: True})
        with self.assertRaises(ValueError):
            no_verdict({**PLACEHOLDER, "data": {"servicePid": 20}, "complete": False})

    def test_same_client_not_independent(self):
        doc = dict.fromkeys(
            (
                "schemaVersion",
                "result",
                "command",
                "projectId",
                "snapshot",
                "freshness",
                "decision",
                "proof",
                "complete",
                "exit",
                "description",
                "contracts",
                "diagnostics",
                "artifacts",
                "limitations",
                "elf",
                "sha256",
                "runId",
                "invocationId",
            )
        )
        with self.assertRaisesRegex(ValueError, "replayed"):
            parity(doc, doc)
        with self.assertRaisesRegex(ValueError, "diagnostics"):
            parity(doc, {**doc, "diagnostics": ["suppressed"]})
        with self.assertRaises(ValueError):
            envelope(
                {"schemaVersion": 1, "command": "check", "exit": False}, "check", 0
            )

    def test_open_goal_requires_verifier(self):
        slot = self.root / "source" / PROOF
        slot.parent.mkdir(parents=True)
        slot.write_text(read(FIXTURE_FILE)["broken"][PROOF]["text"])
        (self.root / "launch.log").write_text("unexpected EOF")
        row = {
            "code": "OPEN_GOAL",
            "phase": "proof",
            "goal": GOAL,
            "severity": "error",
            "message": "this hole needs (absent)",
            "facts": ["not in log"],
            "suggestedAction": "repair",
            "permittedEdits": [PROOF],
            "protectedDependencies": [STALE],
            "sourceSpan": {"path": PROOF, "line": 9},
            "generatedSpan": {"path": "app/" + PROOF, "line": 9},
            "logRef": "launch.log",
        }
        with self.assertRaisesRegex(ValueError, "transcript"):
            proof_hole({"exit": 4, "diagnostics": [row]}, self.root)
        with self.assertRaisesRegex(ValueError, "obligation"):
            proof_hole(
                {"exit": 4, "diagnostics": [{**row, "goal": "unrelated"}]}, self.root
            )

    def test_wire_rejects_stale_body(self):
        body = b'{"message":"Hello, world!"}'
        (self.root / "hello.request").write_bytes(
            b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n\r\n"
        )
        (self.root / "hello.response").write_bytes(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        with self.assertRaisesRegex(ValueError, "stale"):
            wire(self.root, 8080, None, "restored")

    def test_replay_never_spawns(self):
        raw = {
            "index": 0,
            "action": {"kind": "snapshot", "view": None},
            "observation": {"atNs": 2, "inputs": {}},
        }
        write(self.root / "events.jsonl", raw)
        with patch(
            "capture.subprocess.Popen", side_effect=AssertionError("unexpected launch")
        ):
            tape = Tape(
                self.root, type("Subject", (), {"environment": lambda *_: {}})()
            )
            with self.assertRaisesRegex(ValueError, "missing spawn"):
                tape.cli("first", ["new", "my-api"])

    def test_disordered_or_unconsumed_events(self):
        row = {"index": 0, "action": {"kind": "event"}, "observation": {"atNs": 5}}
        path = self.root / "events.jsonl"
        path.write_bytes(
            encode(row)
            + b"\n"
            + encode({**row, "index": 1, "observation": {"atNs": 3}})
            + b"\n"
        )
        tape = Tape(self.root, None)
        tape.event({"kind": "event"}, None)
        with self.assertRaisesRegex(ValueError, "unconsumed"):
            tape.done()
        with self.assertRaisesRegex(ValueError, "monotone"):
            tape.event({"kind": "event"}, None)
        with self.assertRaisesRegex(ValueError, "different action"):
            Tape(self.root, None).event({"kind": "edited"}, None)

    def test_stopped_job(self):
        job = {
            "format": "proven.background.v1",
            "phase": "DONE",
            "snapshot": ONE,
            "revision": "a" * 40,
            "workerPid": 12,
            "jobId": KEY,
            "supersededBy": None,
            "finishedAtMs": 20,
            "inputsSha256": ONE,
            "submittedAtMs": 1,
            "submissionSha256": TWO,
            "verdict": None,
        }
        reply = {
            **PLACEHOLDER,
            "schemaVersion": 1,
            "command": "prove",
            "exit": 6,
            "result": "CANCELLED",
            "diagnostics": [{"code": "CANCELLED", "exit": 6}],
            "runId": KEY,
            "snapshot": ONE,
            "complete": False,
            "data": {"background": job},
        }
        self.assertIs(status(reply, job, "CANCELLED"), job)
        for k, v in (
            ("jobId", "other"),
            ("phase", "STRICT"),
            ("verdict", ONE),
            ("workerPid", 13),
        ):
            altered = copy.deepcopy(reply)
            altered["data"]["background"][k] = v
            with self.assertRaises(ValueError):
                status(altered, job, "CANCELLED")
        for k, v in (("proof", "PROVED"), ("exit", 0), ("complete", True)):
            with self.assertRaises(ValueError):
                status({**reply, k: v}, job, "CANCELLED")
        with self.assertRaises(ValueError):
            status(reply, job, "SUPERSEDED", by=KEY)

    def test_stale_worker_inputs(self):
        state = {"inputs": {"generated/program": TWO, "project/file": ONE}}
        scope = {"inputs": identity(state["inputs"]), "run": KEY}
        before = initial_scope(scope, state)
        self.assertNotEqual(before["inputs"], scope["inputs"])
        self.assertEqual(
            before["inputs"],
            identity(
                {"project/file": ONE, "scope/generated-absent": digest(b"source only")}
            ),
        )
        (self.root / "commands").mkdir()
        write(
            self.root / f"commands/{KEY}.json",
            {
                "runId": KEY,
                "invocation": KEY,
                "command": "prove",
                "source": TWO,
                "inputs": before["inputs"],
            },
        )
        seen = set()
        with self.assertRaisesRegex(ValueError, "command"):
            command(
                self.root,
                {
                    "background": None,
                    "invocation": KEY,
                    "command": "prove",
                    "snapshot": TWO,
                },
                scope,
                seen,
            )
        with self.assertRaisesRegex(ValueError, "replayed"):
            once(seen, KEY)

    def test_native_script_filter(self):
        cache = Path("/work/controller/development") / ONE / "data"
        unit = cache / "hello.dev"
        args = ["/bin/bash", str(unit / "hello.dev"), "--only", "initial"]
        row = {
            "argv": args,
            "cwd": str(unit / "hello.dev.runfiles/_main"),
            "executable": "/bin/bash",
            "environment": {
                "ANTT_CACHE_DEBUG": "1",
                "PATH": "/usr/bin:/bin",
                "RATTLE_DEV_STATE": str(unit / "state"),
            },
        }
        native_command(row, TARGETS[0], True, "WARM", "unused", cache)
        for changes in (
            {"argv": args + ["x"]},
            {"cwd": "/tmp"},
            {"argv": [*args[:3], "other"]},
            {"executable": "/bin/sh"},
            {"environment": {**row["environment"], "ANTT_CACHE_DEBUG": "0"}},
            {"argv": ["/bin/bash", "/work/controller/../../etc/hello.dev", *args[2:]]},
        ):
            with self.assertRaises(ValueError):
                native_command(
                    {**row, **changes}, TARGETS[0], True, "WARM", "unused", cache
                )

    def test_native_cache_names(self):
        long = "x" * 129
        self.assertEqual(module_file("x" * 128), "x" * 128 + ".oantt")
        self.assertEqual(module_file(long), "long/" + digest(long.encode()) + ".oantt")

    def test_actual_hit_required(self):
        name = "fixture.B"
        rows = [
            "antt: cache: fixture.A: loaded (20 kernel items, admitted on trust)",
            "antt: cache: fixture.A: artifact refused: stale",
            "antt: cache: fixture.B: 1 reads of other modules asked: valid, left unopened",
            "antt: cache: fixture.C: loaded (when it was needed)",
            "antt: cache: fixture.C: elaborating (different source)",
        ]
        self.assertEqual(cache_events(rows), ({name}, {"fixture.C"}))
        bank = {"fixture.B.oantt": ONE, "fixture.C.oantt": TWO}
        unit = {
            "before": bank,
            "after": bank,
            "reused": ["fixture.B.oantt"],
            "invalidated": ["fixture.C.oantt"],
            "observedModules": [name],
            "rebuiltModules": ["fixture.C"],
        }
        log, trace = self.root / "launch.log", self.root / "antt.json"
        log.write_text("\n".join(rows) + "\n")
        write(trace, rows)
        self.assertEqual(observations(log, trace, unit)["hits"], 1)
        for change in (
            {"reused": ["fixture.C.oantt"]},
            {"invalidated": []},
            {"rebuiltModules": []},
            {"observedModules": [name, "fixture.A"]},
        ):
            with self.assertRaises(ValueError):
                observations(log, trace, {**unit, **change})
        log.write_text(rows[0] + "\n")
        with self.assertRaisesRegex(ValueError, "absent or reordered"):
            observations(log, trace, unit)

    def test_no_abandoned_or_implicit_cache_credit(self):
        rows = [
            "antt: cache: fixture.A: loaded (when it was needed)",
            "antt: cache: fixture.B: elaborating (no record)",
            "antt: cache: fixture.B: its file is not the one that the record states: the check starts over",
            "antt: cache: fixture.B: loaded (when it was needed)",
            "antt: cache: fixture.C: 8 group(s) reused from records, 1 not cached",
            "quoted antt: cache: fixture.A: loaded (when it was needed)",
        ]
        self.assertEqual(cache_events(rows), (set(), set()))
        with self.assertRaises(ValueError):
            cache_events(
                [
                    "antt: cache: X: loaded (8 of 3 kernel items, admitted on trust; the others when they are asked for)"
                ]
            )

    def test_no_replayed_origin(self):
        old = {"hello.dev": (KEY, {})}
        receipt = {
            "mode": "WARM",
            "cacheKey": ONE,
            "originRunId": KEY,
            "missReason": None,
        }
        origins(receipt, ONE, old, "repair")
        for change in (
            {"cacheKey": TWO},
            {"originRunId": "other"},
            {"mode": "COLD", "missReason": "INTERRUPTED"},
        ):
            with self.assertRaises(ValueError):
                origins({**receipt, **change}, ONE, old, "repair")

    def test_non_app_runfiles_and_launcher(self):
        source = {"app/src/main.rt": ONE, "app/" + PROOF: TWO}
        runfiles = {
            "rattle+/rattle": ONE,
            "_main/app/hello.dev": TWO,
            "other": TWO,
            **{"_main/" + k: v for k, v in source.items()},
        }
        unit = {
            "launcherSha256": TWO,
            "runfiles": runfiles,
            "inputs": source,
            "target": TARGETS[0],
        }
        launcher(unit, source, None, ONE)
        for replaced in ("other", "_main/app/hello.dev", "_main/app/" + PROOF):
            with self.assertRaises(ValueError):
                launcher(
                    {**unit, "runfiles": {**runfiles, replaced: ONE}}, source, unit, ONE
                )

    def test_actual_cache_bytes_must_survive(self):
        path = self.root / "development"
        (path / "data").mkdir(parents=True)
        write(path / "seal.json", {"key": ONE, "origins": {}, "files": {"lost": TWO}})
        with self.assertRaisesRegex(ValueError, "terminal"):
            terminal(self.root, Path("/work/development"), ONE, {})

    def test_no_unrelated_cache(self):
        generated = {"app/" + PROOF: TWO, "app/src/main.rt": ONE}
        old = {"after": {"unrelated": ONE, "old": TWO}}
        unit = {
            "inputs": generated,
            "before": old["after"],
            "after": {"unrelated": ONE},
            "reused": ["unrelated"],
            "invalidated": ["old"],
        }
        self.assertEqual(unit_cache(unit, generated, old), (1, 1))
        for change in (
            {"inputs": {**generated, "app/" + PROOF: ONE}},
            {"invalidated": ["unrelated"]},
            {"reused": ["unrelated"] * 2},
            {"after": {"unrelated": TWO}},
            {"before": {"unrelated": ONE}},
        ):
            with self.assertRaises(ValueError):
                unit_cache({**unit, **change}, generated, old)
        with self.assertRaises(ValueError):
            unit_cache(unit, generated, None)


if __name__ == "__main__":
    unittest.main()
