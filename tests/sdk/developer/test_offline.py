"""Inert parser controls. No SDK, verifier, namespace operation, application or model calls."""

import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

from audit import command, initial_scope, once, stopped_source
from authorizations import actions, binding, sequence
from cache_log import (
    cache_events,
    dependency_witness,
    launcher,
    module_file,
    observations,
    terminal,
)
from capture import Tape, depth, leftovers, processes
from cases import Exercise, envelope, no_verdict, over_budget, parity, proof_hole, wire
from incremental import TARGETS, contracts, native_command, origins, unit_cache
from interrupted import generations, previews, stopped
from jobs import status
from private_jobs import publication, request_roster, terminal_roster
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


class Session:
    """Stands in for the recorder and one dev session. It knows the event
    order, not the reason for any event. `change` may falsify an event and
    `damage` the files of a stopped run."""

    pid = 7
    exit = -2

    def __init__(self, app, change, damage):
        self.app = app
        self.change = change
        self.damage = damage
        self.view = "starter"
        starter = {STALE: ONE, "edit": ONE}
        sources = {"starter": starter, "stale": {**starter, "edit": TWO}}
        self.subjects = SimpleNamespace(source_id="source {}".format, sources=sources)
        self.clock = self.runs = 0
        self.start = self.tick()
        self.steps = []
        self.queue = []
        self.generation = 1
        self.calls = []
        self.working = False
        self.follow()

    def tick(self, amount=1_000_000):
        self.clock += amount
        return self.clock

    def out(self):
        self.runs += 1
        key = f"p-{self.runs:032x}"
        (self.app / "out" / key / "commands").mkdir(parents=True)
        return key

    def stop(self, status):
        """An edit leaves the command record. A signal also seals the run. A
        proof that has not opened the SDK yet has no run at all."""
        key = f"p-{self.runs:032x}"
        run = self.app / "out" / key
        if not self.working:
            (run / "commands").rmdir()
            run.rmdir()
            return
        row = {
            "runId": key,
            "command": "dev",
            "invocation": key,
            "source": f"source {self.view}",
            "exit": status,
        }
        write(run / "commands" / (key + ".json"), row)
        if status == 6:
            self.seal(run)
        self.damage(self.generation, run)

    def seal(self, run, proof=None):
        state = {
            "runId": run.name,
            "sourceId": f"source {self.view}",
            "proof": proof,
            "diagnostics": [{"code": "CANCELLED"}],
        }
        write(run / "state.json", state)

    def push(self, result, status=0, **fields):
        code = {3: "REVIEW_DRIFT", 4: "OPEN_GOAL"}.get(status)
        data = {"generation": self.generation, **fields.pop("data", {})}
        doc = {
            **PLACEHOLDER,
            **dict.fromkeys(("runId", "invocationId", "complete", "snapshot")),
            "schemaVersion": 1,
            "command": "dev",
            "exit": status,
            "freshness": "UNKNOWN",
            "artifacts": [],
            "limitations": [],
            "diagnostics": [{"code": code, "exit": status}] if status else [],
            "result": result,
            "data": data,
            **fields,
        }
        doc = self.change(self.generation, doc)
        if doc is not None:
            self.queue.append(doc)

    def follow(self):
        label = {
            "complete": False,
            "limitations": ["Unverified preview. No proof covers it."],
        }
        shown = {
            "verified": False,
            "address": "127.0.0.1:8080",
            "port": 8080,
            "pid": 100 + self.generation,
            "sha256": ONE,
        }
        snapshot = f"source {self.view}"
        if self.view == "stale":
            changed = {"comparedWith": "hello", "files": 1, "first": ["edit"]}
            limits = ["This SDK has no review for this source."]
            self.push(
                "UNREVIEWED",
                snapshot=snapshot,
                complete=False,
                limitations=limits,
                data={"unreviewed": changed},
            )
        self.push(
            "PREVIEW_UNVERIFIED", snapshot=snapshot, data={"preview": shown}, **label
        )
        if self.view == "stale":
            return
        key = self.out()
        if self.view == "broken":
            self.push("RELOAD_FAILED", 4, runId=key, data={"preview": shown})
        else:
            self.push(
                "STARTING" if self.generation == 1 else "RELOADED",
                runId=key,
                address="127.0.0.1:8080",
                port=8080,
                data={"servicePid": 200 + self.generation},
            )

    def edit(self, view):
        start = self.tick()
        pending, self.queue = self.queue, []
        if pending:
            self.stop(3)
            self.push("SUPERSEDED")
        self.working = False
        self.view = view
        self.generation += 1
        self.push("RELOADING")
        self.follow()
        return start

    def run(self, name, args):
        self.calls.append((name, args))
        return self

    def __enter__(self):
        return self

    def __exit__(self, kind, *_):
        if self.queue and kind is None:
            self.stop(6)
        return False

    def receive(self, label):
        self.steps.append({"receivedNs": self.tick(), "file": label})
        return self.queue.pop(0)

    def live_preview(self, proc, row, label):
        self.calls.append((label, row["pid"]))
        return None, self.tick()

    def live_elf(self, proc, doc, label):
        self.calls.append((label, doc["data"]["servicePid"]))

    def proving(self, proc):
        self.working = True
        self.calls.append(("proving", self.generation))

    def cleared(self, proc):
        self.calls.append(("cleared", self.generation))

    def stopped(self, pid=None):
        self.calls.append(("stopped", pid))

    def quiet(self):
        self.calls.append(("quiet",))


class Previews(unittest.TestCase):
    def play(
        self, change=lambda generation, doc: doc, damage=lambda generation, run: None
    ):
        with tempfile.TemporaryDirectory() as root:
            tape = Session(Path(root), change, damage)
            exercise = Exercise(tape, tape.app)

            def record(name, doc, step, command):
                envelope(doc, command, 4 if tape.view == "broken" else 0)
                exercise.runs[token(doc["runId"])] = name

            with (
                patch.object(exercise, "record", record),
                patch("cases.wire", lambda *_: None),
            ):
                exercise.dev()
            return tape, exercise

    def test_every_edit_shows_a_preview_and_every_proof_is_accounted_for(self):
        tape, exercise = self.play()
        self.assertEqual(
            sorted(exercise.runs.values()),
            [f"generation-{n}" for n in (1, 2, 3, 6)],
        )
        self.assertEqual(
            [
                (row["view"], row["exit"], row["stateSha256"] is not None)
                for row in exercise.stopped.values()
            ],
            [("restored", 3, False), ("restored", 6, True)],
        )
        self.assertEqual(exercise.unopened, [5])
        # The first preview compiles the library and has no limit here.
        self.assertEqual(
            sorted(exercise.previews),
            [f"preview-{n}" for n in (2, 3, 4, 5, 6, 8)] + ["unreviewed-7-2"],
        )
        self.assertIn("preview-1", exercise.intervals)
        self.assertEqual(
            [
                row
                for row in tape.calls
                if row[0] in ("proving", "cleared", "kept-3", "quiet")
            ],
            [
                ("kept-3", 103),
                ("proving", 4),
                ("cleared", 5),
                ("proving", 8),
                ("quiet",),
            ],
        )
        # Each edit retires the program that ran before it.
        self.assertEqual(
            [
                pid
                for name, pid, *_ in filter(lambda c: c[1:], tape.calls)
                if name == "stopped"
            ],
            [201, 202, 103, 104, 105, 206, 107, 108],
        )

    def test_replay_finds_the_stopped_generations_by_their_event_names(self):
        tape, _ = self.play()
        frames = [
            {"file": f"watch/{row['file']}.output", "receivedUtcNs": row["receivedNs"]}
            for row in tape.steps
        ]
        with patch("interrupted.reply", lambda raw, frame: {"snapshot": frame["file"]}):
            found = generations({"frames": frames}, None)
        self.assertEqual(
            {n: (row["snapshot"], row["before"] is None) for n, row in found.items()},
            {n: (f"watch/preview-{n}.output", n == 8) for n in (4, 5, 8)},
        )

    def test_falsified_events(self):
        def on(result, generation, **changes):
            def change(number, doc):
                if (doc["result"], number) == (result, generation):
                    doc = {**doc, **changes}
                    doc["data"] = {**doc["data"], **changes.get("extra", {})}
                return doc

            return change

        def dropped(result):
            return lambda _, doc: None if doc["result"] == result else doc

        def renamed(result):
            return lambda _, doc: (
                {**doc, "result": "RELOADED"} if doc["result"] == result else doc
            )

        preview = "PREVIEW_UNVERIFIED"
        other = {"comparedWith": "hello", "files": 1, "first": [STALE]}
        shown = {
            "verified": False,
            "address": "127.0.0.1:8080",
            "port": 8080,
            "pid": 102,
            "sha256": ONE,
        }
        for change, reason in (
            (on(preview, 2, runId=KEY), "unlabelled"),
            (on(preview, 2, complete=None), "unlabelled"),
            (on(preview, 2, limitations=[]), "unlabelled"),
            (on(preview, 2, freshness="CURRENT"), "unlabelled"),
            (on(preview, 2, address="127.0.0.1:8080"), "references a proof"),
            (on(preview, 2, proof="PROVED"), "references a proof"),
            (on(preview, 2, snapshot="source starter"), "another source"),
            (
                on(preview, 2, extra={"preview": {**shown, "verified": True}}),
                "wrong preview",
            ),
            (
                on(preview, 2, extra={"preview": {**shown, "address": "0.0.0.0:8080"}}),
                "wrong preview",
            ),
            (on("RELOADED", 2, extra={"preview": shown}), "wrong live event"),
            (on("RELOADED", 2, extra={"servicePid": 102}), "wrong live event"),
            (on("RELOAD_FAILED", 3, extra={"preview": shown}), "clearly identified"),
            (on("UNREVIEWED", 7, extra={"preview": shown}), "result about a proof"),
            (on("UNREVIEWED", 7, extra={"servicePid": 7}), "references a proof"),
            (on("UNREVIEWED", 7, complete=True), "references a proof"),
            (on("UNREVIEWED", 7, complete=None), "result about a proof"),
            (on("UNREVIEWED", 7, runId=KEY), "result about a proof"),
            (on("UNREVIEWED", 7, snapshot="source restored"), "result about a proof"),
            (on("UNREVIEWED", 7, extra={"unreviewed": other}), "result about a proof"),
            (renamed("UNREVIEWED"), "missing preview or notice"),
            (dropped("SUPERSEDED"), "wrong dev generation"),
            (dropped("RELOADING"), "missing or reordered"),
            (dropped("UNREVIEWED"), "pop from empty"),
        ):
            with self.assertRaisesRegex((ValueError, IndexError), reason):
                self.play(change)

    def test_a_stopped_run_with_a_result_is_refused(self):
        def command(run):
            return run / "commands" / (run.name + ".json")

        def altered(path, **changes):
            row = {**read(path), **changes}
            path.unlink()
            write(path, row)

        def early(code, **changes):
            def seal(run):
                state = {"runId": run.name, "sourceId": read(command(run))["source"]}
                stop = {"proof": None, "diagnostics": [{"code": code}]}
                write(run / "state.json", {**state, **stop, **changes})

            return seal

        def extra(run):
            (run.parent / KEY).mkdir()

        for number, damage, reason in (
            (4, early("CANCELLED"), "sealed with a result"),
            (4, early("INPUT_DRIFT", proof="PROVED"), "sealed with a result"),
            (4, lambda run: (run / "bin").mkdir(), "published a program"),
            (4, lambda run: command(run).unlink(), "repeated stopped command"),
            (4, lambda run: write(run / "commands/other", {}), "repeated stopped"),
            (4, lambda run: altered(command(run), exit=0), "different stopped command"),
            (4, lambda run: altered(command(run), runId=KEY), "different stopped"),
            (4, lambda run: altered(command(run), source="x"), "different stopped"),
            (4, extra, "missing or unexplained"),
            (8, lambda run: (run / "state.json").unlink(), "is not sealed"),
            (
                8,
                lambda run: altered(
                    run / "state.json", diagnostics=[{"code": "INPUT_DRIFT"}]
                ),
                "sealed with a result",
            ),
            (
                8,
                lambda run: altered(run / "state.json", proof="PROVED"),
                "sealed with a result",
            ),
            (
                8,
                lambda run: altered(run / "state.json", diagnostics=[]),
                "sealed with a result",
            ),
        ):
            applied = []

            def once_only(generation, run, number=number, damage=damage, done=applied):
                if generation == number:
                    done.append(run.name)
                    damage(run)

            with (
                self.subTest(generation=number, reason=reason),
                self.assertRaisesRegex(ValueError, reason),
            ):
                self.play(damage=once_only)
            self.assertEqual(len(applied), 1)

    def test_a_stopped_run_can_be_sealed_when_its_source_returns(self):
        for code, exits in (("INPUT_DRIFT", 3), ("CANCELLED", 6)):

            def seal(generation, run, code=code, exits=exits):
                if generation == 4:
                    (path,) = (run / "commands").iterdir()
                    row = {**read(path), "exit": exits}
                    path.unlink()
                    write(path, row)
                    state = {"runId": run.name, "sourceId": "source restored"}
                    stop = {"proof": None, "diagnostics": [{"code": code}]}
                    write(run / "state.json", {**state, **stop})

            _, exercise = self.play(damage=seal)
            self.assertEqual(
                [
                    (row["exit"], row["stateSha256"] is not None)
                    for row in exercise.stopped.values()
                ],
                [(exits, True), (6, True)],
            )

    def test_only_tools_below_bazel_count_as_a_proof(self):
        # The process list of a hosted session. The second verifier lost its
        # parents when an edit killed the Bazel client that had started it.
        rows = [
            {"pid": pid, "parent": parent}
            for pid, parent in ((20, 7), (21, 20), (22, 21), (30, 1), (31, 30), (40, 7))
        ]
        self.assertEqual(
            {row["pid"]: depth(rows, row["pid"], 7) for row in rows},
            {20: 1, 21: 2, 22: 3, 30: 0, 31: 0, 40: 1},
        )
        loop = [{"pid": 50, "parent": 51}, {"pid": 51, "parent": 50}]
        self.assertEqual(depth(loop, 50, 7), 0)

    def test_the_process_list_leaves_out_only_the_recorder(self):
        row = processes()[os.getpid()]
        self.assertEqual(row["parent"], os.getppid())
        self.assertGreaterEqual(row["ticks"], 0)
        self.assertNotIn(1, processes())

    def test_a_working_directory_left_behind_is_noticed(self):
        with tempfile.TemporaryDirectory() as root:
            private = Path(root, "f" * 64)
            for name in (KEY, "checker", "p-short"):
                (private / name).mkdir(parents=True)
            self.assertEqual(leftovers(Path(root)), [f"{private.name}/{KEY}"])
            (private / KEY).rmdir()
            self.assertEqual(leftovers(Path(root)), [])


class Stopped(unittest.TestCase):
    """Replay of proofs that an edit or the signal stopped. The transcripts
    of the checker have their own controls. Here only their order counts."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name).resolve()
        self.raw, self.app, self.requests = (root / n for n in ("raw", "app", "asked"))
        for path in (self.raw / "watch", self.app / "out", self.requests):
            path.mkdir(parents=True)
        self.release = {
            "source": {"revision": "a" * 40},
            "cliSha256": ONE,
            "sdkLockSha256": TWO,
        }
        self.bundle = {"rules.json": ONE}
        self.measured = {"stopped": {}, "frames": [], "unopened": [5]}
        self.clock = 0
        first = self.stop(4, "starter")
        self.shown(5, "restored")
        self.frame("superseded-5", {"result": "SUPERSEDED"})
        self.runs = [first, self.stop(8, "restored", sealed=True)]

    def source_id(self, view):
        source = {"main.rt": digest(view.encode())}
        revision = self.release["source"]["revision"]
        parts = ["hello", "general-v1", source, self.bundle, revision, ONE]
        return identity(parts)

    def review(self, view):
        source = {"main.rt": digest(view.encode())}
        locks = {
            f"toolchain/{name}.lock.json": sha(HERE.parents[2] / "toolchain" / path)
            for name, path in (
                ("library", "library.lock.json"),
                ("acceptance", "cycle/acceptance.lock.json"),
            )
        }
        before = {
            "project/main.rt": source["main.rt"],
            "authority/rules.json": ONE,
            "scope/generated-absent": digest(b"source only"),
            "toolchain/cli": ONE,
            "toolchain/sdk.lock.json": TWO,
            "toolchain/settings": ONE,
            **locks,
        }
        return SimpleNamespace(source=source, before=before, revision="a" * 40)

    def tick(self):
        self.clock += 1_000_000
        return self.clock

    def frame(self, name, doc):
        file = f"watch/{name}.output"
        write(self.raw / file, doc)
        pin = sha(self.raw / file)
        row = {"file": file, "sha256": pin, "receivedUtcNs": self.tick()}
        self.measured["frames"].append(row)

    def shown(self, number, view):
        self.frame(f"reload-{number}", {"result": "RELOADING"})
        shown = {"sha256": digest(b"preview %d" % number)}
        doc = {"result": "PREVIEW_UNVERIFIED", "data": {"preview": shown}}
        self.frame(f"preview-{number}", {**doc, "snapshot": self.source_id(view)})

    def stop(self, number, view, sealed=False):
        key = f"p-{number:032x}"
        run = self.app / "out" / key
        self.shown(number, view)
        for path in ("source", "generated", "commands", "build/link/products"):
            (run / path).mkdir(parents=True)
        (run / "source/main.rt").write_text(view)
        (run / "generated/hello.rt").write_text("generated from " + view)
        names = []
        # The directory order says nothing about the order of the requests.
        for request in (90 + number, number):
            folder = run / "acceptance" / str(request)
            folder.mkdir(parents=True)
            write(folder / "session.json", {"operatorUnixMicros": self.tick() // 1000})
            names.append(f"acceptance/{request}/receipt.json")
        generated = {"hello.rt": sha(run / "generated/hello.rt")}
        inputs = {
            **self.review(view).before,
            "generated/hello.rt": generated["hello.rt"],
        }
        del inputs["scope/generated-absent"]
        row = {
            "command": "dev",
            "invocation": f"p-{1000 + number:032x}",
            "runId": key,
            "source": self.source_id(view),
            "inputs": identity(inputs),
            "exit": 6 if sealed else 3,
            "elapsedMs": 7,
        }
        state = {
            "schemaVersion": 1,
            "runId": key,
            "project": "hello",
            "profile": "general-v1",
            "revision": "a" * 40,
            "sourceId": row["source"],
            "inputs": inputs,
            "after": inputs,
            "generated": generated,
            "checkerReceipts": names,
            "proof": None,
        }
        if sealed:
            write(run / "state.json", state)
        else:
            self.frame(f"superseded-{number}", {"result": "SUPERSEDED"})
        write(run / "commands" / (row["invocation"] + ".json"), row)
        self.measured["stopped"][key] = {"view": view, "exit": row["exit"]}
        self.measured["stopped"][key]["invocation"] = row["invocation"]
        self.pin(run)
        return run

    def pin(self, run):
        """Record the files as they are now, as the recorder would."""
        item = self.measured["stopped"][run.name]
        command = run / "commands" / (item["invocation"] + ".json")
        state = run / "state.json"
        item["commandSha256"] = sha(command)
        item["stateSha256"] = sha(state) if state.exists() else None

    def alter(self, path, **changes):
        doc = {**read(path), **changes}
        path.unlink()
        write(path, doc)

    def replay(self):
        def gates(run, review, scope, state, operation, seen):
            self.assertIs(operation["stopped"], True)
            return [
                {
                    "step": step,
                    "timeMicros": read(run / Path(name).parent / "session.json")[
                        "operatorUnixMicros"
                    ],
                }
                for step, name in zip(("generate", "build"), state["checkerReceipts"])
            ]

        subjects = SimpleNamespace(
            source_id=self.source_id, release=self.release, bundle=self.bundle
        )
        with patch("interrupted.stages", gates):
            return stopped(
                self.measured, self.app, self.raw, subjects, self.review, set()
            )

    def test_each_stopped_proof_belongs_to_one_generation(self):
        edited, signalled = (self.replay()[run.name] for run in self.runs)
        for link, number, outcome in (
            (edited, 4, "SUPERSEDED"),
            (signalled, 8, "CANCELLED"),
        ):
            self.assertEqual((link["generation"], link["outcome"]), (number, outcome))
            self.assertEqual(link["command"]["record"]["elapsedMs"], 7)
            self.assertLess(*(gate["timeMicros"] for gate in link["gates"]))
        self.assertIsNone(edited["stateSha256"])
        self.assertIsNotNone(signalled["stateSha256"])

    def test_a_stopped_proof_cannot_hide_a_result_or_another_source(self):
        def text(path):
            return lambda run: (run / path).write_text("x")

        def command(**changes):
            def change(run):
                (path,) = (run / "commands").iterdir()
                self.alter(path, **changes)

            return change

        def state(**changes):
            return lambda run: self.alter(run / "state.json", **changes)

        def last(run):
            """The checker granted the generator and nothing after it."""
            for path in sorted((run / "acceptance").iterdir())[:1]:
                (path / "session.json").unlink()
                path.rmdir()

        def late(run):
            for path in (run / "acceptance").iterdir():
                self.alter(path / "session.json", operatorUnixMicros=self.clock)

        def other(run):
            self.measured["stopped"][run.name]["view"] = "restored"

        def unknown(run):
            del self.measured["stopped"][run.name]

        def opened(run):
            self.measured["unopened"] = []

        def swapped(run):
            self.measured["stopped"][run.name]["exit"] = 3
            command(exit=3)(run)

        for index, change, reason in (
            (0, lambda run: (run / "bin").mkdir(), "left a program or a verdict"),
            (0, text("build/link/products/hello"), "left a program or a verdict"),
            (0, text("build/link/engine.json"), "left a program or a verdict"),
            (0, text("source/main.rt"), "different source"),
            (0, text("source/extra"), "different source"),
            (0, text("generated/hello.rt"), "different command or inputs"),
            (0, text("state.json"), "an unreported state"),
            (0, command(exit=0), "different command or inputs"),
            (0, command(command="prove"), "different command or inputs"),
            (0, command(elapsedMs=-1), "different command or inputs"),
            (0, command(proof="PROVED"), "different command or inputs"),
            (0, last, "was not authorized"),
            (0, late, "matches no single generation"),
            (0, other, "different source"),
            (0, unknown, "has no run"),
            (1, unknown, "has no run"),
            (0, opened, "has no run"),
            (1, swapped, "the result of an edit"),
            (1, state(proof={"status": "PROVED"}), "sealed state differs"),
            (1, state(checkerReceipts=[]), "sealed state differs"),
            (1, text("generated/hello.rt"), "sealed state differs"),
        ):
            with self.subTest(index=index, reason=reason):
                self.setUp()
                run = self.runs[index]
                before = self.measured["stopped"][run.name]["stateSha256"]
                change(run)
                if run.name in self.measured["stopped"]:
                    self.pin(run)
                    # The recorder reports an unsealed run as such.
                    if before is None:
                        self.measured["stopped"][run.name]["stateSha256"] = None
                with self.assertRaisesRegex(ValueError, reason):
                    self.replay()

    def test_no_record_of_a_proof_holds_or_names_a_preview(self):
        def check():
            return previews(self.measured, self.app, self.raw, self.requests)

        shown = {f"preview-{n}": digest(b"preview %d" % n) for n in (4, 5, 8)}
        self.assertEqual(check(), shown)
        for folder in (self.runs[0] / "build", self.requests):
            for content in (b"preview 4", b"see " + shown["preview-8"].encode()):
                (folder / "note").write_bytes(content)
                with self.assertRaisesRegex(ValueError, "entered the records"):
                    check()
                (folder / "note").unlink()
        self.assertEqual(check(), shown)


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

    def test_exact_reviewed_actions(self):
        source = {"run": KEY, "inputs": ONE}
        generated = {"run": KEY, "inputs": TWO}
        policy = SimpleNamespace(cli=ONE, authority=TWO, scope=lambda _: source)
        observation = {
            "command": "prove",
            "background": {"workerInvocationId": "p-" + "1" * 32},
            "exit": 0,
        }
        stages = sequence(
            policy, generated, observation, {"invocation": "p-" + "2" * 32}
        )
        self.assertEqual(
            [row["step"] for row in stages],
            [
                "background-submit",
                "generate",
                "check",
                "build",
                "publish-checked-program",
            ],
        )
        self.assertEqual(
            [x["scope"] for x in stages],
            [source, source, generated, generated, generated],
        )
        self.assertEqual(len({x["action"]["command"] for x in stages}), 5)
        actions(copy.deepcopy(stages), stages, False)
        # Shorter ordered prefixes are legitimate only when stopped.
        actions(stages[:2], stages, True)
        for i in range(len(stages)):
            with self.assertRaisesRegex(ValueError, "missing"):
                actions(stages[:i] + stages[i + 1 :], stages, False)
        for i in (0, 2):
            with self.assertRaisesRegex(ValueError, "reordered"):
                actions(
                    stages[:i] + [stages[i + 1], stages[i]] + stages[i + 2 :],
                    stages,
                    False,
                )
        failed = sequence(
            policy,
            generated,
            observation | {"exit": 4},
            {"invocation": "p-" + "2" * 32},
        )
        self.assertEqual(failed, stages[:3])

    def test_label_and_caller_must_match_the_actual_command(self):
        scope = {"run": KEY, "inputs": ONE}
        policy = SimpleNamespace(cli=ONE, authority=TWO, scope=lambda _: scope)
        base = {
            "command": "check",
            "invocation": KEY,
            "only": False,
            "file": "cli/reply.output",
        }
        expected = sequence(policy, scope, base)[1]
        for change in ({"file": "mcp/check.output"}, {"only": True}):
            action = sequence(policy, scope, base | change)[1]["action"]
            both = {"stage": "authorize", "action": action}
            with self.assertRaisesRegex(ValueError, "action"):
                binding(
                    both | {"live": scope, "reviewed": scope},
                    both | {"scope": scope},
                    expected,
                )

    def test_publication_requires_a_successful_current_job(self):
        publication(
            {
                "result": "PROVED",
                "freshness": "CURRENT",
                "data": {"background": {"activePublication": True, "verdict": ONE}},
            }
        )
        for outcome in (
            "QUEUED",
            "RUNNING",
            "FAILED",
            "CANCELLED",
            "SUPERSEDED",
            "STALE",
        ):
            initial = {
                "result": outcome,
                "freshness": "STALE" if outcome == "STALE" else "INCOMPLETE",
            }
            body = {"activePublication": False, "verdict": None}
            publication(initial | {"data": {"background": body}})
            for drift in ({"verdict": ONE}, {"activePublication": True}):
                with self.assertRaisesRegex(ValueError, "publication"):
                    publication(initial | {"data": {"background": body | drift}})
            with self.assertRaisesRegex(ValueError, "publication"):
                publication(
                    initial | {"freshness": "CURRENT", "data": {"background": body}}
                )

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

    def test_no_lost_duplicated_or_substituted_private_requests(self):
        root = self.root
        path = root / "42"
        path.mkdir()
        (path / "stdout").write_bytes(b"answer")
        write(path / "final.json", {"files": {"stdout": sha(path / "stdout")}})
        gate = {"request": 42, "record": sha(path / "final.json")}
        self.assertEqual(request_roster(root, [gate])["count"], 1)
        for calls in (
            [],
            [gate, gate],
            [{**gate, "request": 7}],
            [{**gate, "record": ONE}],
        ):
            with self.assertRaises(ValueError):
                request_roster(root, calls)
        (path / "stdout").write_bytes(b"substitution")
        with self.assertRaises(ValueError):
            request_roster(root, [gate])

    def test_live_and_sealed_roster_require_exact_final_jobs(self):
        root = self.root
        jobs = {"p-" + "7" * 32: {}, KEY: {}}

        def verify():
            return terminal_roster(root, jobs, ONE)

        for key in jobs:
            (root / f"{key}.json").touch()
        verify()
        lock = root / "state.lock"
        head = root / f"head-{ONE}.json"
        lock.touch()
        with self.assertRaises(ValueError):
            verify()
        write(head, next(iter(jobs)))
        with self.assertRaises(ValueError):
            verify()
        head.write_bytes(encode(KEY) + b"\n")
        verify()
        lock.write_bytes(b"not empty")
        with self.assertRaises(ValueError):
            verify()
        lock.write_bytes(b"")
        (root / "unexpected.json").touch()
        with self.assertRaises(ValueError):
            verify()

    def test_unclaimed_stop_requires_only_the_complete_submission(self):
        run = self.root
        review = SimpleNamespace(before={"project/file": ONE}, source={"file": ONE})
        state = {
            "inputs": review.before,
            "after": review.before,
            "checkerReceipts": ["acceptance/1/receipt.json"],
            "generated": {},
        }
        final = {
            "workerInvocationId": None,
            "startedAtMs": None,
            "incremental": None,
            "verdict": None,
            "activePublication": False,
            "inputsSha256": identity(review.before),
        }
        (run / "acceptance").mkdir()
        (run / "background").mkdir()
        (run / "background/submission.json").touch()
        (run / "state.json").touch()
        (run / "diagnostics.jsonl").touch()
        self.assertEqual(stopped_source(run, state, final, review), "submission-only")
        for override in [
            {"startedAtMs": 1},
            {"startedAtMs": 1, "workerInvocationId": KEY},
            {"verdict": ONE},
            {"incremental": ONE},
            {"inputsSha256": TWO},
            {"activePublication": True},
        ]:
            with self.assertRaises(ValueError):
                stopped_source(run, state, final | override, review)
        changed = {"project/file": TWO}
        with self.assertRaises(ValueError):
            stopped_source(
                run,
                state | {"inputs": changed, "after": changed},
                final | {"inputsSha256": identity(changed)},
                review,
            )
        for path in ("source", "commands", "build", "background/trial.json"):
            (run / path).touch()
            with self.assertRaises(ValueError):
                stopped_source(run, state, final, review)
            (run / path).unlink()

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

    def test_named_dependency_closure_on_break_and_repair(self):
        proof = "Rattle-hello-crate-proofs"
        consumer = "Rattle-hello-crate-theorems"
        prior = "Rattle-hello-crate-needs"
        cache = {module_file(m): ONE for m in (proof, consumer, prior)}
        old = {"inputs": {"app/" + PROOF: ONE, "app/src/main.rt": TWO}, "after": cache}
        for i, (hit, rechecked) in enumerate(
            (
                (prior, [proof, consumer]),
                (proof, [prior, consumer]),
                (consumer, [proof, prior]),
            )
        ):
            unit = {
                "inputs": old["inputs"] | {"app/" + PROOF: TWO},
                "before": cache,
                "after": cache,
                "observedModules": [hit],
                "rebuiltModules": rechecked,
                "reused": [module_file(hit)],
                "invalidated": [module_file(k) for k in rechecked],
            }
            rows = [
                f"antt: cache: {hit}: loaded (when it was needed)",
                f"antt: cache: {rechecked[0]}: elaborating (the source changed)",
                f"antt: cache: {rechecked[1]}: elaborating (something that it read has changed: scope {rechecked[0]}.{GOAL} reads differently)",
            ]
            log = self.root / f"{i}.log"
            trace = self.root / f"{i}.json"
            log.write_text("\n".join(rows) + "\n")
            write(trace, rows)
            self.assertEqual(unit_cache(unit, unit["inputs"], old), (1, 2))
            self.assertEqual(observations(log, trace, unit)["rebuilt"], 2)
            if i:
                # All counts, digests and raw logs agree. The names are wrong.
                with self.assertRaisesRegex(ValueError, "no independent recheck"):
                    dependency_witness(old, unit, rows)
            else:
                witness = dependency_witness(old, unit, rows)
                self.assertEqual(witness["unaffected"], [prior])
                self.assertEqual(witness["consumer"], consumer)
                restored = unit | {"inputs": old["inputs"]}
                reason = (
                    "its checked file states 1 declaration(s) that were refused: "
                    "it is kept for the modules that import this one, and this module is checked again"
                )
                group = (
                    f"antt: cache: {proof}: {GOAL}: reused (items admitted on trust)"
                )
                recovery = [
                    rows[0],
                    rows[1].replace("the source changed", reason),
                    group,
                    rows[2],
                ]
                repaired = dependency_witness(unit, restored, recovery, repair=True)
                self.assertEqual(repaired["beforeProofSha256"], TWO)
                self.assertEqual(repaired["afterProofSha256"], ONE)
                self.assertEqual(repaired["groupRecords"], [group])
                with self.assertRaisesRegex(ValueError, "named dependency"):
                    dependency_witness(old, unit, recovery)
                with self.assertRaisesRegex(ValueError, "named dependency"):
                    dependency_witness(unit, restored, rows, repair=True)
                for bad in (
                    [
                        line.replace("1 declaration", "2 declarations")
                        for line in recovery
                    ],
                    recovery + [rows[1]],
                    recovery[:-1],
                ):
                    with self.assertRaisesRegex(ValueError, "named dependency"):
                        dependency_witness(unit, restored, bad, repair=True)
                log.write_text("\n".join(recovery) + "\n")
                trace = self.root / "omitted-repair.json"
                write(trace, [row for row in recovery if row != group])
                with self.assertRaisesRegex(ValueError, "incomplete named module"):
                    observations(log, trace, restored)
                shifted = dependency_witness(old, unit, rows, filter_changed=True)
                self.assertTrue(shifted["filterChanged"])
                self.assertIsNone(shifted["cause"])
                with self.assertRaisesRegex(ValueError, "isolated"):
                    dependency_witness(
                        old,
                        unit | {"inputs": unit["inputs"] | {"app/src/main.rt": ONE}},
                        rows,
                    )
                with self.assertRaisesRegex(ValueError, "recheck"):
                    dependency_witness(old, unit | {"rebuiltModules": [proof]}, rows)
                for wrong in (
                    rows[:2] + [rows[-1].replace(GOAL, "unrelated")],
                    rows + ["antt: cache: failure: the check starts over"],
                    list(reversed(rows)),
                ):
                    with self.assertRaisesRegex(ValueError, "named dependency"):
                        dependency_witness(old, unit, wrong)

    def test_upstream_contract_pins(self):
        names = ("access", "core", "alloc", "global", "heap", "std", "os")
        runtime = "_main/runtime/runtime.contracts"
        example = {
            f"rattle+/library/{lib}/{lib}.contracts": digest(lib.encode())
            for lib in names
        }
        cache = {f"cas/{pin[:2]}/{pin}": pin for pin in example.values()}
        one = example | {runtime: ONE}
        self.assertEqual(len(contracts(one, cache)), len(names))
        with self.assertRaisesRegex(ValueError, "SDK cache"):
            contracts(one | {next(iter(example)): TWO}, cache)
        for wrong in (example, one | {"extra.contracts": ONE}):
            with self.assertRaisesRegex(ValueError, "unaccounted"):
                contracts(wrong, cache)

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

    def test_lazy_load_counters_cover_different_sets(self):
        record = "antt: cache: X: loaded (8 of 3 kernel items, admitted on trust; the others when they are asked for)"
        self.assertEqual(cache_events([record]), ({"X"}, set()))
        for value in ("08", str(2**64)):
            for count in ("8", "3"):
                with self.assertRaisesRegex(ValueError, "invalid native item count"):
                    cache_events([record.replace(count, value)])
        self.assertEqual(cache_events([record.replace("8", "-8")]), (set(), set()))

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
