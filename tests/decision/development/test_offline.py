"""Pure reader tests. No namespace, application, checker, compiler or network required."""

import copy
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import audit
import mounts
from cases import selected
from control import CLI, OWNER, REV, Control, closed, jobs, retained
from loss import PIN, RETAINED, header
from records import (
    BUILD,
    CANCEL,
    CHECK,
    EMPTY,
    PUBLISH,
    STAGE,
    USE,
    WORKER,
    Chain,
    action,
    activation,
    failure,
    loss_record,
    no_effect,
    no_publication,
    receipt_row,
    refusal,
    run_state,
    staged,
    unchanged_prior,
    verify_scope,
)
from subjects import digest, encode, identity, write

KEY = "p-" + "0" * 32
ACTOR = "p-" + "1" * 32
CHALLENGE = {"nonce": 17, "request": 19}


class Offline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "requests" / "19"
        self.path.mkdir(parents=True)

    def test_distinct_reuse_cancellation_and_diagnostic_stages(self):
        self.assertEqual(STAGE[USE], "prove")
        self.assertNotEqual(action("dev", PUBLISH, KEY), action("dev", USE, KEY))
        self.assertNotEqual(action("prove", "read", KEY), action("prove", CANCEL, KEY))
        self.assertNotEqual(
            action("prove", "check", KEY), action("check", "check", KEY)
        )
        self.assertEqual(selected(CHECK, "check"), ("generate", "check"))

    def test_no_activation_even_when_pointer_value_would_match(self):
        old = {"latest": {"s": KEY}, "activation": {"s": [1, 2, 3]}}
        new = {"latest": {"s": KEY}, "activation": {"s": [2, 3, 4]}}
        activation(old, old)
        activation(old, new, "s")
        with self.assertRaises(ValueError):
            activation(old, new)
        with self.assertRaises(ValueError):
            activation(old, old, "s")

    def test_versions_preserve_mutable_files_and_reject_mixing(self):
        root = self.root / "result"
        root.mkdir()
        run = self.root / KEY
        run.mkdir()
        write(run / "state.json", {"version": 1})
        (run / "diagnostics.jsonl").write_bytes(b"")
        (run / "stable").write_bytes(b"test")
        live = Control(root, None, manager=(None, 2))
        old = identity(audit.files(run))
        live.version(run, "before", old)
        (run / "state.json").write_bytes(b'{"version":2}')
        (run / "diagnostics.jsonl").write_bytes(b'{"lost":true}\n')
        new = identity(audit.files(run))
        live.version(run, "after", new)
        replay = Control(root, None)
        self.assertEqual(
            (replay.version(run, "before", old)[0] / "diagnostics.jsonl").read_bytes(),
            b"",
        )
        replay.version(run, "after", new)
        (root / "history/before/state.json").write_bytes(b'{"version":2}')
        with self.assertRaisesRegex(ValueError, "historical"):
            Control(root, None).version(run, "before", old)

    def test_guest_modules(self):
        self.assertEqual(
            set(audit.modules()),
            {
                "subjects.py",
                "capture.py",
                "probes.py",
                "loss.py",
                "cases.py",
                "control.py",
                "records.py",
                "run.py",
            },
        )

    def test_plan_never_skips_an_earlier_gate(self):
        self.assertEqual(
            selected(WORKER, "build"),
            ("background-submit", "generate", "check", "build"),
        )
        self.assertEqual(selected(WORKER, "missing"), ())
        self.assertEqual(selected(BUILD, "swapped"), ())
        self.assertEqual(selected(BUILD, PUBLISH), BUILD)
        with self.assertRaises(ValueError):
            selected(BUILD, "read")

    def test_only_fixed_mounts(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a, b, patch.object(mounts.subprocess, "run") as call:
            for _ in range(4):
                a.sendall(b"+")
            mounts.serve(b)
            self.assertEqual([a.recv(2) for _ in range(5)], [b"+"] * 4 + [b""])
            self.assertEqual(
                [args[0][0] for args, _ in call.call_args_list],
                ["/usr/bin/mount", "/usr/bin/mount", "/usr/bin/umount"] * 2,
            )
            self.assertEqual(
                [call.call_args_list[n].args[0][2] for n in (0, 3)],
                ["/mnt/views/missing", "/mnt/views/swapped"],
            )
            for args, kw in call.call_args_list:
                self.assertEqual(args[0][-1], "/mnt/sdk/share/checker")
                self.assertEqual(kw, {"check": True})

    def test_mount_client_cannot_supply_a_path(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with a, b, patch.object(mounts.subprocess, "run") as call:
            a.sendall(b"+/elsewhere")
            with self.assertRaises(RuntimeError):
                mounts.serve(b)
            call.assert_not_called()

    def make_request(self, *, lost=True, stage="prove"):
        session = {
            "version": 1,
            "challenge": CHALLENGE,
            "stage": stage,
            "checker": PIN,
            "operatorUnixMicros": 55,
            "timeoutMicros": 30_000_000,
        }
        stdin = header(session) + b"0 1\n"
        raw = {
            "session.json": encode(session) + b"\n",
            "process.json": encode(
                {
                    "sent": len(stdin),
                    "exit": 0,
                    "signal": None,
                    "failure": None,
                    "elapsedMicros": 100,
                }
            ),
            "identities.json": b"[]",
            "invocation.json": b'{"fixture":true}',
            "stdout": header(session) + b"0\n",
            "stdin": stdin,
            "stderr": b"",
        }
        for name, value in raw.items():
            (self.path / (RETAINED if lost and name == "stdout" else name)).write_bytes(
                value
            )
        pins = {k: digest(v) for k, v in raw.items()}
        final = {
            "files": pins,
            "challenge": CHALLENGE,
            "status": "refused" if lost else "consumed",
            "failure": failure(19) if lost else None,
        }
        write(self.path / "final.json", final)
        return session, closed(self.path)

    def test_reconstruct_private_inventory(self):
        session, pins = self.make_request()
        chain = Chain(type("Observer", (), {"journal": self.root})(), self.root, None)
        self.assertEqual(chain.request("19", pins), session)
        self.assertEqual(
            chain.inventory["ids/19"], digest(b'{"nonce":17,"request":19}\n')
        )
        self.assertEqual(chain.inventory["ids/17"], chain.inventory["ids/19"])
        with self.assertRaisesRegex(ValueError, "challenge"):
            chain.request("19", pins)

    def test_archived_positive_and_its_loss_are_distinct(self):
        session, pins = self.make_request()
        lost = {"stdoutSha256": pins[RETAINED], "finalSha256": pins["final.json"]}
        self.assertEqual(
            receipt_row(self.path, session, pins, lost)["record"], lost["finalSha256"]
        )
        with self.assertRaisesRegex(ValueError, "status"):
            receipt_row(self.path, session, pins, None)
        for key in lost:
            with self.assertRaisesRegex(ValueError, "terminal record"):
                receipt_row(self.path, session, pins, lost | {key: "f" * 64})
        (self.path / "stdout").write_bytes((self.path / RETAINED).read_bytes())
        with self.assertRaisesRegex(ValueError, "duplicate"):
            closed(self.path)

    def test_nonterminal_request_and_bad_header(self):
        session, pins = self.make_request(lost=False)
        self.assertEqual(receipt_row(self.path, session, pins, None)["stage"], "prove")
        with self.assertRaisesRegex(ValueError, "clean affirmative"):
            receipt_row(self.path, session | {"stage": "authorize"}, pins, None)
        (self.path / "final.json").write_bytes(b'{"status":"open"}')
        with self.assertRaises(ValueError):
            closed(self.path)

    def test_request_cannot_be_substituted(self):
        self.make_request()
        (self.path / "stderr").write_bytes(b"failure")
        with self.assertRaisesRegex(ValueError, "changed terminal"):
            closed(self.path)
        dest = self.root / "copy"
        retained(self.path / "stderr", dest)
        (self.path / "stderr").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "older receipt"):
            retained(self.path / "stderr", dest)
        self.assertEqual(dest.read_bytes(), b"failure")

    def test_loss_pins_stage_ordinal_clock_and_original_history(self):
        receipt = {
            "version": 1,
            "event": "archive-result-loss",
            "request": "19",
            "checkerSha256": PIN["elf"],
            "stage": "authorize",
            "ordinal": 4,
            "previousSha256": identity({}),
            "previousCount": 0,
            "retained": "requests/19/lost-stdout",
            "failure": failure(19),
            "startNs": 4,
            "lostNs": 5,
            "stopNs": 6,
        }
        args = (EMPTY | {"atNs": 2}, {"atNs": 7}, "19", "authorize", 4, "background")
        loss_record(receipt, *args)
        for k, v in {
            "stage": "prove",
            "ordinal": 2,
            "request": "17",
            "previousCount": 3,
            "previousSha256": "a" * 64,
            "startNs": 1,
            "lostNs": 7,
            "stopNs": 9,
        }.items():
            with self.subTest(field=k), self.assertRaises(ValueError):
                loss_record(receipt | {k: v}, *args)

    def test_distinct_stage_and_action_preimages(self):
        actions = {
            action(command, step, KEY)
            for command, steps in (
                ("build", BUILD),
                ("dev", BUILD),
                ("prove", (*WORKER, "read")),
            )
            for step in steps
        }
        self.assertEqual(len(actions), 12)
        self.assertNotIn(action("prove", "read", ACTOR), actions)
        # Original signed Developer control, run 50807289345, dev first
        # generation, checker request 7328466364839770122.
        self.assertEqual(
            action("dev", "generate", "p-c4b86b29d1fba5f1df62449c998dab0d"),
            "77fc435ecb1b949db995642041146138c026a0b6f2fc0fda889c645cda811a08",
        )

    def test_mixed_scope_and_caller(self):
        act = {
            "caller": identity(["local-cli", CLI, ACTOR]),
            "command": action("prove", "read", KEY),
            "primary": "service",
        }
        bound = {
            "project": "hello",
            "profile": "general-v1",
            "run": KEY,
            "inputs": "f" * 64,
            "revision": REV,
        }
        trust = {"checker": PIN["binding"], "scheme": "standalone"}
        auth = {
            "stage": "display",
            "live": bound,
            "reviewed": bound,
            "action": act,
            "active": True,
            "isolated": True,
            "grant": trust,
            "baseline": {"trust": trust},
            "rights": [],
        }
        proposed = {
            "stage": "display",
            "scope": bound,
            "action": act,
            "effects": [],
            "measured": {"trust": trust},
        }
        inv = {
            "authority": auth,
            "proposal": proposed,
            "observed": {"shape": "preflight"},
            "trusted": {"shape": "preflight"},
        }
        self.assertEqual(
            verify_scope(inv, "prove", "read", KEY, ACTOR, "f" * 64)[0], bound
        )
        for actor, inputs in ((KEY, "f" * 64), (ACTOR, "a" * 64)):
            with self.assertRaises(ValueError):
                verify_scope(inv, "prove", "read", KEY, actor, inputs)
        with self.assertRaises(ValueError):
            verify_scope(
                inv | {"proposal": proposed | {"stage": "prove"}},
                "prove",
                "read",
                KEY,
                ACTOR,
                "f" * 64,
            )

    def test_fault_does_not_replace_old_state(self):
        before = EMPTY | {
            "runs": {ACTOR: "a" * 64},
            "latest": {"snapshot": ACTOR},
            "activation": {"snapshot": [1, 2, 3]},
        }
        new = before | {"runs": {ACTOR: "a" * 64, KEY: "b" * 64}}
        unchanged_prior(before, new, KEY, "snapshot", False)
        with self.assertRaises(ValueError):
            no_effect(before, new)
        with self.assertRaises(ValueError):
            unchanged_prior(
                before, new | {"latest": {"snapshot": KEY}}, KEY, "snapshot", False
            )
        with self.assertRaises(ValueError):
            unchanged_prior(
                before,
                new | {"runs": {ACTOR: "c" * 64, KEY: "b" * 64}},
                KEY,
                "snapshot",
                False,
            )

    def test_no_proof_or_publication(self):
        no_publication(self.path, {"proof": None})
        with self.assertRaises(ValueError):
            no_publication(self.path, {"proof": {"status": "PROVED"}})
        (self.path / "bin").mkdir()
        with self.assertRaises(ValueError):
            no_publication(self.path, {"proof": None})

    def test_stage_three_requires_matching_action_and_raw_bytes(self):
        folder = self.path / "build/link/products"
        folder.mkdir(parents=True)
        elf = digest(b"elf")
        for key in ("hello", "hello.verdict"):
            (folder / key).write_bytes(b"elf")
        seal = {
            "publication": "a" * 64,
            "verdict": "b" * 64,
            "verdictBytes": elf,
            "publishedBytes": elf,
            "elf": elf,
        }
        inv = {"trusted": {"proof": {"seal": seal}}}
        self.assertEqual(staged(self.path, inv), elf)
        (folder / "hello.verdict").write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "raw verdict"):
            staged(self.path, inv)

    def test_no_generation_on_refusal(self):
        write(self.path / "state.json", {"proof": None})
        (self.path / "generated").mkdir()
        with self.assertRaisesRegex(ValueError, "generation after"):
            run_state(self.path, None, None, ())

    def test_job_journal_excludes_worker_authority(self):
        folder = self.path / "background"
        folder.mkdir()
        (folder / "state.lock").touch()
        write(folder / ("head-" + OWNER + ".json"), KEY)
        write(
            folder / (KEY + ".json"),
            {"jobId": KEY, "owner": OWNER, "phase": "DONE", "challenge": "live"},
        )
        with self.assertRaisesRegex(ValueError, "nonterminal"):
            jobs(self.path, self.root / "journal")
        self.assertFalse((self.root / "journal").exists())

    def test_no_unrelated_refusal(self):
        doc = {
            "schemaVersion": 1,
            "exit": 6,
            "command": "prove",
            "data": {},
            "result": "REJECTED",
            "complete": None,
            "contracts": [],
            "description": None,
            "diagnostics": [
                {
                    "code": "CHECKER_REJECTED",
                    "exit": 6,
                    "message": "missing checker trace file",
                    "phase": "acceptance",
                    "severity": "error",
                    "facts": ["request 19", "kind Storage"],
                }
            ],
            **dict.fromkeys(("proof", "elf", "sha256", "decision", "address", "port")),
        }
        lost = {"request": "19"}
        refusal(doc, "prove", "read", lost)
        for changed in (
            {"complete": True},
            {"proof": "PROVED"},
            {"elf": "bin/hello"},
            {"data": {"job": KEY}},
        ):
            with self.assertRaises(ValueError):
                refusal(doc | changed, "prove", "read", lost)
        other = copy.deepcopy(doc)
        other["diagnostics"][0]["facts"][0] = "request 20"
        with self.assertRaises(ValueError):
            refusal(other, "prove", "read", lost)


if __name__ == "__main__":
    unittest.main()
