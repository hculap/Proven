"""Local inert hostile inputs and snapshot roundtrips."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.trials.channel import Refusal, canonical
from toolchain.trials.files import create, inbox, respond, snapshot, supplement, visible
from toolchain.trials.limits import Meter, issue


class Files(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.app = self.root / "project"
        self.data = {
            "AGENTS.md": "guide\n",
            "skills/example/SKILL.md": "sample",
            "api.toml": "syntax\n",
        }
        create(self.app, self.data)

    def test_roundtrip(self):
        for arm in ("A", "B", "C"):
            view = visible(self.data, arm)
            self.assertEqual(len(view), 2 if arm == "A" else 3)
            self.assertEqual(supplement(view, arm, self.data), self.data)
            with self.assertRaises(Refusal):
                supplement(view | {"AGENTS.md": "changed"}, arm, self.data)
        (self.app / "out").mkdir()
        (self.app / "out/digest").write_text("x")
        with self.assertRaises(Refusal):
            snapshot(self.app)
        self.assertEqual(snapshot(self.app, operator_outputs=True), self.data)
        with self.assertRaises(FileExistsError):
            create(self.app, self.data)

    def test_unsuitable_inputs(self):
        target = self.app / "node"
        marker = self.root / "inert"
        marker.write_text("test")
        for fn in (
            lambda: target.symlink_to(marker),
            lambda: target.hardlink_to(marker),
            lambda: os.mkfifo(target),
            lambda: target.write_bytes(b"x" * (1 << 20)),
        ):
            fn()
            with self.assertRaises(Refusal):
                snapshot(self.app)
            target.unlink()
        for name in (
            "../escape",
            ".git/config",
            "x//y",
            "/root",
            "./file",
            "tmp/\n",
            "a/.env",
            "out/invalid",
        ):
            with self.assertRaises(Refusal):
                create(self.root / "another", {name: "not writable"})

    def test_short_lived_messages(self):
        name = "a" * 32
        path = self.root / (name + ".call")
        packet = {"id": name, "cwd": "/work", "request": {"argv": ["--help"]}}
        path.write_bytes(canonical(packet))
        self.assertEqual(inbox(self.root), packet)
        self.assertIsNone(inbox(self.root))
        respond(self.root, name, {"code": 2, "stdout": "note", "stderr": ""})
        self.assertTrue(path.with_suffix(".reply").is_file())
        path.symlink_to(self.app / "api.toml")
        with self.assertRaises(OSError):
            inbox(self.root)


class Bounds(unittest.TestCase):
    def ticket(self, *args, project=True):
        return {
            "id": "a" * 32,
            "cwd": "/work" + ("/demo" if project else ""),
            "request": {"argv": list(args)},
        }

    def test_commands(self):
        for args in (
            ["--app", "/tmp"],
            ["--app", "other"],
            ["mcp"],
            ["--json", "sh"],
            ["test", "--suite", "../x"],
            ["check", "|cat"],
        ):
            with self.assertRaises(Refusal):
                issue(self.ticket(*args), "demo", "B")
        self.assertEqual(
            issue(self.ticket("check", "--only", "selected"), "demo", "C"), "check"
        )
        self.assertEqual(
            issue(self.ticket("new", "demo", project=False), "demo", "A"), "new"
        )

    def test_reads_have_scope(self):
        ticket = self.ticket("contracts", "--operation", "check")
        self.assertEqual(issue(ticket, "demo", "A"), "contracts")
        for key in ["explain", "goals", "describe", "read-report"]:
            self.assertEqual(issue(self.ticket("--json", key), "demo", "B"), key)
        with self.assertRaises(Refusal):
            issue(self.ticket("--unrecognized", "check"), "demo", "B")

    def test_accounting(self):
        limit = {"activeSeconds": 7200, "iterations": 30, "toolCalls": 300}
        meter = Meter("T13", limit)
        for i in range(30):
            self.assertEqual(
                meter.consume(self.ticket("check", "--only", "prefix"))["iterations"],
                i + 1,
            )
        with self.assertRaisesRegex(Refusal, "exhausted"):
            meter.consume(self.ticket("build"))
        self.assertEqual((meter.calls, meter.iterations), (30, 30))
        with self.assertRaises(Refusal):
            Meter("T13", limit | {"iterations": 31})

    def test_denial_uses_budget_without_exposing_arguments(self):
        bounds = {"activeSeconds": 7200, "iterations": 30, "toolCalls": 300}
        client = Meter("T13", bounds)
        worker = Meter("T13", bounds)
        refused = self.ticket("prove", "../forbidden")
        notice = {"refusal": "model-boundary", "meter": client.consume(refused)}
        self.assertNotIn(b"forbidden", canonical(notice))
        for variant in (
            notice | {"files": {}},
            notice | {"meter": notice["meter"] | {"iterations": 0}},
            notice | {"meter": notice["meter"] | {"request": "bad"}},
            notice | {"meter": notice["meter"] | {"operation": "other"}},
        ):
            with self.assertRaises(Refusal):
                Meter("T13", bounds).refusal(variant)
        self.assertEqual(worker.refusal(notice)["iterations"], 1)
        normal = self.ticket("check", "--json")
        actual = client.consume(normal)
        observed = worker.consume(normal)
        self.assertEqual(observed | {"elapsedNs": actual["elapsedNs"]}, actual)
        self.assertEqual((observed["ordinal"], observed["iterations"]), (2, 2))
        with self.assertRaises(Refusal):
            worker.refusal(notice)

    def test_assistance_isolation(self):
        ticket = self.ticket("check", project=False)

        def line(method, params=None):
            return (
                canonical(
                    {
                        "jsonrpc": "2.0",
                        "method": method,
                        "params": params or {},
                        "id": 1,
                    }
                )
                .decode()
                .strip()
            )

        ticket["request"] = {
            "mcp": line("tools/call", {"name": "proven_check"}),
            "handshake": {
                "initialize": line("initialize"),
                "ready": line("notifications/initialized"),
            },
        }
        for arm in ("A", "B", "T13", "G7"):
            with self.assertRaises(Refusal):
                issue(ticket, "demo", arm)
        self.assertEqual(issue(ticket, "demo", "C"), "check")
        ticket["request"]["mcp"] = line("tools/call", {"name": "unavailable"})
        with self.assertRaises(Refusal):
            issue(ticket, "demo", "C")


if __name__ == "__main__":
    unittest.main()
