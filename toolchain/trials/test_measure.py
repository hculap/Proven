"""Controller negative tests. No credential mount or client invocation."""

import io
import queue
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import limits, measure
from toolchain.trials.channel import Refusal, canonical, decode


class Recording(unittest.TestCase):
    def test_t13_empty_read_only_docs_mount_exists_before_probe(self):
        # Stop at the probe boundary. This checks only the staged bytes,
        # with no permission decision, credential, SDK or model process.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            link = root / "inert"
            link.write_text("not a client\n")
            link.chmod(0o500)
            harness = {"reasoning": "high", "link": measure.isolation.sha(link)}
            pack = {
                "instructions": {"AGENTS.md": "instructions\n"},
                "application": {"api.toml": "inert\n"},
                "docs": {},
            }
            cfg = {"arm": "T13", "project": "inventory"}
            with (
                patch.object(measure, "client_metadata", return_value=harness),
                patch.object(
                    measure.isolation.Session, "probe", side_effect=InterruptedError
                ) as probe,
                self.assertRaises(InterruptedError),
            ):
                measure.stage(root, cfg, link, link, pack)
            probe.assert_called_once_with()
            docs = root / "sdk/docs"
            self.assertTrue(docs.is_dir() and docs.resolve() == docs)
            self.assertEqual(list(docs.iterdir()), [])
            self.assertEqual(measure.snapshot(root / "sdk/docs"), {})
            self.assertEqual(
                measure.snapshot(root / "work"),
                {"AGENTS.md": "instructions\n", "inventory/api.toml": "inert\n"},
            )

    def test_written_sessions_have_no_execution(self):
        for task in ("AI03", "AI07"):
            cfg = {"project": "written-api", "arm": "C", "task": task, "start": "empty"}
            packet = {"id": "a" * 32, "cwd": "/work", "request": {"argv": ["--help"]}}
            self.assertEqual(limits.instruction(packet, {}, cfg), "help")
            packet["request"]["argv"] = ["new", "written-api"]
            with self.assertRaisesRegex(Refusal, "written task"):
                limits.instruction(packet, {}, cfg)
            packet["cwd"] = "/work/written-api"
            for command in ["build", "check", "prove", "report"]:
                packet["request"]["argv"] = [command]
                with self.assertRaisesRegex(Refusal, "written task"):
                    limits.instruction(packet, {"a": "x"}, cfg)

    def test_only_public_activity(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "events"
            q = queue.Queue()
            events = [
                {
                    "type": "item.completed",
                    "item": {"type": "reasoning", "text": "private value"},
                },
                {
                    "type": "item.completed",
                    "item": {
                        "type": "command_execution",
                        "aggregated_output": "ok",
                        "raw": "private value",
                    },
                },
                {
                    "type": "item.completed",
                    "item": {
                        "type": "agent_message",
                        "phase": "final_answer",
                        "text": "Submitted",
                    },
                },
                {
                    "type": "turn.completed",
                    "usage": {"input_tokens": 88, "hidden": "private value"},
                },
            ]
            measure.capture(io.BytesIO(b"".join(map(canonical, events))), q, log)
            self.assertEqual(
                q.get_nowait(),
                dict(
                    events=3,
                    messages=1,
                    toolCalls=1,
                    turnFailed=False,
                    usage=[{"input_tokens": 88}],
                ),
            )
            self.assertNotIn(b"private", log.read_bytes())
            self.assertEqual(
                [decode(line)["ordinal"] for line in log.read_bytes().splitlines()],
                [1, 2, 3],
            )

    def test_duplicate_json_is_not_an_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            q = queue.Queue()
            measure.capture(io.BytesIO(b'{"type":0,"type":1}\n'), q, Path(tmp) / "bad")
            self.assertIsInstance(q.get_nowait(), Refusal)

    def test_redact_nonpublic_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "events"
            q = queue.Queue()
            raw = {
                "type": "item.completed",
                "item": {
                    "type": "command_execution",
                    "aggregated_output": "Bearer forbidden",
                },
            }
            measure.capture(io.BytesIO(canonical(raw)), q, log)
            self.assertIsInstance(q.get_nowait(), Refusal)
            self.assertEqual(log.read_bytes(), b"")

    def test_diff_includes_added_and_deleted_documents(self):
        d = measure.source_diff(
            {"gone": "bad\n", "same": "example\n"},
            {"new": "good\n", "same": "example\n"},
        )
        self.assertIn("--- a/gone", d)
        self.assertIn("+++ b/new", d)
        self.assertNotIn("same", d)

    def test_partial_snapshot_is_never_a_submission(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            work = root / "work"
            work.mkdir()
            (work / "app.rt").write_text("new\n")
            measure.unacknowledged(root, work, {"app.rt": "old\n"}, "timeout")
            self.assertIn("-old\n+new", (root / "incomplete.patch").read_text())
            self.assertEqual(
                decode((root / "incomplete.json").read_bytes()),
                {"state": "timeout", "files": {"app.rt": "new\n"}},
            )
            self.assertFalse(
                any(
                    (root / name).exists()
                    for name in (
                        "changes.patch",
                        "submission.json",
                        "receipt.json",
                        "end.json",
                    )
                )
            )

    def test_no_partial_data_from_project_links(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            target = root / "outside"
            target.mkdir()
            (target / "app.rt").write_text("outside\n")
            work = root / "work"
            work.symlink_to(target)
            measure.unacknowledged(root, work, {}, "infrastructure")
            data = decode((root / "incomplete.json").read_bytes())
            self.assertEqual(set(data), {"unreadable", "state"})
            self.assertFalse((root / "incomplete.patch").exists())

    def test_control_verb_limits(self):
        cfg = {"project": "controls-api", "arm": "A", "task": "AI08"}

        def invoke(*args):
            return limits.instruction(
                {
                    "id": "b" * 32,
                    "cwd": "/work/controls-api",
                    "request": {"argv": list(args)},
                },
                {"inert": "case"},
                cfg,
            )

        self.assertEqual(invoke("describe", "--json"), "describe")
        self.assertEqual(invoke("unavailable", "--json"), "disallowed")
        for a in [
            ["check", "--json"],
            ["describe", "--help"],
            ["unavailable", "extra", "--json"],
        ]:
            with self.assertRaises(Refusal):
                invoke(*a)


if __name__ == "__main__":
    unittest.main()
