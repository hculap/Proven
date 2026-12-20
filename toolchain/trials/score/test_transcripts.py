"""Adversarial disclosure tests use only synthetic placeholders."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import transcripts as tx
from inputs import digest, encode


class TranscriptTests(unittest.TestCase):
    def item(self, body):
        return encode(
            {
                "event": {"type": "item.completed", "item": body},
                "ordinal": 1,
                "observedNs": 1000,
            }
        )

    def test_exact_bytes(self):
        message = self.item(
            {"type": "agent_message", "phase": "final_answer", "text": "Done"}
        )
        self.assertEqual(tx.excerpt("events.jsonl", message, "B"), message)
        self.assertEqual(tx.excerpt("changes.patch", b"", "C"), b"")

    def test_unexpected_columns_or_items_are_private(self):
        for item in (
            {"type": "reasoning"},
            {"type": "agent_message", "memory": "internal"},
            {"type": "agent_message", "text": "API_KEY=example"},
            {"type": "agent_message", "text": "Bearer synthetic"},
            {"type": "agent_message", "text": "user@sample.invalid"},
            {"type": "agent_message", "text": "/home/example/a"},
        ):
            with self.subTest(item=item), self.assertRaises(ValueError):
                tx.excerpt("events.jsonl", self.item(item), "C")

    def test_no_cross_arm_mcp_event(self):
        event = self.item({"type": "mcp_tool_call", "tool": "proven_check"})
        with self.assertRaises(ValueError):
            tx.excerpt("events.jsonl", event, "A")
        tx.excerpt("events.jsonl", event, "C")

    def test_event_order(self):
        event = self.item({"type": "agent_message", "text": "First"})
        with self.assertRaises(ValueError):
            tx.excerpt("events.jsonl", event + event, "B")

    def test_pinned_subjects_pin_transcript_and_incident(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            session = root / "client"
            session.mkdir()
            pins = {k: tx.write(session, k, b"") for k in tx.EXPORT}
            subject = {
                "format": "proven.study.subject.v1",
                "cell": "AI04-A",
                "attempt": 1,
                "task": "AI04",
                "arm": "A",
                "measurement": {"clientFiles": pins},
                "links": {"session": "client"},
            }
            self.assertEqual(set(tx.payload(root, "AI04-A", subject)), set(tx.EXPORT))
            (session / "events.jsonl").write_bytes(b"edited")
            with self.assertRaises(ValueError):
                tx.payload(root, "AI04-A", subject)
            subject["measurement"] = None
            ref = {"path": "client/prompt.txt", "sha256": digest(b"")}
            subject["incident"] = {"cell": "AI04-A", "logs": {"prompt": ref}}
            self.assertEqual(tx.payload(root, "AI04-A", subject), {"prompt.txt": b""})
            subject["incident"]["logs"] = {"events": ref}
            with self.assertRaises(ValueError):
                tx.payload(root, "AI04-A", subject)

    def test_refuse_substitution_and_incomplete_roster_before_writing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pin = tx.write(
                root,
                "subjects.json",
                {
                    "format": "proven.study.subjects.v1",
                    "cells": {},
                    "scheduleSha256": "a" * 64,
                    "ledgerSha256": "b" * 64,
                },
            )
            for expected in [pin, "0" * 64]:
                with self.assertRaises(ValueError):
                    tx.stage(root, root, expected, root / "out")
                self.assertFalse((root / "out").exists())


if __name__ == "__main__":
    unittest.main()
