"""Read the pinned public records. All changes to observations stay in memory."""

import argparse
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import public_read as reader
else:
    from . import public_read as reader

EVIDENCE = Path(__file__).resolve().parents[2] / "docs/evidence"
RELEASE = "r6"
ROOT = EVIDENCE / f"mcp-{RELEASE}"


def rematch_wire(event):
    raw = reader.encode(event["json"], sort=False) + b"\n"
    event.update(sha256=reader.sha(raw), bytes=len(raw))


class PublicRecords(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs, cls.events, cls.calls, cls.cli = {}, {}, {}, {}
        for lane in reader.RELEASES[RELEASE].messages:
            cls.docs[lane], cls.events[lane] = reader.load_lane(ROOT, lane, release=RELEASE)
            cls.calls[lane], cls.cli[lane] = reader.transcript(lane, cls.docs[lane], cls.events[lane])

    def test_exact_capture(self):
        result = reader.verify(ROOT, release=RELEASE)
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["scope"], f"{RELEASE.upper()} MCP transcripts")
        self.assertEqual(result["reportedElfSha256"], reader.RELEASES[RELEASE].elf)
        keys = ("files", "records", "typedReplies", "tools", "clientPairs", "cliPairs")
        self.assertEqual([result[k] for k in keys], [10, 357, 154, 9, 5, 6])

    def test_missing_indirect_changed_or_swapped_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "fixture"
            link = Path(tmp) / "alias"
            file.write_bytes(b"fixture")
            link.symlink_to(file)
            with self.assertRaisesRegex(ValueError, "missing"):
                reader.verify(Path(tmp), release=RELEASE)
            with self.assertRaisesRegex(ValueError, "indirect"):
                reader.pinned(link, reader.sha(b"fixture"))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                reader.pinned(file, reader.sha(b"other"))
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            reader.pinned(ROOT / "read/legacy/messages.jsonl", reader.RELEASES[RELEASE].messages["read/modern"])

    def test_release_substitution(self):
        for other in reader.RELEASES.keys() - {RELEASE}:
            with self.subTest(other=other):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    reader.verify(ROOT, release=other)
                with self.assertRaisesRegex(ValueError, "report"):
                    reader.observations(self.calls, self.cli, release=other)
        # R7 and R8 independently published identical Inventory bytes.
        other = "r7" if RELEASE == "r6" else "r6"
        calls = deepcopy(self.calls)
        calls["execute/modern"]["prove"]["sha256"] = reader.RELEASES[other].elf
        with self.assertRaisesRegex(ValueError, "proved identity"):
            reader.observations(calls, self.cli, release=RELEASE)

    def test_ambiguous_json(self):
        for raw in ('{"id":1,"id":2}', '{"exit":NaN}', "[]{}"):
            with self.assertRaises(ValueError):
                reader.decode(raw)

    def test_changed_access_and_out_of_order_records(self):
        lane = "read/legacy"
        doc = deepcopy(self.docs[lane])
        doc["tools"][5]["annotations"]["readOnlyHint"] = True
        with self.assertRaisesRegex(ValueError, "catalogue hash"):
            reader.transcript(lane, doc, self.events[lane])
        events = deepcopy(self.events[lane])
        events[-1]["index"] -= 1
        with self.assertRaisesRegex(ValueError, "record order"):
            reader.transcript(lane, self.docs[lane], events)

    def test_reply_id_and_text_with_recomputed_wire_digest(self):
        lane = "read/modern"
        events = deepcopy(self.events[lane])
        goal = next(e for e in events if e["side"] == "server" and e["case"] == "goals")
        goal["json"]["result"]["content"][0]["text"] = "{}"
        with self.assertRaisesRegex(ValueError, "wire digest"):
            reader.transcript(lane, self.docs[lane], events)
        rematch_wire(goal)
        with self.assertRaisesRegex(ValueError, "text differs"):
            reader.transcript(lane, self.docs[lane], events)
        goal["json"]["id"] = 777
        rematch_wire(goal)
        with self.assertRaisesRegex(ValueError, "unmatched response"):
            reader.transcript(lane, self.docs[lane], events)

    def test_wrong_cancellation_target(self):
        lane = "interrupt/modern"
        events = deepcopy(self.events[lane])
        cancel = next(e for e in events if e["case"] == "cancel")
        cancel["json"]["params"]["requestId"] = 777
        rematch_wire(cancel)
        with self.assertRaisesRegex(ValueError, "cancelled request"):
            reader.transcript(lane, self.docs[lane], events)

    def test_read_exclusions_do_not_hide_diagnostics_or_run(self):
        left = self.calls["read/modern"]["goals"]
        right = self.cli["read/modern"]["goals"]
        reader.compare(left, right | {"elapsedMs": left["elapsedMs"]})
        for patch in ({"runId": None}, {"diagnostics": []}, {"exit": False}, {"invocationId": left["invocationId"]}):
            with self.subTest(field=next(iter(patch))), self.assertRaises(ValueError):
                reader.compare(left, right | patch)

    def test_filtered_exclusions_do_not_hide_artifact_changes(self):
        left = self.calls["execute/modern"]["filtered"]
        for key in ("run", "path", "artifact", "attempts", "state"):
            right = deepcopy(self.cli["execute/modern"]["filtered"])
            if key == "run":
                right["runId"] = left["runId"]
            elif key == "path":
                right["artifacts"][0]["path"] = "elsewhere.json"
            elif key == "artifact":
                right["artifacts"][0]["sha256"] = "0" * 64
            elif key == "attempts":
                right["data"]["development"]["attempts"] *= 2
            else:
                right["data"]["runRecord"]["path"] = "other.json"
            with self.subTest(key=key), self.assertRaises(ValueError):
                reader.compare(left, right, filtered=True)

    def test_stale_proof_subset_and_control_substitution(self):
        for lane, case, patch in (
            ("execute/modern", "mutation", {"sha256": "0" * 64}),
            ("execute/modern", "subset", {"complete": True}),
            ("deny/modern", "burst-111", {"exit": 0}),
            ("interrupt/modern", "deadline", {"exit": 0}),
        ):
            calls = deepcopy(self.calls)
            calls[lane][case].update(patch)
            with self.subTest(case=case), self.assertRaises(ValueError):
                reader.observations(calls, self.cli, release=RELEASE)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--release", choices=reader.RELEASES, default=RELEASE)
    parser.add_argument("--root", type=Path)
    options, rest = parser.parse_known_args()
    RELEASE = options.release
    ROOT = options.root or EVIDENCE / f"mcp-{RELEASE}"
    unittest.main(argv=[sys.argv[0], *rest])
