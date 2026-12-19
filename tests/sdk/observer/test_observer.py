"""Artificial Linux ABI records only. No perf calls, chroot, network or process launches."""

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import decode
    import inspect_exec
else:
    from . import decode, inspect_exec


def sample(kind, stamp, payload, misc=0):
    payload += b"\x00" * (-len(payload) % 8)
    return struct.pack("<IHH", kind, misc, len(payload) + 16) + payload + struct.pack("<Q", stamp)


def task(kind, stamp, pid, parent, tid=None):
    return sample(kind, stamp, struct.pack("<IIIIQ", pid, parent, tid or pid, parent, stamp))


def comm(stamp, pid, name=b"fixture", misc=8192):
    return sample(3, stamp, struct.pack("<II", pid, pid) + name + b"\x00", misc)


def mapping(stamp, pid, image, ino):
    meta = struct.pack("<IIQQQIIQQII", pid, pid, 0x400000, 4096, 0, 0, 42, ino, 0, 5, 0)
    return sample(10, stamp, meta + image.encode() + b"\x00")


class ObserverChecks(unittest.TestCase):
    def setUp(self):
        self.meta = {
            "format": 1,
            "clock": "CLOCK_MONOTONIC",
            "startNs": 1,
            "finishNs": 100,
            "lost": 0,
            "cpuEvents": 2,
            "runnerPid": 2,
        }
        self.root = {"name": "test", "pid": 11, "startNs": 4, "finishNs": 20}
        self.session = {"binarySha256": "a" * 64, "steps": [self.root]}
        self.known = [
            {"kind": "python", "key": [0, 42, 100], "sha256": "b" * 64},
            {"kind": "native", "key": [0, 42, 101], "sha256": "a" * 64},
            {"kind": "native", "key": [0, 42, 102], "sha256": "b" * 64},
        ]
        self.raw = [
            comm(2, 2, b"operator"),
            mapping(3, 2, "/usr/bin/python3.12", 100),
            task(7, 5, 11, 2),
            comm(6, 11),
            mapping(7, 11, "/opt/proven", 101),
            task(7, 8, 11, 11, tid=21),
            task(4, 9, 11, 11, tid=21),
            task(7, 10, 12, 11),
            comm(11, 12),
            mapping(12, 12, "/tools/alias", 102),
            task(4, 13, 12, 11),
            task(4, 14, 11, 2),
            task(4, 15, 2, 1),
        ]

    def observe(self):
        # The collector drains independent per-CPU rings in batches.
        data = b"".join(self.raw[1::2] + self.raw[::2])
        return decode.attribute(self.meta, self.session, decode.records(data), self.known)

    def test_operator_and_alias(self):
        report = self.observe()
        self.assertEqual(len(report["operator"]), 1)
        self.assertEqual(report["needsReview"], ["test/1"])
        self.assertEqual([e["kind"] for e in report["commands"]["test"]], ["native", "python"])
        self.assertEqual(inspect_exec.decide(report, None), 6)

    def test_renamed_process_is_not_an_exec(self):
        self.raw.insert(7, comm(8, 11, b"python", misc=0))
        self.assertEqual(len(self.observe()["commands"]["test"]), 2)

    def test_replacement_and_library(self):
        self.raw.insert(5, mapping(8, 11, "/usr/lib/libpython3.12.so.1.0", 104))
        self.raw[8:12] = [comm(10, 11), mapping(11, 11, "/usr/bin/python3.12", 100)]
        result = self.observe()
        self.assertEqual(result["needsReview"], ["test/0", "test/1"])
        self.assertEqual([e["pid"] for e in result["commands"]["test"]], [11, 11])

    def test_lost_and_truncated_streams(self):
        for row in (
            sample(2, 9, b"\x00" * 16),
            sample(13, 9, b"\x00" * 8),
            self.raw[-1][:-1],
            sample(99, 9, b"\x00" * 8),
            sample(10, 9, b"\x00" * 8),
            b"x",
        ):
            with self.assertRaises((ValueError, struct.error)):
                decode.records(row)
        self.meta["lost"] = 1
        with self.assertRaisesRegex(ValueError, "lossy"):
            self.observe()

    def test_broken_lineage_and_missing_image(self):
        for i in (2, 4, 7, 9, 10, 11, 12):
            with self.subTest(index=i):
                saved = self.raw[i]
                self.raw[i] = b""
                with self.assertRaises(ValueError):
                    self.observe()
                self.raw[i] = saved

    def test_unknown_image_requires_review(self):
        self.raw[9] = mapping(12, 12, "/tools/new", 999)
        self.assertEqual(self.observe()["needsReview"], ["test/1"])
        self.root["live"] = {"pid": 12, "path": "/tools/new", "sha256": "d" * 64}
        self.assertEqual(self.observe()["needsReview"], [])
        self.root["live"]["path"] = "/wrong"
        with self.assertRaisesRegex(ValueError, "live"):
            self.observe()

    def test_wrong_command_or_image(self):
        self.root["startNs"] = 8
        with self.assertRaisesRegex(ValueError, "unmatched"):
            self.observe()
        self.root["startNs"] = 4
        self.session["binarySha256"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "wrong command"):
            self.observe()

    def test_bound_purpose_decision(self):
        report = self.observe()
        report["observationId"] = "synthetic"
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            note = folder / "review"
            note.write_text("Test-only decision evidence")
            role = {"file": "review", "sha256": decode.sha(note), "reason": "fixture"}
            review = {"reviewer": "fixture", "observationId": "synthetic", "decisions": {"test/1": role}}
            path = folder / "decision.json"
            for purpose, code in (("delegated-cli", 3), ("test-oracle", 0), ("host-utility", 0)):
                role["role"] = purpose
                path.write_text(json.dumps(review))
                self.assertEqual(inspect_exec.decide(report, path), code)
            role["role"] = "native-tool"
            path.write_text(json.dumps(review))
            with self.assertRaisesRegex(ValueError, "interpreter"):
                inspect_exec.decide(report, path)
            note.write_text("Different note")
            with self.assertRaisesRegex(ValueError, "altered"):
                inspect_exec.decide(report, path)
            review["observationId"] = "old"
            path.write_text(json.dumps(review))
            with self.assertRaisesRegex(ValueError, "unbound"):
                inspect_exec.decide(report, path)

    def test_untrusted_catalog_path(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            (folder / "tool").write_text("fixture")
            (folder / "alias").symlink_to("tool")
            self.assertEqual(
                decode.catalog(folder, {"/tool": "native"})[0]["sha256"], decode.sha(folder / "tool")
            )
            for path in ("/alias", "/../tool", "tool"):
                with self.assertRaises(ValueError):
                    decode.catalog(folder, {path: "native"})


if __name__ == "__main__":
    unittest.main()
