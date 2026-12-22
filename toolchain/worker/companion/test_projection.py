"""Control the detached library reader. No test can issue a restoration grant."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO))
from toolchain import actions
from toolchain.m0 import experiment, library
from toolchain.worker.companion import assembly, cache, client, projection, stage


class Projection(unittest.TestCase):
    def test_registered_source(self):
        plan = assembly.read(assembly.INPUT, assembly.PLAN)
        stage.proposal(plan)
        self.assertEqual(assembly.INPUT.read_bytes(), client.encoded(plan))
        self.assertEqual(plan["clientBuildSha256"], stage.sha(client.receipt()))
        self.assertEqual(plan["clientSourceSha256"], assembly.sha(REPO / client.FILE))
        self.assertEqual(plan["engineBuildSha256"], stage.sha(
            (json.dumps(client.ticket.selection(True), sort_keys=True) + "\n").encode()
        ))
        for key in ("engineSourceId", "engineSourcesSha256", "engineProjectionSha256",
                    "engineCombinedSourcesSha256", "releaseCredit"):
            value = True if key == "releaseCredit" else "0" * len(plan[key])
            with self.subTest(key=key), self.assertRaises(ValueError):
                stage.proposal(dict(plan, **{key: value}))

    def test_cache_round_trip(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            src, dst = root / "input", root / "replay"
            src.mkdir()
            dst.mkdir()
            items = {}
            for section in ("ac", "cas"):
                for value in (b"hi", b"data" * 262144):
                    pin = stage.sha(value)
                    name = f"{section}/{pin[:2]}/{pin}"
                    path = src / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(value)
                    items[name] = pin
            tar = root / "cache.tar.zst"
            pin = cache.pack(src, items, tar)
            repeat = root / "repeat.tar.zst"
            self.assertEqual(cache.pack(src, items, repeat), pin)
            stage.import_cache(tar, pin, items, dst)
            self.assertEqual(cache.tree(dst), items)
            with self.assertRaisesRegex(ValueError, "changed"):
                cache.pack(src, {}, root / "unexpected.tar.zst")
            (src / "extra").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "changed"):
                cache.pack(src, items, root / "extra.tar.zst")
            with self.assertRaisesRegex(ValueError, "different compressed"):
                stage.import_cache(tar, "0" * 64, items, dst)

    def test_original_products(self):
        original = assembly.read(REPO / "toolchain/library.lock.json")
        data = original["library"]
        self.assertEqual(library.canonical_digest(data), stage.ORIGINAL_LIBRARY)
        self.assertGreater(len(stage.library(data)), 0)
        data["proof-edges.json"].pop()
        with self.assertRaisesRegex(ValueError, "protected upstream"):
            stage.library(data)

    @unittest.skipUnless(os.environ.get("PROVEN_M0_MEASUREMENT"), "requires original M0 artifact")
    def test_original_execution(self):
        original = assembly.read(REPO / "toolchain/library.lock.json")
        src = Path(os.environ["PROVEN_M0_MEASUREMENT"])
        self.assertEqual(assembly.sha(src), original["evidenceSha256"])
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            log = root / "spawns.json"
            log.write_bytes(client.member(src, "evidence/tools/library/spawns.json"))
            rows = list(actions.spawns(log))
            ledger = projection.normalized(rows, stage.ORIGINAL, restored=False)
            self.assertEqual(ledger["upstreamProjectionSha256"], stage.ORIGINAL_LEDGER)
            projection.check_basis(ledger)
            hashes = [r for r in rows if r["mnemonic"] == "Action"]
            experiment.library_evidence(root, stage.ORIGINAL, hashes, rows)
            self.assertEqual({k: library.read(root / k) for k in library.PROJECTIONS}, original["library"])
            with self.assertRaisesRegex(ValueError, "stale"):
                projection.normalized(rows, stage.ORIGINAL, restored=True)
            row = next(r for r in rows if r["mnemonic"] == "RattleTheorem")
            for key, value in (
                ("commandArgs", [*row["commandArgs"], "--unproved"]),
                ("targetLabel", row["targetLabel"] + "x"),
                ("exitCode", 1),
                ("cacheHit", True),
                ("inputs", row["inputs"] * 2),
            ):
                old, row[key] = row[key], value
                with self.subTest(key=key), self.assertRaises(ValueError):
                    projection.check_basis(projection.normalized(rows, stage.ORIGINAL, restored=False))
                row[key] = old


if __name__ == "__main__":
    unittest.main()
