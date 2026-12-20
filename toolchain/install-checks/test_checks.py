"""Data-only controls. No SDK process, network, verifier or signature operation."""

import argparse
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))

import ledger
import package
import proofs
from common import REPO, checksum, digest, parse, read, require, tree


class Inputs(unittest.TestCase):
    def test_controlled_edit(self):
        changes = read(REPO / "toolchain/cli/hello-control.json")
        package.fixture(REPO / "examples/hello", changes)
        allowed = read(REPO / "toolchain/cli/inputs/reviews/hello-edited.json")
        broken = {key: digest(x["text"].encode()) for key, x in changes["broken"].items()}
        self.assertEqual(allowed["approvedEdits"], [broken])
        self.assertEqual(allowed["writable"], ["proofs/Lib.antt"])
        self.assertEqual(set(broken), {"proofs/Lib.antt"})
        original = (REPO / "examples/hello/proofs/Lib.antt").read_text()
        expected = original.replace(
            changes["goal"] + " known = specs.witnesses", changes["goal"] + " known = ?"
        )
        self.assertEqual(expected, changes["broken"]["proofs/Lib.antt"]["text"])
        changes["edit"]["proofs/Lib.antt"] = changes["broken"]["proofs/Lib.antt"]
        with self.assertRaisesRegex(ValueError, "preimage"):
            package.fixture(REPO / "examples/hello", changes)

    def test_bad_receipt(self):
        with self.assertRaises(ValueError):
            parse('{"name":"old","name":"new"}')
        with self.assertRaises(ValueError):
            checksum("A" * 64)
        with self.assertRaises(ValueError):
            package.metadata(REPO, REPO / "toolchain/compiler.lock.json", "0" * 64, False)


def metadata(folder, pin):
    src = folder / "result.json"
    manifest = package.metadata(folder, src, pin, False)
    entries = package.locks(manifest, folder / "sdk.lock.json")
    share = ledger.share({"entries": entries})
    packaged = ledger.sub(share, "examples/hello/")
    require(packaged == ledger.sub(share, "templates/hello/"), "starter/template drift")
    require(tree(REPO / "examples/hello").items() <= packaged.items(), "project drift")
    print("Preflight metadata and SBOM", pin, manifest["source"], manifest["archive"])
    print("Measured entries", len(entries), "share", len(share), "starter", len(packaged))
    for mutation in ("notices", "locks"):
        altered = {**manifest, mutation: {**manifest[mutation], "share/checker/program": "0" * 64}}
        try:
            package.locks(altered, folder / "sdk.lock.json")
        except ValueError as exc:
            print("Rejected altered", mutation, exc)
        else:
            raise ValueError(f"accepted altered {mutation}")
    if not (folder / manifest["archive"]["file"]).exists():
        try:
            package.identify(folder, src, pin, False)
        except FileNotFoundError:
            print("Expected refusal of missing archive. Metadata only.")
        else:
            raise ValueError("accepted missing archive")


def calibrate(link, name):
    """Check graph and launch evidence, including a real recorded spawn if present."""
    nodes = proofs.graph(read(link / "program.json"), name)
    rows = read(link / "inputs.json")
    sources = {
        prefix + "/" + key: value for prefix, entries in rows.items() for key, value in entries.items()
    }
    proofs.linked(nodes, name, sources)
    print("Program graph", link, len(nodes), "required actions")
    log = link / "program"
    cmd = read(log / "launch.command.json")
    metrics = read(log / "launch.metrics.json")
    remote = Path(cmd["argv"][-2].split("=", 1)[1]).parent
    if "executable" in cmd:
        observed = proofs.events(log, name, Path(cmd["cwd"]), remote, False)
        print("Offline BEP", observed)
    else:
        print("Earlier capture. No installed-SDK command envelope.")
    if not (log / "spawns.json").exists():
        print("No execution log retained. Graph and events only.")
        return
    bounds = {"start": metrics["start"], "finish": metrics["end"]}

    def replay(spawns):
        return proofs.execution(nodes, spawns, name, sources, bounds, False)

    spawns = list(proofs.logs(log / "spawns.json"))
    good, failures = replay(spawns)
    require(not failures, "invalid calibration")
    print("Actual executions", len(good))
    selected = next(r for r in spawns if r["mnemonic"] == "RattleVerdict")
    for patch in ({"cacheHit": True, "runner": "disk cache hit"}, {"runner": "local"}, {"exitCode": 1}):
        try:
            replay({**row, **patch} if row is selected else row for row in spawns)
        except ValueError as exc:
            print("Rejected", patch, exc)
        else:
            raise ValueError("accepted altered spawn")
    require(replay(spawns) == (good, failures), "positive execution control changed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--metadata", type=Path)
    parser.add_argument("--pin", type=checksum)
    parser.add_argument("--calibrate", nargs=2, action="append", default=[])
    args = parser.parse_args()
    tests = unittest.main(argv=[sys.argv[0], "-v"], exit=False)
    if not tests.result.wasSuccessful():
        sys.exit(1)
    if args.metadata is not None:
        metadata(args.metadata.resolve(strict=True), args.pin)
    for folder, name in args.calibrate:
        calibrate(Path(folder).resolve(strict=True), name)
