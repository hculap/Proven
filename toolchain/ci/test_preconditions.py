"""Offline precondition checks. No application, compiler or measurement job is launched.

Use --m0 path/to/m0.tar.zst --upstream path/to/pinned/upstream,
--warm path/to/evidence/upstream and --generation path/to/evidence/m3
for additional independent archived-input checks.
"""

import argparse
import contextlib
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.ci import preconditions as checks

LOCK = checks.REPO / "toolchain/library.lock.json"


class Controls(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_refuse_arbitrary_archives(self):
        path = self.root / "wrong.zst"
        path.write_bytes(b"not an M0 archive")
        with self.assertRaisesRegex(ValueError, "wrong M0 evidence"):
            checks.cold(path, None, self.root, checks.read(LOCK))
        self.assertFalse((self.root / "review").exists())

    def test_no_success_from_missing_or_reused_inputs(self):
        dirs = checks.reserve(self.root, "offline")
        with self.assertRaisesRegex(ValueError, "cannot reuse"):
            checks.reserve(self.root, "offline")
        identity = {
            "id": "T01",
            "runId": "offline",
            "revision": "offline",
            "inputsSha256": "none",
            "elfSha256": "none",
        }
        with self.assertRaisesRegex(ValueError, "missing or repeated"):
            checks.publish(dirs["T01"], identity, False, "no data")
        log = dirs["T01"] / "failure.log"
        log.write_text("Synthetic refusal parser control")
        with contextlib.redirect_stdout(io.StringIO()):
            checks.publish(dirs["T01"], identity, False, "no data")
        result = checks.read(dirs["T01"] / "result.json")
        self.assertEqual(result["logs"], {"failure.log": checks.sha(log)})
        self.assertIs(result["passed"], False)
        self.assertIs(result["complete"], False)
        with self.assertRaisesRegex(ValueError, "missing or repeated"):
            checks.publish(dirs["T01"], identity, False, "no data")

    def test_indirect_and_unsafe_paths(self):
        with self.assertRaises(ValueError):
            checks.reserve(self.root, "../unsafe")
        (self.root / "outside").symlink_to(self.root)
        with self.assertRaises(ValueError):
            checks.reserve(self.root, "example")
        with self.assertRaisesRegex(ValueError, "isolated hosted"):
            checks.qualify("inventory", "unused")

    def test_isolated_operator_selection(self):
        primary = self.root / "work/project/out/example"
        primary.mkdir(parents=True)
        private = self.root / "private"
        private.mkdir()
        (self.root / "authority.json").write_text("offline")
        checks.put(self.root / "evidence/proven.sha256", b"observer parser test")
        state = {"proof": {"identity": "inert"}}
        grant = (self.root, {"revision": "offline"}, state, {"inputsSha256": "inert"})
        changed = (*grant[:-1], {"inputsSha256": "different"})
        # Test fail-closed behavior with both observation steps interrupted.
        # Neither path has a valid authority, report, measurement or ELF.
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, {}, clear=True))
            stack.enter_context(patch.object(checks, "WORK", Path.cwd()))
            stack.enter_context(patch.object(checks, "EVIDENCE", self.root / "evidence"))
            stack.enter_context(patch.object(checks.library, "WORK", Path.cwd()))
            stack.enter_context(patch.object(checks.capture, "baseline", side_effect=[grant, changed]))
            stack.enter_context(patch.object(checks.capture, "qualification", return_value={"case": "inert"}))
            stack.enter_context(patch.object(checks, "inputs", return_value={}))
            one = stack.enter_context(patch.object(checks, "t01", side_effect=OSError("interrupted")))
            two = stack.enter_context(patch.object(checks, "t02", side_effect=ValueError("drift")))
            stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            with self.assertRaisesRegex(ValueError, "changed B15 inputs"):
                checks.qualify("inventory-ci", "example")
            one.assert_called_once()
            two.assert_called_once()
        for case in ("T01", "T02"):
            root = private / "outside/example" / case
            self.assertTrue((root / "failure.log").exists())
            self.assertFalse((root / "result.json").exists())


class RetainedInputs(unittest.TestCase):
    m0 = upstream = warm = generation = None

    def test_m0(self):
        if not (self.m0 and self.upstream):
            self.skipTest("supply the retained M0 archive and pinned upstream checkout")
        with (
            tempfile.TemporaryDirectory() as work,
            patch.dict(
                os.environ,
                {"GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
            ),
        ):
            lock = checks.read(LOCK)
            report = checks.cold(self.m0, self.upstream, Path(work), lock)
            self.assertEqual(report["m0"], lock["runId"])
            self.assertEqual(report["control"]["goal"], "returns-then-x-y-clause-maximum")
            self.assertEqual(report["control"]["semantic"], "KILLED")
            self.assertEqual(report["control"]["syntax"], "INVALID")
            self.assertEqual(report["control"]["interrupted"], "ERROR")
            self.assertEqual(report["tcp"]["connections"], 4)
            self.assertEqual(set(report["networkTests"]), set(checks.NET))
            root = Path(work) / "review/evidence"
            log = root / "network-probe/transcript.jsonl"
            lines = log.read_bytes().splitlines()
            for index, changes in [
                (0, {"blockedAtLaunch": [13]}),
                (1, {"listeners": []}),
                (2, {"payload": ""}),
                (3, {"pid": 0}),
                (4, {"elapsed": 0}),
                (5, {"closed": False}),
                (6, {"exit": 1}),
            ]:
                bad = lines.copy()
                bad[index] = checks.compact(checks.decode(bad[index]) | changes)
                with self.subTest(line=index), self.assertRaises(ValueError):
                    checks.transcript(b"\n".join(bad), report["tcp"]["elf"])
            (root / "network-tests/tests.json").write_bytes(b"{}")
            with self.assertRaisesRegex(ValueError, "different upstream test"):
                checks.network_tests(root / "network-tests")

    def test_upstream_only(self):
        if not self.warm:
            self.skipTest("supply retained replay logs")
        lock = checks.read(LOCK)
        record = checks.replay(self.warm, lock, checks.sha(LOCK))
        self.assertEqual(record["m0"], lock["runId"])
        self.assertGreater(sum(record["counts"].values()), 0)
        with self.assertRaisesRegex(ValueError, "different upstream replay"):
            checks.replay(self.warm, lock, "0" * 64)

    def test_complete_generation(self):
        if not self.generation:
            self.skipTest("supply retained M3 T02 output and process observations")
        directory = self.generation
        run_id = checks.direct(directory.parent / "run-id").read_text().strip()
        source = checks.snapshot(directory / "T02/identical/1/fixture")
        required = checks.read(directory / "generation.json")["generation"]["files"]
        trusted = checks.library.WORK.parents[1] / "examples/inventory"
        result = checks.generated(directory, run_id, source, required, trusted)
        self.assertEqual(result["processes"], 210)
        self.assertEqual(result["rejections"], 90)
        linked = checks.read(directory / "measurements.json")["app"]
        self.assertEqual(
            {"app/" + k: v for k, v in linked.items()},
            {k: v for k, v in required.items() if k.startswith("app/")},
        )
        with self.assertRaisesRegex(ValueError, "different T02 result"):
            checks.generated(directory, "foreign", source, required, trusted)
        with self.assertRaisesRegex(ValueError, "differs from the primary"):
            checks.generated(directory, run_id, source, required | {"unknown.rt": "x"}, trusted)
        with tempfile.TemporaryDirectory() as work:
            scratch = Path(work)
            shutil.copytree(directory / "T02", scratch / "T02")
            for name in (
                "generation.command.json",
                "generation.log",
                "generation.metrics.json",
                "generation.json",
            ):
                checks.copy(directory / name, scratch / name)
            field = scratch / "T02/assembly-changed-context/2/process.json"
            changed = checks.read(field) | {"exit": 6}
            field.write_bytes(checks.compact(changed))
            with self.assertRaisesRegex(ValueError, "unrelated T02 invocation"):
                checks.generated(scratch, run_id, source, required, trusted)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    for name in ("m0", "upstream", "warm", "generation"):
        cli.add_argument("--" + name, type=Path)
    opts, rest = cli.parse_known_args()
    for name, value in vars(opts).items():
        if value is not None:
            setattr(RetainedInputs, name, value.resolve(strict=True))
    unittest.main(argv=[sys.argv[0], *rest])
