"""Data-only test fixtures for the timing controller. No verifier or release is invoked."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parent))

import measure
import timing
from common import REPO, fresh, read, sha, tree, write

sys.path.insert(0, str(REPO / "tests/sdk"))
import probes


class Measurements(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()

    def test_controlled_cache_change(self):
        row = {"mnemonic": "RattleVerdict", "targetLabel": "//app:hello", "cacheHit": False}
        before = json.dumps(row, indent=2).encode()
        side = json.dumps({**row, "mnemonic": "RattlePublish"}).encode()
        changed = timing.cache_change(side + b"\n" + before + side)
        self.assertEqual(changed, side + b"\n" + before.replace(b"false", b"true") + side)
        for invalid in (changed, side, before + before, before.replace(b"hello", b"other")):
            with self.assertRaises(ValueError):
                timing.cache_change(invalid)
        target = self.directory / "fixture"
        target.write_bytes(before)
        result = {"controls": []}
        with (
            patch.object(timing, "APP", self.directory),
            patch.object(timing, "independent", probes, create=True),
            self.assertRaisesRegex(RuntimeError, "test failure"),
            timing.substitute(result, target, timing.cache_change(before), "fixture"),
        ):
            self.assertNotEqual(target.read_bytes(), before)
            raise RuntimeError("test failure")
        self.assertEqual(target.read_bytes(), before)
        self.assertEqual(result["controls"][0]["restored"], sha(target))

    def test_independent_comparison(self):
        item = dict.fromkeys(
            (
                "projectId",
                "snapshot",
                "freshness",
                "decision",
                "proof",
                "description",
                "contracts",
                "limitations",
                "elf",
                "sha256",
            )
        )
        item.update(
            schemaVersion=1,
            result="REJECTED",
            command="check",
            invocationId="one",
            runId="first",
            complete=False,
            exit=4,
            diagnostics=[{"code": "OPEN_GOAL"}],
            artifacts=[{"path": "ir.json", "sha256": "a" * 64}],
        )
        other = {**item, "invocationId": "two", "runId": "second"}
        timing.parity(item, other, distinct=True)
        for field in (
            "snapshot",
            "freshness",
            "command",
            "complete",
            "proof",
            "diagnostics",
            "artifacts",
            "elf",
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                timing.parity(item, {**other, field: "different"}, distinct=True)
        with self.assertRaisesRegex(ValueError, "distinct runs"):
            timing.parity(item, {**other, "runId": "first"}, distinct=True)
        with self.assertRaisesRegex(ValueError, "reused invocation"):
            timing.parity(item, {**other, "invocationId": "one"}, distinct=True)
        with self.assertRaisesRegex(ValueError, "different read"):
            timing.parity(item, other)

    def test_capture_exactly_one_response(self):
        def replay(raw, n, **kind):
            r, w = os.pipe()
            with os.fdopen(w, "wb") as out:
                out.write(raw)
            file = self.directory / str(n)
            with os.fdopen(r, "rb") as stream:
                doc, received = timing.response(SimpleNamespace(stdout=stream), file, 1, **kind)
            self.assertEqual(file.read_bytes(), raw)
            self.assertGreater(received, 0)
            return doc

        self.assertEqual({"id": 3}, replay(b'{"id":3}\n', 0))
        for index, raw in enumerate((b"{}\n{}\n", b"{}", b"", b'{"id":0,"id":1}\n'), 1):
            with self.assertRaises(ValueError):
                replay(raw, index)
        shown, last = b'{"result":"PREVIEW_UNVERIFIED"}\n', b'{"result":"REJECTED"}\n'
        for index, raw in enumerate((last, shown + last), 5):
            self.assertEqual(replay(raw, index, session=True), {"result": "REJECTED"})
        for index, raw in enumerate((last + last, shown + last[:-1], b""), 7):
            with self.assertRaises(ValueError):
                replay(raw, index, session=True)
        with self.assertRaises(ValueError):
            replay(shown + last, 10)

    def test_review_is_external_and_disjoint(self):
        sdk = fresh(self.directory / "sdk")
        share = fresh(sdk / "share")
        check = fresh(share / "checker") / "program"
        check.write_bytes(b"fixture only")
        check.chmod(0o555)
        bundle = tree(share)
        registry = {"revision": "a" * 40, "image": "fixture"}
        release = {"cliSha256": "b" * 64}
        operator = fresh(self.directory / "operator")
        source = fresh(operator / "bundle")
        rule = fresh(source / "reviews") / "other.json"
        write(rule, {"baseline": "examples/other", "profile": "general-v1", "project": "other", "b15": False})
        candidate = fresh(fresh(source / "examples") / "other") / "api.toml"
        candidate.write_bytes(b"fixture only")
        candidate.chmod(0o755)
        policy = operator / "operator.json"

        def save():
            policy.unlink(missing_ok=True)
            return write(
                policy,
                {
                    "format": "proven.measurement.v1",
                    "revision": registry["revision"],
                    "rules": "reviews/other.json",
                    "files": tree(source),
                    "project": "other",
                    "operations": ["other"],
                    "approval": "test fixture only",
                    "reviewer": "test fixture only",
                },
            )

        args = SimpleNamespace(work=fresh(self.directory / "work"), operator=policy, operator_sha256=save())

        def collect(n):
            return measure.supplement(
                args, sdk, fresh(self.directory / ("controls-" + n)), release, bundle, registry
            )

        replica, _ = collect("one")
        self.assertTrue(os.access(replica / "checker/program", os.X_OK))
        self.assertEqual(sha(check), sha(replica / "checker/program"))
        self.assertFalse(os.access(replica / "examples/other/api.toml", os.X_OK))
        grant = read(self.directory / "controls-one/another.json")
        self.assertEqual(grant["reviewed"], {"api.toml": sha(candidate)})
        self.assertEqual(grant["mcp"], [])
        args.work = fresh(self.directory / "work2")
        candidate.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "differs"):
            collect("two")
        args.work = fresh(self.directory / "work3")
        (fresh(source / "checker") / "program").write_bytes(check.read_bytes())
        args.operator_sha256 = save()
        with self.assertRaisesRegex(ValueError, "overlaps"):
            collect("three")
        args.operator_sha256 = "0" * 64
        with self.assertRaisesRegex(ValueError, "changed trusted record"):
            collect("four")


if __name__ == "__main__":
    unittest.main()
