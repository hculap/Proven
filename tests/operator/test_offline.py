"""Guards for independent inspection tools. Never issues a real grant."""

import argparse
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import common
import observe
import scope


class Offline(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()

    def test_hash_and_framing(self):
        control = self.root / "file"
        common.save(control, {"name": "ä"})
        self.assertEqual(control.read_bytes(), '{"name":"ä"}\n'.encode())
        expected = common.sha(control)
        self.assertEqual(common.read(control, expected), {"name": "ä"})
        with self.assertRaises(ValueError):
            common.read(control, observe.flipped(expected))
        with self.assertRaises(FileExistsError):
            common.save(control, {})
        for raw in ('{"a":1,"\\u0061":2}', '{"items":[{"x":0,"x":1}]}', '{"time":NaN}'):
            with self.assertRaises(ValueError):
                common.parse(raw)

    def test_indirect_roots(self):
        for bad in ("/", "dir", ".", "/app/.", "/app/../app", "/app//grant"):
            with self.assertRaises(ValueError):
                common.path(bad)
        with self.assertRaises(ValueError):
            common.distinct(self.root, self.root / "project")
        node = self.root / "link"
        node.symlink_to(self.root)
        with self.assertRaises(ValueError):
            common.tree(self.root)
        node.unlink()
        common.put(self.root / "sample", b"x")
        os.link(self.root / "sample", node)
        with self.assertRaises(ValueError):
            common.tree(self.root)

    def test_measured_exec_events(self):
        trace = self.root / "trace"
        trace.write_text(
            '101  execve("/sdk/bin/proven", ["proven"], 0x0) = 0\n'
            '102  execve("/proc/self/fd/3", ["checker"], 0x0 <unfinished ...>\n'
            "102  <... execve resumed>) = 0\n"
            "101  --- SIGCHLD {si_signo=SIGCHLD} ---\n"
        )
        rows = observe.launches(trace)
        self.assertEqual(
            rows, [{"pid": 101, "path": "/sdk/bin/proven"}, {"pid": 102, "path": "/proc/self/fd/3"}]
        )
        for bad in (
            "",
            "bad record",
            '101  execve("/usr/bin/sh", [], 0x0) = -1 ENOENT\n',
            '102 execve("/proc/self/fd/3", [], 0x0 <unfinished ...>\n',
        ):
            trace.write_text(bad)
            with self.assertRaises(ValueError):
                observe.launches(trace)

    def test_inert_development_pins(self):
        root = self.root / "scope"
        root.mkdir()
        sdk = self.root / "sdk"
        common.put(sdk / "bin/proven", b"inert, never launched")
        common.save(sdk / "sdk.lock.json", {"entries": {}})
        values = argparse.Namespace(
            scope=root,
            sdk=sdk,
            kind="development",
            profile="general-v1",
            project="example",
            id="sample",
            rules="reviews/sample.json",
            sdk_lock_sha256=common.sha(sdk / "sdk.lock.json"),
            cli_sha256=common.sha(sdk / "bin/proven"),
            intent_sha256=common.digest(b"example only"),
            timeout_seconds=30,
            mcp=["check"],
            editable=["api.toml"],
        )
        self.assertEqual(scope.proposed(values)["files"], {})
        self.assertEqual(list(root.iterdir()), [])
        for change in (
            {"mcp": ["prove"]},
            {"mcp": ["check", "check"]},
            {"id": "../x"},
            {"timeout_seconds": 0},
            {"sdk_lock_sha256": "0" * 64},
            {"cli_sha256": "0" * 64},
            {"profile": "base"},
        ):
            with self.assertRaises(ValueError):
                scope.proposed(argparse.Namespace(**{**vars(values), **change}))

    def test_observed_route_coverage(self):
        app = HERE.parents[1] / "examples/hello"
        self.assertEqual(
            observe.observed_operations(app), (["hello", "openapi"], [("hello", "ExactResponse")])
        )


if __name__ == "__main__":
    unittest.main()
