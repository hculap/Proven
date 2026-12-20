"""Inert local transport observations. Never contact GitHub or a model."""

import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.trials.channel import (
    Channel,
    Refusal,
    canonical,
    decode,
    public,
    write_once,
)


class Links(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.remote = self.root / "remote"
        subprocess.run(
            [
                "git",
                "init",
                "-q",
                "--bare",
                "--template=",
                "--initial-branch=empty",
                self.remote,
            ],
            check=True,
        )
        self.a = self.make("a", False)
        self.b = self.make("b", True)

    def make(self, name, role, trial="9" * 32, pin="a" * 64):
        return Channel(self.root / name, trial, pin, role, local=self.remote)

    def test_roundtrip(self):
        self.assertIsNone(self.b.poll())
        for i in range(3):
            msg = {"client": i, "characters": "x̄ → 3"}
            first = self.a.send(msg)
            self.assertEqual(self.b.poll(), msg)
            self.assertEqual(self.b.tip, first)
            self.assertIsNone(self.a.poll())
            other = {"server": "value"}
            second = self.b.send(other)
            self.assertEqual(self.a.poll(), other)
            self.assertEqual(self.a.tip, second)
        self.assertEqual(self.a.sequence, 6)
        self.assertEqual(self.a.sequence, self.b.sequence)
        for path in self.a.base.glob("*.json"):
            self.assertEqual(path.read_bytes(), (self.b.base / path.name).read_bytes())

    def test_changed_review(self):
        self.a.send({"start": True})
        other = self.make("bad", True, pin="b" * 64)
        with self.assertRaisesRegex(Refusal, "binding"):
            other.poll()

    def test_skipped_packet(self):
        self.a.send({"start": True})
        self.b.poll()
        self.b.send({"status": "ready"})
        self.a.poll()
        self.a.send({"done": 1})
        late = self.make("late", True)
        with self.assertRaisesRegex(Refusal, "out-of-order"):
            late.poll()

    def test_conflict(self):
        self.a.send({"start": True})
        other = self.make("other", False)
        with self.assertRaises(OSError):
            other.send({"start": False})
        self.assertEqual(self.b.poll(), {"start": True})

    def test_timeout_and_direction(self):
        with self.assertRaisesRegex(Refusal, "reader"):
            self.a.poll()
        with self.assertRaisesRegex(Refusal, "writer"):
            self.b.send({"unprompted": 1})
        with self.assertRaises(TimeoutError):
            self.b.receive(time.monotonic())

    def test_invalid_packet(self):
        for forbidden in (
            "path /.secrets/item",
            "Authorization: hidden",
            "Bearer test",
        ):
            with self.assertRaises(Refusal):
                public({"bad": forbidden})
        with self.assertRaises(Refusal):
            decode(b'{"x":0,"x":1}')
        with self.assertRaises(Refusal):
            self.make("traversal", True, trial="../outside")


@unittest.skipUnless(
    os.environ.get("PROVEN_TRIAL_LINK"), "explicit local link executable"
)
class Relay(unittest.TestCase):
    def setUp(self):
        self.exe = Path(os.environ["PROVEN_TRIAL_LINK"]).resolve(strict=True)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.channel = self.root / "exchange"
        self.channel.mkdir(mode=0o700)

    def launch(self, args, *, frames=()):
        with subprocess.Popen(
            [
                "/usr/bin/bwrap",
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--dir",
                "/work",
                "--bind",
                self.channel,
                "/exchange",
                "--ro-bind",
                self.exe,
                "/sdk/bin/proven",
                "--chdir",
                "/work",
                "/sdk/bin/proven",
                *args,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE,
            env={},
        ) as proc:
            try:
                for line in frames:
                    proc.stdin.write(canonical(line))
                proc.stdin.close()
                proc.stdin = None
                requests = []
                while proc.poll() is None:
                    limit = time.monotonic() + 3
                    while not list(self.channel.glob("*.call")) and proc.poll() is None:
                        if time.monotonic() > limit:
                            self.fail("no request")
                        time.sleep(0.025)
                    for path in self.channel.glob("*.call"):
                        packet = decode(path.read_bytes())
                        path.unlink()
                        self.assertEqual(packet["cwd"], "/work")
                        message = packet["request"]
                        requests.append(message)
                        output = "sample response\n"
                        if frames:
                            event = json.loads(message["mcp"])
                            output = canonical(
                                {
                                    "id": event["id"],
                                    "result": {"ok": True},
                                    "jsonrpc": "2.0",
                                }
                            ).decode()
                        reply = {
                            "code": 0 if frames else 3,
                            "stdout": output,
                            "stderr": "",
                            "id": packet["id"],
                        }
                        temp = path.with_suffix(".response")
                        write_once(temp, canonical(reply))
                        temp.rename(path.with_suffix(".reply"))
                stdout, stderr = proc.communicate(timeout=1)
                self.assertEqual(stderr, b"")
                return requests, stdout, proc.returncode
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_argv(self):
        argv = ["check", "--only", "selected", "--json"]
        sent, stdout, status = self.launch(argv)
        self.assertEqual(sent, [{"argv": argv}])
        self.assertEqual((stdout, status), (b"sample response\n", 3))

    def test_frames(self):
        init = {"method": "initialize", "jsonrpc": "2.0", "id": 1}
        ready = {"method": "notifications/initialized", "jsonrpc": "2.0"}
        rpc = {"method": "tools/list", "jsonrpc": "2.0", "id": 2}
        sent, stdout, status = self.launch(["mcp"], frames=[init, ready, rpc])
        self.assertEqual(len(sent), 2)
        hand = sent[1]["handshake"]
        self.assertEqual(
            (json.loads(hand["initialize"]), json.loads(hand["ready"])), (init, ready)
        )
        self.assertEqual([json.loads(r)["id"] for r in stdout.splitlines()], [1, 2])
        self.assertEqual(status, 0)


if __name__ == "__main__":
    unittest.main()
