"""Data-only exercise of framing, recording and refusal before command dispatch."""

import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [
    str(HERE),
    str(HERE.parent),
    str(HERE.parent / "appliance"),
    str(REPO / "tests/sdk"),
]
import peer
import run
import chain


def request(index):
    return bytes([index]) + (uuid.UUID(int=0) if index == 4 else uuid.uuid4()).bytes


class Frame:
    def __init__(self, data):
        self.data = data
        self.sent = []
        self.commands = []

    def recv(self, n):
        size = min(n, 2)
        block, self.data = self.data[:size], self.data[size:]
        return block

    def sendall(self, data):
        self.sent.append(data)

    def invoke(self, name, args, folder, *, timeout, strict):
        if strict != (name != "broken"):
            raise ValueError("unexpected strict mode")
        self.commands.append((name, args, folder, timeout))
        return 1 if name == "broken" else 0


class Restore(unittest.TestCase):
    def test_exact_restore(self):
        rows = [
            dict(mnemonic=m, targetLabel=t, runner="disk cache hit", cacheHit=True,
                 exitCode=0, status="")
            for m, t in sorted(chain.restore_keys())
        ]
        self.assertEqual(len(rows), 56)
        self.assertEqual(sum(r["targetLabel"].startswith("@@rattle+//library/") for r in rows), 49)
        chain.check_restore(rows)
        for changed in (
            rows[1:], rows + rows[:1], rows[1:] + rows[1:2],
            *([dict(rows[0], **patch), *rows[1:]] for patch in (
                {"targetLabel": "//app:hello"}, {"mnemonic": "RattleVerdict"},
                {"runner": "remote cache hit"}, {"cacheHit": False},
                {"exitCode": 1}, {"status": "FAILED"},
            )),
        ):
            with self.assertRaisesRegex(ValueError, "upstream-only"):
                chain.check_restore(changed)


class Operator(unittest.TestCase):
    def setUp(self):
        self.frames = [request(i) for i in range(5)]

    def test_fragmented_fixed_requests(self):
        channel = Frame(b"".join(self.frames))
        peer.serve(channel, channel.invoke)
        self.assertEqual(channel.sent, [b"R", *self.frames])
        self.assertEqual([x[0] for x in channel.commands], list(peer.SCHEDULE))
        for index, (_, args, folder, timeout) in enumerate(channel.commands):
            self.assertEqual(folder, Path("/work/module"))
            self.assertEqual(timeout, 960 if index == 1 else 360)
            self.assertEqual(
                args[:3], ["/sdk/bin/bazel", "--nosystem_rc", "--nohome_rc"]
            )
            if index == 4:
                self.assertEqual(args[3:], ["shutdown"])
                continue
            self.assertEqual(args[4:6], ["--define", "checked=off"])
            self.assertIn("--spawn_strategy=sandboxed", args)
            self.assertIn("--lockfile_mode=error", args)
            self.assertEqual(
                args[-1], "deps(//app:hello)" if index % 2 == 0 else "//app:hello"
            )
            self.assertIn(
                "--build_event_json_file=/result/"
                + peer.SCHEDULE[index]
                + "/events.jsonl",
                args,
            )

    def test_irregular_frames(self):
        one = self.frames[0]
        for data, dispatched in (
            (b"", 0),
            (one[:-1], 0),
            (self.frames[1], 0),
            (one + one, 1),
            (one + b"\x01" + one[1:], 1),
            (b"\x00" * 17, 0),
            (b"\x00" + uuid.uuid1(node=1).bytes, 0),
            (b"".join(self.frames[:-1]) + b"\x04" + uuid.uuid4().bytes, 4),
            (b"".join(self.frames) + b"x", 5),
        ):
            channel = Frame(data)
            with self.assertRaises((ValueError, RuntimeError, AssertionError)):
                peer.serve(channel, channel.invoke)
            self.assertEqual(len(channel.commands), dispatched)

    def test_complete_upstream_and_application_schedule(self):
        steps = peer.CHAIN
        last = len(steps) - 1
        frames = [bytes([index]) + uuid.uuid4().bytes for index in range(last)]
        frames.append(bytes([last]) + bytes(16))
        channel = Frame(b"".join(frames))
        peer.serve(channel, channel.invoke, steps)
        self.assertEqual(channel.sent, [b"R", *frames])
        self.assertEqual([x[0] for x in channel.commands], list(steps))
        self.assertEqual(
            channel.commands[1][1][-2:],
            ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"],
        )
        self.assertEqual(len(set(steps)), len(steps))
        self.assertEqual(chain.p.TARGET, "//app:hello")
        for value in (0, 3, 6):
            stream = Frame(b"".join(frames))

            def misleading(name, *args, **kwargs):
                return value if name == "broken" else 0

            with self.assertRaises(ValueError):
                peer.serve(stream, misleading, steps)
            self.assertEqual(len(stream.sent), 1 + steps.index("broken"))

    def test_reject_failed_execution(self):
        channel = Frame(b"".join(self.frames))
        with self.assertRaises((ValueError, RuntimeError, AssertionError)):
            peer.serve(channel, lambda *args, **kwargs: 1)
        self.assertEqual(channel.sent, [b"R"])

    def test_server_matches_bep(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            base = home / ".cache/bazel/user/abc/server"
            base.mkdir(parents=True)
            server = base / "command_port"
            pid = base / "server.pid.txt"
            pid.write_text("96\n")
            row = dict(
                serverPid="96",
                workspaceDirectory="/work/module",
                workingDirectory="/work/module",
                buildToolVersion="9.3.1",
            )
            for address in ("127.0.0.1:51517", "[::1]:15"):
                server.write_text(address + "\n")
                self.assertEqual(run.server(home, row)["address"], address)
            for address in (
                "0.0.0.0:123",
                "127.0.0.1:70000",
                "[::1]:0",
                "127.0.0.1:9\n\n",
            ):
                server.write_text(address)
                with self.assertRaises((ValueError, RuntimeError, AssertionError)):
                    run.server(home, row)
            server.write_text("[::1]:15")
            for value in ("96 ", "+96", "97", "096", "96\n96"):
                pid.write_text(value)
                with self.assertRaises((ValueError, RuntimeError, AssertionError)):
                    run.server(home, row)
            pid.write_text("96")
            os.link(pid, home / "other")
            with self.assertRaises((ValueError, RuntimeError, AssertionError)):
                run.server(home, row)


if __name__ == "__main__":
    unittest.main()
