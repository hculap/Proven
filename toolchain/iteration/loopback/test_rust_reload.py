"""Development observer controls, with only local temporary data and no application."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [
    str(HERE), str(HERE.parent), str(HERE.parent / "appliance"),
    str(REPO / "tests/sdk"), str(REPO / "tests/sdk/developer"),
    str(REPO / "toolchain/install-checks"), str(REPO),
]
import prepare
import rust_reload as reload


def digest(s):
    return sha256(s.encode()).hexdigest()


class Commission(unittest.TestCase):
    def test_exact_selector(self):
        self.assertTrue(prepare.selected(b"reload-01\n"))
        self.assertFalse(prepare.selected(b"sealed-01\n"))
        for raw in [b"reload-01", b" reload-01\n", b"reload-99\n", b"RELOAD-01\n"]:
            with self.assertRaises(ValueError):
                prepare.selected(raw)
        self.assertNotIn(HERE / "rust_reload.py", prepare.NATIVE_TOOLS)
        self.assertNotIn(HERE / "rust_reload.py", prepare.TOOLS)

    def test_only_one_complete_event_at_a_time(self):
        src = BytesIO(b"a\nb\nc")
        proc = Mock()
        deadline = reload.now() + 5_000_000_000
        for line in (b"a\n", b"b\n"):
            self.assertEqual(reload.frame(src, proc, deadline)[0], line)
        with self.assertRaisesRegex(ValueError, "watcher stopped"):
            reload.frame(src, proc, deadline)
        with self.assertRaisesRegex(ValueError, "oversize"):
            reload.frame(BytesIO(b"a" * (8 << 20) + b"\n"), proc, deadline)
        with self.assertRaises(TimeoutError):
            reload.frame(BytesIO(b"a\n"), proc, 0)

    def test_atomic_save_retains_previous_proof_and_outputs(self):
        with tempfile.TemporaryDirectory() as root:
            guest = Path(root)
            app = guest / "my-api"
            proof = reload.PROOF
            logic = "src/handler.rt"
            (app / proof).parent.mkdir(parents=True)
            (app / logic).parent.mkdir()
            (app / proof).write_text("ok")
            (app / logic).write_text("Proven")
            (app / "out").mkdir()
            (app / "out/runs").write_bytes(b"evidence")
            inode = (app / "out/runs").stat().st_ino
            control = {"edit": {logic: {"before": digest("world"), "text": "Proven"}},
                       "broken": {proof: {"before": digest("ok"), "text": "hole"}}}
            reverse = {logic: {"before": digest("Proven"), "text": "world"}}
            order = ("baseline", "edited", "broken", "repair")
            sources = {view: {logic: digest("world" if view == "edited" else "Proven"),
                              proof: digest("hole" if view == "broken" else "ok")} for view in order}
            with patch.object(reload, "APP", app), patch.object(reload.p, "GUEST", guest):
                for prior, view in zip(order, order[1:]):
                    old = app.stat().st_ino
                    times = reload.commit(view, prior, sources, control, reverse, "ok")
                    self.assertLessEqual(times["startNs"], times["atNs"])
                    self.assertEqual(reload.files(app, True), sources[view])
                    previous = guest / ("source-" + view)
                    self.assertEqual(previous.stat().st_ino, old)
                    self.assertEqual(reload.files(previous), sources[prior])
                    self.assertEqual((app / "out/runs").stat().st_ino, inode)
                with self.assertRaisesRegex(ValueError, "unexpected edit preimage"):
                    reload.commit("broken", "edited", sources, control, reverse, "ok")
                (app / "extra").symlink_to("src/handler.rt")
                with self.assertRaisesRegex(ValueError, "symlink"):
                    reload.commit("edited", "repair", sources, control, reverse, "ok")

    def test_development_listener_ownership(self):
        listener = {"address": "127.0.0.1:8080", "inode": 146}
        service = {"listener": listener, "pid": 8}
        owner = {"stdin": "socket:[1]"}
        peer = {"ids": [3], "stdin": "socket:[2]", "control": {"socket": "socket:[3]"}}
        server = {"address": "127.0.0.1:41312", "inode": 145}
        holders = {
            1: {0: owner["stdin"]},
            3: {0: peer["stdin"], 3: peer["stdin"], 7: "socket:[3]"},
            5: {},
            6: {13: "socket:[145]"},
            8: {7: "socket:[146]"},
        }

        def bind(app, active, native=True):
            return reload.observer.bindings(app, [server], holders, owner, peer, 6,
                                            server["address"], native, active)

        self.assertEqual(bind([], None), server)
        self.assertEqual(bind([listener], service), server)
        for args in (
            ([listener], None), ([], service), ([listener], service, False),
            ([listener] * 2, service), ([listener], {**service, "pid": 6}),
            ([{**listener, "address": "0.0.0.0:8080"}], service),
        ):
            with self.assertRaises(ValueError):
                bind(*args)
        holders[5][4] = "socket:[146]"
        with self.assertRaisesRegex(ValueError, "changed owner"):
            bind([listener], service)
        del holders[8]
        with self.assertRaisesRegex(ValueError, "changed owner"):
            bind([listener], service)


if __name__ == "__main__":
    unittest.main()
