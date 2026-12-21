"""Inert protocol and closure checks. No external process, compiler or peer."""

import copy
import hashlib
import json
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
    str(HERE.parent / "driver/operator"),
    str(REPO / "tests/sdk"),
]
import actions
import action_study as review
import peer
import pilot
import prepare
import roster
from test_protocol import Frame


class Pilot(unittest.TestCase):
    def test_driver_and_observer_share_one_roster(self):
        pin = (prepare.DRIVER / "action/src/roster.sha256").read_text().strip()
        raw = (prepare.DRIVER / "pilot.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), pin)
        self.assertEqual(pin, review.ROSTER)
        self.assertEqual(actions.ROSTER, pin)
        table = json.loads(raw)
        self.assertEqual(table["graph"], pilot.GRAPH)
        self.assertEqual(table["graph"], review.GRAPH)
        self.assertEqual(table["compiler"], review.COMPILER)
        self.assertEqual(roster.PHASES, review.PHASES)
        self.assertEqual(roster.ORIGIN, review.PRIOR)
        self.assertEqual([len(actions.scopes(table, p)) for p in review.PHASES], [54, 4, 3, 4, 4])
        self.assertTrue(all(path.is_file() for path in prepare.ACTION_TOOLS))

    def test_exact_schedule_and_dual_readers(self):
        keys = [uuid.uuid4() for _ in range(10)] + [uuid.UUID(int=0)]
        request = [bytes([i]) + key.bytes for i, key in enumerate(keys)]
        channel = Frame(b"".join(request))
        peer.serve(channel, channel.invoke, peer.PILOT)
        self.assertEqual(channel.sent, [b"R", *request])
        self.assertEqual(tuple(k[0] for k in channel.commands), peer.PILOT)
        for (name, args, folder, timeout), key in zip(channel.commands[:-1], keys[:-1], strict=True):
            self.assertEqual(args, actions.pilot_command(name, key))
            self.assertEqual(folder, Path("/work/module"))
            self.assertIn("--disk_cache=", args)
            self.assertNotIn("--disk_cache=/work/cache", args)
            self.assertIn("--@rattle//bazel:rattle=//trusted:driver", args)
            self.assertLess(timeout, 2430)
        self.assertEqual(channel.commands[-1][1], [*peer.START, "shutdown"])

    def test_not_a_cli_profile_or_a_user_selected_schedule(self):
        driver = "b" * 64
        plan = {
            "format": "proven.iteration.v1", "releaseCredit": False, "signed": False,
            "rattleAction": actions.profile(driver),
            "sealedSdk": {"format": "proven.sealed-sdk.v1", "releaseCredit": False},
            "inputs": {
                "observed": driver, "pilot.json": review.ROSTER,
                "experiment.txt": actions.sha(b"action-01\n"),
            },
            "loopbackProbe": {
                "format": prepare.PROFILE, "releaseCredit": False,
                "tools": {p.name: review.sha(p) for p in prepare.ACTION_TOOLS},
            },
        }
        actions.check_plan(plan, driver)
        switched = copy.deepcopy(plan)
        switched["inputs"]["experiment.txt"] = actions.sha(b"rust-peer-01\n")
        self.assertRaises(ValueError, actions.check_plan, switched, driver)
        for variant in ({"rustPeer": prepare.NATIVE}, {"signed": True}, {"releaseCredit": 0}):
            self.assertRaises(ValueError, actions.check_plan, {**plan, **variant}, driver)
        bad = copy.deepcopy(plan)
        del bad["loopbackProbe"]["tools"]["peer.py"]
        self.assertRaises(ValueError, actions.check_plan, bad, driver)
        for old in (peer.CHAIN, peer.SCHEDULE):
            self.assertNotIn("--@rattle//bazel:rattle=//trusted:driver", peer.command(0, uuid.uuid4(), old))
        self.assertRaises(ValueError, peer.command, 0, uuid.uuid4(), peer.PILOT[:-1])
        self.assertRaises(ValueError, peer.command, 0, uuid.UUID(int=0), peer.PILOT)

    def test_require_the_independent_build_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "out/build"
            dest = root / "controls"
            dest.mkdir()
            (out / "evidence").mkdir(parents=True)
            data = out / "pilot-driver"
            data.write_bytes(b"fixture")
            pin = review.sha(data)
            (out / "evidence/driver.sha256").write_text(pin + "\n")
            self.assertEqual(review.inputs(root, prepare.DRIVER, dest), actions.profile(pin))
            data.write_bytes(b"changed")
            self.assertRaises(ValueError, review.inputs, root, prepare.DRIVER, dest)

    def test_stale_output_does_not_count_as_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "stderr").write_bytes(b"app/proofs/Lib.antt:9:41 this hole needs ")
            self.assertEqual(pilot.check_products(d, d, "broken"), {})
            for name in ("hello", "hello.theorem", "hello.tests.theorem", "hello.verdict",
                         "hello.verdict.axioms"):
                (d / name).write_bytes(b"")
                self.assertRaises(ValueError, pilot.check_products, d, d, "broken")
                (d / name).unlink()
            (d / "stderr").write_bytes(b"unrelated failure")
            self.assertRaises(ValueError, pilot.check_products, d, d, "broken")


if __name__ == "__main__":
    unittest.main(verbosity=2)
