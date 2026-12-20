"""Negative checks over actual retained tool availability observations."""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
from toolchain.trials import client_receipt as client
from toolchain.trials.channel import Refusal, canonical, decode, identity


@unittest.skipUnless(
    os.getenv("PROVEN_CLIENT_CONTROL"), "real client availability check required"
)
class Controls(unittest.TestCase):
    def test_control_and_rejections(self):
        actual = Path(os.environ["PROVEN_CLIENT_CONTROL"]).absolute()
        pack = decode(actual.with_name(actual.name + "-pack.json").read_bytes())
        cfg = decode((actual / "config.json").read_bytes())
        anchor = client.confirm(cfg, pack, actual)
        self.assertEqual(
            os.environ["PROVEN_CLIENT_MEASUREMENT"], anchor["measurementSha256"]
        )
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work).resolve()
            for item in anchor["clientFiles"]:
                shutil.copyfile(actual / item, folder / item)

            def match():
                self.assertEqual(client.confirm(cfg, pack, folder), anchor)

            match()
            for name, patch in [
                ("controller.json", {"humanInterventions": 1}),
                ("controller.json", {"command": ["changed"]}),
                ("initial.json", {"unassigned": "source"}),
                ("process.json", {"usage": []}),
                ("probe.json", {"network": "other"}),
                ("receipt.json", {"recorded": "1" * 64}),
                ("start.json", {"deadline": 100}),
                ("config.json", {"task": "AI01"}),
                ("prompt.txt", b"unassigned brief"),
                ("changes.patch", b"changed"),
                ("events.jsonl", b""),
            ]:
                path = folder / name
                old = path.read_bytes()
                value = (
                    patch
                    if isinstance(patch, bytes)
                    else canonical(decode(old) | patch)
                )
                path.write_bytes(value)
                with self.subTest(path=name), self.assertRaises(Refusal):
                    client.confirm(cfg, pack, folder)
                path.write_bytes(old)
            injected = pack | {"prompt": "unauthorized"}
            with self.assertRaises(Refusal):
                client.confirm(cfg, injected, folder)
            self.assertNotEqual(identity(injected), identity(pack))
            match()


if __name__ == "__main__":
    unittest.main()
