"""Inert controls for offline pairing. These tests never produce a selector or library."""
import copy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).absolute().parents[3]))
from toolchain.worker.companion import library_candidate as p


class Candidate(unittest.TestCase):
    def test_require_two_distinct_canonical_reviews_and_an_external_pin(self):
        pin = p.sha(b"external")
        value = {"checks": {"externalPinsSha256": pin}}
        raw = p.encode(value) + b"\n"
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            a, b = folder / "first", folder / "second"
            a.write_bytes(raw)
            b.write_bytes(raw)
            self.assertEqual(p.pair(a, b, p.sha(raw), pin), (raw, value))
            for peer, checksum, anchor in ((a, p.sha(raw), pin), (b, p.sha(b""), pin),
                                           (b, p.sha(raw), p.sha(b"other"))):
                with self.assertRaises(ValueError):
                    p.pair(a, peer, checksum, anchor)
            for other in (raw[:-1], raw + b" ", raw.replace(b"external", b"internal")):
                b.write_bytes(other)
                with self.assertRaises(ValueError):
                    p.pair(a, b, p.sha(raw), pin)
                a.write_bytes(other)
                with self.assertRaises(ValueError):
                    p.pair(a, b, p.sha(other), pin)
                a.write_bytes(raw)

    def test_distinct_upstream_joins(self):
        steps, products, library = list(range(56)), {"r": "a"}, {"steps": 56}
        first = dict(format="test-only", releaseCredit=False, restored=False,
                     spawnsSha256=p.sha(b"new"), steps=steps, products=products, library=library,
                     upstreamProjectionSha256=p.sha(p.encode(steps)), productsSha256=p.sha(p.encode(products)),
                     librarySha256=p.sha(p.encode(library)), sourcesSha256=p.sha(b"sources"),
                     actionsSha256=p.sha(b"actions"), compilerSha256=p.sha(b"compiler"))
        second = dict(first, restored=True, spawnsSha256=p.sha(b"independent"))
        receipt = {key: second[key] for key in ("spawnsSha256", "compilerSha256",
                                               "upstreamProjectionSha256", "librarySha256")}
        self.assertEqual(p.join(first, second, receipt), library)
        for key in second:
            changed = copy.deepcopy(second)
            if type(changed[key]) is bool:
                changed[key] = int(changed[key])
            elif type(changed[key]) is not str:
                changed[key] = {}
            else:
                changed[key] = p.sha(b"other")
            with self.assertRaises(ValueError, msg=key):
                p.join(first, changed, receipt)
        with self.assertRaises(ValueError):
            p.join(first, dict(second, spawnsSha256=first["spawnsSha256"]),
                   dict(receipt, spawnsSha256=first["spawnsSha256"]))


if __name__ == "__main__":
    unittest.main()
