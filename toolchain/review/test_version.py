"""Verify the sole R5 package transition and reject source and authority drift."""

import argparse
import copy
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import refresh
from authority import HERE, digest, hashes, pinned, read_controller, snapshot, stamp
from changes import REQUIRED, control, semantic

PACKET = HERE / "baselines/supplement-r5.json"
PIN = "76f17e830d9de69f4b8f1236861e0c19612c22f8f35b9fac147f151234e713e3"
OLD = "b74b54673819aca898c15fd008427fe68ecacf2f"
NEW = "a7323d854651f4a87a89dfca94da26d17fab1bab"
CARGO = {"tools/proven/Cargo.toml", "tools/proven/Cargo.lock"}


def view(project, root, exports):
    a = snapshot(exports / (project + "-A"))
    if a != snapshot(exports / (project + "-B")):
        raise ValueError("two generator exports differ")
    return {
        "application": snapshot(root / "examples" / project),
        "controller": read_controller(root, project),
        "generated": a,
    }


class Version(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = pinned(PACKET, PIN)
        cls.pin = refresh.PINS["inventory"]
        cls.base = refresh.baseline("inventory")
        cls.active = refresh.target(cls.base, cls.pin, cls.packet)
        cls.new = view("inventory", ARGS.r5, ARGS.r5_exports)

    def test_exact_edits_and_both_historical_denials(self):
        for project, pin in refresh.PINS.items():
            with self.subTest(project=project):
                old = view(project, ARGS.r4, ARGS.r4_exports)
                new = view(project, ARGS.r5, ARGS.r5_exports)
                self.assertEqual(refresh.before_version(new), old)
                self.assertEqual(old["application"], new["application"])
                self.assertEqual(old["generated"], new["generated"])
                self.assertEqual(old["controller"].keys(), new["controller"].keys())
                keys = {k for k in old["controller"] if old["controller"][k] != new["controller"][k]}
                self.assertEqual(keys, CARGO)
                for path in keys:
                    before = old["controller"][path]
                    line = b'name = "proven"\nversion = "0.1.3"\n'
                    self.assertEqual(before.count(line), 1)
                    self.assertEqual(
                        before.replace(line, b'name = "proven"\nversion = "0.1.4"\n'), new["controller"][path]
                    )
                base = refresh.baseline(project)
                active, selected = refresh.select(base, pin, PACKET, PIN)
                self.assertEqual(stamp(active), selected)
                self.assertEqual(active["revision"], NEW)
                self.assertEqual(active["permissions"], base["permissions"])
                for section in new:
                    self.assertEqual(active[section], hashes(new[section]))
                delta, direct = refresh.version_audit(base, pin, self.packet, new, NEW, project)
                original, composed = refresh.audit(base, pin, self.packet, new, NEW, project)
                self.assertEqual(original["decision"], "REJECTED")
                self.assertEqual(delta["baseline"]["revision"], OLD)
                self.assertEqual(delta["decision"], "REJECTED")
                self.assertEqual(
                    {row["path"] for row in delta["comparison"]["protected"]}, CARGO
                )
                self.assertEqual(delta["comparison"]["binding"]["old"], delta["comparison"]["binding"]["new"])
                self.assertEqual(original["intent"], delta["intent"])
                self.assertEqual(direct, composed)
                self.assertEqual(direct["decision"], "UNCHANGED")
                self.assertIsNone(direct["proofEvidence"])
                self.assertIsNone(direct["externalReviews"])

    def test_linked_evidence(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            chain = refresh.evidence(self.base, self.pin, PACKET, PIN, self.new, NEW, "version-only", root)
            self.assertEqual(chain["referenceRevision"], NEW)
            self.assertEqual(chain["supplementSha256"], PIN)
            self.assertEqual(chain["baselineSha256"], self.pin)
            prior = chain["predecessor"]
            self.assertEqual(prior["referenceRevision"], refresh.REFERENCE)
            self.assertEqual(prior["supplementSha256"], refresh.R4_SHA)
            for name, hashes_, decision in (
                ("r4/original", prior["protectedDelta"], "REJECTED"),
                ("r4/reference", prior["activeReference"], "UNCHANGED"),
                ("original", chain["protectedDelta"], "REJECTED"),
                ("version", chain["versionDelta"], "REJECTED"),
                ("reference", chain["activeReference"], "UNCHANGED"),
            ):
                for filename, pin in hashes_.items():
                    self.assertEqual(digest((root / name / filename).read_bytes()), pin)
                report = pinned(root / name / "review.json", hashes_["review.json"])
                self.assertEqual(report["decision"], decision)
                self.assertEqual(report["subject"]["intentSha256"], chain["intentSha256"])

    def test_bad_packet_and_caller_pins(self):
        for path, digest_ in ((PACKET, None), (None, PIN), (PACKET, refresh.R4_SHA), (refresh.R4_PATH, PIN)):
            with self.subTest(pin=digest_), self.assertRaises(ValueError):
                refresh.select(self.base, self.pin, path, digest_)
        for edit in ("role", "parent", "release", "package", "extra", "deleted", "version", "cargo"):
            packet = copy.deepcopy(self.packet)
            if edit == "role":
                packet["projects"]["inventory"]["permissions"] = {"writable": ["specs/Contract.antt"]}
            if edit == "parent":
                packet["predecessor"]["supplementSha256"] = PIN
            if edit == "release":
                packet["referenceRevision"] = OLD
            if edit == "package":
                packet["version"]["package"] = "serde"
            if edit == "extra":
                packet["controller"]["runtime/BUILD.bazel"] = {}
            if edit == "deleted":
                del packet["projects"]["hello"]
            if edit == "version":
                packet["version"]["after"] = "0.1.5"
            if edit == "cargo":
                del packet["controller"]["tools/proven/Cargo.lock"]
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                refresh.target(self.base, self.pin, packet)

    def test_extra_edited_content_never_becomes_a_reference(self):
        for path in CARGO:
            original = self.new["controller"][path]
            for replacement in (
                original.replace(b"0.1.4", b"0.1.5"),
                original.replace(b'proven"', b'other"'),
                original + b"\n",
            ):
                candidate = copy.deepcopy(self.new)
                candidate["controller"][path] = replacement
                with self.subTest(path=path), self.assertRaises(ValueError):
                    refresh.before_version(candidate)
                packet = copy.deepcopy(self.packet)
                packet["controller"][path]["after"] = digest(replacement)
                with self.assertRaises(ValueError):
                    refresh.audit(self.base, self.pin, packet, candidate, NEW, "forged-pin")
        for section, path in (
            ("application", "specs/Contract.antt"),
            ("controller", "tools/proven/src/generation/typed.rs"),
            ("controller", "toolchain/cli/inputs/reviews/inventory.json"),
            ("generated", "app/src/main.rt"),
            ("generated", "app/specs/Lib.antt"),
            ("generated", "sources.json"),
        ):
            candidate = copy.deepcopy(self.new)
            candidate[section][path] += b"\n"
            with self.subTest(path=path), self.assertRaises(ValueError):
                refresh.version_audit(self.base, self.pin, self.packet, candidate, NEW, "changed")

    def test_original_three_controls_still_have_distinguishing_witnesses(self):
        for name, expected in REQUIRED.items():
            app = control(self.new["application"], name)
            diff = semantic(self.active, self.new, self.new | {"application": app})
            self.assertEqual(diff["decision"], "REJECTED")
            witness = diff["witness"]
            self.assertEqual(
                (witness["clause"], witness["propertyId"], witness["changedDefinition"]), expected
            )
            self.assertNotEqual(witness["oldOutcome"], witness["newOutcome"])
            self.assertTrue(diff["protected"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for arg in ("r4", "r4-exports", "r5", "r5-exports"):
        parser.add_argument("--" + arg, type=Path, required=True)
    ARGS, rest = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *rest])
