"""Reproduce the 0.1.5 SI03 comparison from six fresh exports at each source."""

import argparse
import copy
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import refresh
from authority import HERE, digest, hashes, pinned, read_controller, snapshot, stamp
from changes import REQUIRED, control, semantic

PACKET = HERE / "baselines/supplement-r6.json"
PIN = "8e26612a110afdec839befb7dd41ef4a28bec1240c6d51ea991e10f68d7b72f4"
PREVIOUS = "76f17e830d9de69f4b8f1236861e0c19612c22f8f35b9fac147f151234e713e3"
OLD = "e3e2d4ef1c64905306d41a75a3599aa48f7998e1"
NEW = "9f7a2e821550cd5d8ebe0cd1b4ba716eb8d9608a"
CARGO = {"tools/proven/Cargo.toml", "tools/proven/Cargo.lock"}


def view(app, src, exports):
    a = snapshot(exports / (app + "-A"))
    if a != snapshot(exports / (app + "-B")):
        raise ValueError("two generator exports differ")
    return {
        "application": snapshot(src / "examples" / app),
        "controller": read_controller(src, app),
        "generated": a,
    }


class Release(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.packet = pinned(PACKET, PIN)
        cls.pin = refresh.PINS["inventory"]
        cls.base = refresh.baseline("inventory")
        cls.active = refresh.target(cls.base, cls.pin, cls.packet)
        cls.new = view("inventory", ARGS.r6, ARGS.r6_exports)

    def test_exact_package_only_and_signed_predecessor(self):
        predecessor = pinned(HERE / "baselines/supplement-r5.json", PREVIOUS)
        for project, pin in refresh.PINS.items():
            with self.subTest(project=project):
                old = view(project, ARGS.signed_r5, ARGS.signed_r5_exports)
                self.assertEqual(old, view(project, ARGS.r5, ARGS.r5_exports))
                new = view(project, ARGS.r6, ARGS.r6_exports)
                self.assertEqual(refresh.before_version(new, 3), old)
                self.assertEqual(old["application"], new["application"])
                self.assertEqual(old["generated"], new["generated"])
                a, b = old["controller"], new["controller"]
                self.assertEqual(a.keys(), b.keys())
                self.assertEqual({k for k in a if a[k] != b[k]}, CARGO)
                for path in CARGO:
                    old_line = b'name = "proven"\nversion = "0.1.4"\n'
                    new_line = b'name = "proven"\nversion = "0.1.5"\n'
                    self.assertEqual(a[path].count(old_line), 1)
                    self.assertEqual(a[path].replace(old_line, new_line), b[path])
                base = refresh.baseline(project)
                prev = refresh.target(base, pin, predecessor) | {"revision": OLD}
                active, selected = refresh.select(base, pin, PACKET, PIN)
                self.assertEqual(selected, stamp(active))
                self.assertEqual(active["revision"], NEW)
                self.assertEqual(active["permissions"], base["permissions"])
                for section in new:
                    self.assertEqual(prev[section], hashes(old[section]))
                    self.assertEqual(active[section], hashes(new[section]))
                subject = self.packet["projects"][project]
                self.assertEqual(subject["r5BaselineSha256"], stamp(prev))
                self.assertEqual(subject["generatedSha256"], stamp(hashes(new["generated"])))
                history, direct = refresh.version_audit(base, pin, self.packet, new, NEW, project)
                original, composed = refresh.audit(base, pin, self.packet, new, NEW, project)
                self.assertEqual(history["baseline"], prev)
                self.assertEqual(history["decision"], "REJECTED")
                self.assertEqual(original["decision"], "REJECTED")
                diff = history["comparison"]
                self.assertEqual({row["path"] for row in diff["protected"]}, CARGO)
                self.assertEqual(diff["binding"]["old"], diff["binding"]["new"])
                self.assertEqual(history["intent"], original["intent"])
                self.assertEqual(direct, composed)
                self.assertEqual(composed["decision"], "UNCHANGED")
                self.assertIsNone(composed["externalReviews"])
                self.assertIsNone(composed["proofEvidence"])

    def test_every_protected_rejection_and_active_reference_retained(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            node = refresh.evidence(self.base, self.pin, PACKET, PIN, self.new, NEW, "r6-chain", root)
            subject = node["intentSha256"]
            for folder, version, revision, pin in (
                (root, OLD, NEW, PIN),
                (root / "r5", refresh.R4, refresh.R5, PREVIOUS),
                (root / "r5/r4", None, refresh.REFERENCE, refresh.R4_SHA),
            ):
                self.assertEqual(node["referenceRevision"], revision)
                self.assertEqual(node["supplementSha256"], pin)
                self.assertEqual(node["baselineSha256"], self.pin)
                self.assertEqual(node["intentSha256"], subject)
                cases = [
                    ("original", "protectedDelta", "REJECTED", refresh.ORIGINAL),
                    ("reference", "activeReference", "UNCHANGED", revision),
                ]
                if version:
                    cases.append(("version", "versionDelta", "REJECTED", version))
                for name, field, decision, ref in cases:
                    files = snapshot(folder / name)
                    self.assertEqual(hashes(files), node[field])
                    doc = pinned(folder / name / "review.json", node[field]["review.json"])
                    self.assertEqual(doc["decision"], decision)
                    self.assertEqual(doc["baseline"]["revision"], ref)
                    self.assertEqual(doc["subject"]["intentSha256"], subject)
                    self.assertIsNone(doc["externalReviews"])
                    self.assertIsNone(doc["proofEvidence"])
                node = node.get("predecessor")
            self.assertIsNone(node)

    def test_no_unpinned_or_transplanted_supplement(self):
        for path, pin in ((PACKET, None), (None, PIN), (PACKET, PREVIOUS), (refresh.R5_PATH, PIN)):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                refresh.select(self.base, self.pin, path, pin)
        with tempfile.TemporaryDirectory() as work:
            for name in ("R4_PATH", "R5_PATH"):
                damaged = Path(work) / name
                damaged.write_bytes(getattr(refresh, name).read_bytes() + b"\n")
                with patch.object(refresh, name, damaged), self.assertRaises(ValueError):
                    refresh.select(self.base, self.pin, PACKET, PIN)
        for field, value in (
            ("schemaVersion", 2),
            ("schemaVersion", 3.0),
            ("referenceRevision", OLD),
            ("sourceRevision", OLD),
            ("predecessor.sourceRevision", refresh.R5),
            ("predecessor.referenceRevision", OLD),
            ("predecessor.supplementSha256", refresh.R4_SHA),
            ("version.package", "serde"),
            ("version.after", "0.1.6"),
            ("version.before", "0.1.3"),
            ("projects.echo.generatedSha256", self.packet["projects"]["hello"]["generatedSha256"]),
            ("projects.inventory.permissions", {"writable": ["specs/Contract.antt"]}),
            ("projects.hello.r5BaselineSha256", PIN),
            ("controller", {}),
        ):
            changed = copy.deepcopy(self.packet)
            keys = field.split(".")
            obj = changed
            for key in keys[:-1]:
                obj = obj[key]
            obj[keys[-1]] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                refresh.target(self.base, self.pin, changed)

    def test_extra_changes_fail_even_if_both_exports_or_external_hash_match(self):
        with self.assertRaisesRegex(ValueError, "overlaps"):
            refresh.measure_version(ARGS.repo.absolute(), 3, ARGS.r6_exports, ARGS.r6_exports)
        for name in CARGO:
            before = self.new["controller"][name]
            for unexpected in (
                before.replace(b"0.1.5", b"0.1.4"),
                before.replace(b'name = "proven"', b'name = "other"'),
                before + b"\n",
            ):
                candidate = copy.deepcopy(self.new)
                candidate["controller"][name] = unexpected
                with self.subTest(path=name), self.assertRaises(ValueError):
                    refresh.before_version(candidate, 3)
                changed = copy.deepcopy(self.packet)
                changed["controller"][name]["after"] = digest(unexpected)
                with self.assertRaises(ValueError):
                    refresh.audit(self.base, self.pin, changed, candidate, NEW, "unauthorized")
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
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "exports"
            shutil.copytree(ARGS.r6_exports, root)
            for suffix, error in (
                ("B", "baseline generation changed or is incomplete"),
                ("A", "different measured version input " + NEW + " inventory"),
            ):
                path = root / ("inventory-" + suffix) / "sources.json"
                path.write_bytes(path.read_bytes() + b"\n")
                with self.subTest(altered=suffix), self.assertRaisesRegex(ValueError, error):
                    refresh.measure_version(ARGS.repo.absolute(), 3, ARGS.signed_r5_exports, root)

    def test_unchanged_control_expectations_still_distinguish_all_three_cases(self):
        for name, expected in REQUIRED.items():
            change = control(self.new["application"], name)
            diff = semantic(self.active, self.new, self.new | {"application": change})
            self.assertEqual(diff["decision"], "REJECTED")
            witness = diff["witness"]
            self.assertEqual(
                (witness["clause"], witness["propertyId"], witness["changedDefinition"]), expected
            )
            self.assertNotEqual(witness["oldOutcome"], witness["newOutcome"])
            self.assertTrue(diff["protected"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repo", type=Path, default=HERE.parents[1])
    for arg in ("r5", "r5-exports", "signed-r5", "signed-r5-exports", "r6", "r6-exports"):
        parser.add_argument("--" + arg, type=Path, required=True)
    ARGS, rest = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *rest])
