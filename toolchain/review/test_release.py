"""Reproduce signed SI03 package transitions from six fresh exports at each source."""

import argparse
import copy
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import refresh
from authority import HERE, digest, disjoint, hashes, pinned, read_controller, snapshot, stamp
from changes import REQUIRED, control, semantic

PIN = "8e26612a110afdec839befb7dd41ef4a28bec1240c6d51ea991e10f68d7b72f4"
PREVIOUS = "76f17e830d9de69f4b8f1236861e0c19612c22f8f35b9fac147f151234e713e3"
OLD = "e3e2d4ef1c64905306d41a75a3599aa48f7998e1"
NEW = "9f7a2e821550cd5d8ebe0cd1b4ba716eb8d9608a"
CARGO = {"tools/proven/Cargo.toml", "tools/proven/Cargo.lock"}
SERVER = "tools/proven/src/generation/server.rs"
R7_FILES = {"runtime/src/json/reader.rt", "framework/GENERALITY.md", SERVER}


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
    # Independent package anchors and immutable predecessor directories.
    schema = 3
    differences = CARGO
    prefix, name = "r5", "r6"
    before, after, wrong = b"0.1.4", b"0.1.5", "0.1.6"
    release, reference, previous_sha, packet_sha = OLD, NEW, PREVIOUS, PIN
    history = (
        ("r5", OLD, NEW, PIN),
        ("r4", refresh.R4, refresh.R5, PREVIOUS),
        (None, None, refresh.REFERENCE, refresh.R4_SHA),
    )

    @classmethod
    def setUpClass(cls):
        cls.path = HERE / "baselines" / f"supplement-{cls.name}.json"
        cls.previous_path = HERE / "baselines" / f"supplement-{cls.prefix}.json"
        cls.packet = pinned(cls.path, cls.packet_sha)
        cls.previous = getattr(ARGS, cls.prefix), getattr(ARGS, cls.prefix + "_exports")
        signed = "signed_" + cls.prefix
        cls.signed = getattr(ARGS, signed), getattr(ARGS, signed + "_exports")
        cls.current = getattr(ARGS, cls.name), getattr(ARGS, cls.name + "_exports")
        cls.pin = refresh.PINS["inventory"]
        cls.base = refresh.baseline("inventory")
        cls.active = refresh.target(cls.base, cls.pin, cls.packet)
        cls.new = view("inventory", *cls.current)

    def test_exact_release_changes_and_signed_predecessor(self):
        predecessor = pinned(self.previous_path, self.previous_sha)
        for project, pin in refresh.PINS.items():
            with self.subTest(project=project):
                self.assertEqual(self.packet["schemaVersion"], self.schema)
                self.assertEqual(self.packet["predecessor"]["sourceRevision"], self.release)
                self.assertEqual(self.packet["predecessor"]["referenceRevision"], self.history[1][2])
                old = view(project, *self.signed)
                self.assertEqual(old, view(project, *self.previous))
                new = view(project, *self.current)
                self.assertEqual(refresh.before_version(new, self.schema), old)
                self.assertEqual(old["application"], new["application"])
                self.assertEqual(old["generated"], new["generated"])
                a, b = old["controller"], new["controller"]
                self.assertEqual(a.keys(), b.keys())
                self.assertEqual({k for k in a if a[k] != b[k]}, self.differences)
                for path in CARGO:
                    old_line = b'name = "proven"\nversion = "%s"\n' % self.before
                    new_line = b'name = "proven"\nversion = "%s"\n' % self.after
                    self.assertEqual(a[path].count(old_line), 1)
                    self.assertEqual(a[path].replace(old_line, new_line), b[path])
                base = refresh.baseline(project)
                prev = refresh.target(base, pin, predecessor) | {"revision": self.release}
                active, selected = refresh.select(base, pin, self.path, self.packet_sha)
                self.assertEqual(selected, stamp(active))
                self.assertEqual(active["revision"], self.reference)
                self.assertEqual(active["permissions"], base["permissions"])
                for section in new:
                    self.assertEqual(prev[section], hashes(old[section]))
                    self.assertEqual(active[section], hashes(new[section]))
                subject = self.packet["projects"][project]
                self.assertEqual(subject[self.prefix + "BaselineSha256"], stamp(prev))
                self.assertEqual(subject["generatedSha256"], stamp(hashes(new["generated"])))
                inputs = (base, pin, self.packet, new, self.reference, project)
                history, direct = refresh.version_audit(*inputs)
                original, composed = refresh.audit(*inputs)
                self.assertEqual(history["baseline"], prev)
                self.assertEqual(history["decision"], "REJECTED")
                self.assertEqual(original["decision"], "REJECTED")
                if self.schema in (4, 5):
                    self.assertEqual(
                        {row["path"] for row in original["comparison"]["protected"]},
                        CARGO | R7_FILES | {
                            "tools/proven/src/generation/typed.rs",
                            "tools/proven/src/generation/generality/capture.rs",
                            "app/src/main.rt", "sources.json",
                        },
                    )
                diff = history["comparison"]
                self.assertEqual({row["path"] for row in diff["protected"]}, self.differences)
                self.assertEqual(diff["binding"]["old"], diff["binding"]["new"])
                self.assertEqual(history["intent"], original["intent"])
                self.assertEqual(direct, composed)
                self.assertEqual(composed["decision"], "UNCHANGED")
                self.assertIsNone(composed["externalReviews"])
                self.assertIsNone(composed["proofEvidence"])

    def test_every_protected_rejection_and_active_reference_retained(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            node = refresh.evidence(
                self.base, self.pin, self.path, self.packet_sha, self.new, self.reference,
                self.name + "-chain", root,
            )
            subject = node["intentSha256"]
            folder = root
            for previous, version, revision, pin in self.history:
                for field in ("memberNames", "schemaEmbedding"):
                    if previous == "r6":
                        self.assertEqual(node[field], pinned(HERE / "baselines/supplement-r7.json", pin)[field])
                    else:
                        self.assertNotIn(field, node)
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
                if previous:
                    folder /= previous
                node = node.get("predecessor")
            self.assertIsNone(node)

    def test_no_unpinned_or_transplanted_supplement(self):
        for path, pin in (
            (self.path, None), (None, self.packet_sha),
            (self.path, self.previous_sha), (self.previous_path, self.packet_sha),
        ):
            with self.subTest(pin=pin), self.assertRaises(ValueError):
                refresh.select(self.base, self.pin, path, pin)
        with tempfile.TemporaryDirectory() as work:
            for previous, *_ in self.history:
                if previous is None:
                    continue
                name = previous.upper() + "_PATH"
                damaged = Path(work) / name
                damaged.write_bytes(getattr(refresh, name).read_bytes() + b"\n")
                with patch.object(refresh, name, damaged), self.assertRaises(ValueError):
                    refresh.select(self.base, self.pin, self.path, self.packet_sha)
        predecessor_reference = self.history[1][2]
        for field, value in (
            ("schemaVersion", 2),
            ("schemaVersion", 3 if self.schema == 4 else 4),
            ("schemaVersion", float(self.schema)),
            ("referenceRevision", self.release),
            ("sourceRevision", self.release),
            ("predecessor.sourceRevision", predecessor_reference),
            ("predecessor.referenceRevision", self.release),
            ("predecessor.supplementSha256", refresh.R4_SHA),
            ("version.package", "serde"),
            ("version.after", self.wrong),
            ("version.before", "0.1.3"),
            ("projects.echo.generatedSha256", self.packet["projects"]["hello"]["generatedSha256"]),
            ("projects.inventory.permissions", {"writable": ["specs/Contract.antt"]}),
            (f"projects.hello.{self.prefix}BaselineSha256", self.packet_sha),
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
            refresh.measure_version(ARGS.repo.absolute(), self.schema, self.current[1], self.current[1])
        for name in CARGO:
            before = self.new["controller"][name]
            for unexpected in (
                before.replace(self.after, self.before),
                before.replace(b'name = "proven"', b'name = "other"'),
                before + b"\n",
            ):
                candidate = copy.deepcopy(self.new)
                candidate["controller"][name] = unexpected
                with self.subTest(path=name), self.assertRaises(ValueError):
                    refresh.before_version(candidate, self.schema)
                changed = copy.deepcopy(self.packet)
                changed["controller"][name]["after"] = digest(unexpected)
                with self.assertRaises(ValueError):
                    refresh.audit(self.base, self.pin, changed, candidate, self.reference, "unauthorized")
        for section, path in (
            ("application", "specs/Contract.antt"),
            ("controller", "tools/proven/src/generation/typed.rs"),
            ("controller", SERVER),
            ("controller", "runtime/src/json/reader.rt"),
            ("controller", "framework/GENERALITY.md"),
            ("controller", "toolchain/cli/inputs/reviews/inventory.json"),
            ("generated", "app/src/main.rt"),
            ("generated", "app/specs/Lib.antt"),
            ("generated", "sources.json"),
        ):
            candidate = copy.deepcopy(self.new)
            candidate[section][path] += b"\n"
            with self.subTest(path=path), self.assertRaises(ValueError):
                refresh.version_audit(
                    self.base, self.pin, self.packet, candidate, self.reference, "changed"
                )
        with tempfile.TemporaryDirectory() as work:
            root = Path(work) / "exports"
            shutil.copytree(self.current[1], root)
            for suffix, error in (
                ("B", "baseline generation changed or is incomplete"),
                ("A", "different measured version input " + self.reference + " inventory"),
            ):
                path = root / ("inventory-" + suffix) / "sources.json"
                path.write_bytes(path.read_bytes() + b"\n")
                with self.subTest(altered=suffix), self.assertRaisesRegex(ValueError, error):
                    refresh.measure_version(ARGS.repo.absolute(), self.schema, self.signed[1], root)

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
    for arg in ("signed-r6", "signed-r6-exports", "r7", "r7-exports"):
        parser.add_argument("--" + arg, type=Path)
    for arg in ("signed-r7", "signed-r7-exports", "r8", "r8-exports"):
        parser.add_argument("--" + arg, type=Path)
    parser.add_argument("--schema-exports", nargs=2, type=Path, metavar=("SIGNED_R6", "R7"))
    ARGS, rest = parser.parse_known_args()
    extra = ARGS.signed_r6, ARGS.signed_r6_exports, ARGS.r7, ARGS.r7_exports
    if any(extra) or ARGS.schema_exports:
        if not all(extra):
            parser.error("R7 requires both source trees and both pairs of exports")

        class Release016(Release):
            schema = 4
            prefix, name = "r6", "r7"
            before, after, wrong = b"0.1.5", b"0.1.6", "0.1.7"
            release = "64916fd78fb5caae1594e6f947affdd383a748bf"
            reference = "a0003a2fb9fa51505f46f2523757892b71bb002f"
            previous_sha = PIN
            packet_sha = "87c0cc692a40b738d6a5607e73ee3042b75d913e753c0e7276e44aca244ba0da"
            history = ((prefix, release, reference, packet_sha), *Release.history)
            differences = CARGO | R7_FILES

            def test_each_non_package_edit_is_exact_and_reversible(self):
                old = view("inventory", *self.signed)
                for path in R7_FILES:
                    before, after = old["controller"][path], self.new["controller"][path]
                    self.assertEqual(
                        self.packet["controller"][path],
                        {"before": digest(before), "after": digest(after)},
                    )
                    self.assertEqual(refresh.inverse(before, after), refresh.R7_FILES[path]["restore"])
                    for raw in (before, after + b"\n"):
                        altered = copy.deepcopy(self.new)
                        altered["controller"][path] = raw
                        with self.subTest(path=path), self.assertRaises(ValueError):
                            refresh.before_version(altered, self.schema)
                        forged = copy.deepcopy(self.packet)
                        forged["controller"][path]["after"] = digest(raw)
                        with self.subTest(path=path), self.assertRaises(ValueError):
                            refresh.audit(self.base, self.pin, forged, altered, self.reference, "altered")

            def test_schema_witness_and_small_exports(self):
                change = self.packet["schemaEmbedding"]
                self.assertEqual(change["includeThroughBytes"], 8192)
                self.assertEqual(change["maxChunkBytes"], 4096)
                self.assertEqual(change["fixtureChunkBytes"], [4096, 4096, 2014])
                self.assertEqual(sum(change["fixtureChunkBytes"]), change["schemaBytes"])
                for project, size in (("inventory", 7240), ("hello", 2508), ("echo", 4734)):
                    tree = view(project, *self.current)["generated"]
                    self.assertEqual(len(tree["openapi.json"]), size)
                    self.assertEqual(tree["openapi.json"], tree["app/src/openapi.json"])
                    self.assertEqual(tree["app/src/main.rt"].count(b'include_str!("openapi.json")'), 1)
                for field in (None, "records", "includeThroughBytes", "maxChunkBytes", "schemaSha256"):
                    altered = copy.deepcopy(self.packet)
                    if field is None:
                        del altered["schemaEmbedding"]
                    else:
                        del altered["schemaEmbedding"][field]
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        refresh.target(self.base, self.pin, altered)

            @unittest.skipUnless(ARGS.schema_exports, "supply both member-name fixture exports")
            def test_same_large_document_and_proofs_with_both_generators(self):
                roots = [p.absolute() for p in ARGS.schema_exports]
                disjoint(*roots, self.signed[1].absolute(), self.current[1].absolute())
                old, new = [snapshot(root / "membernames-A") for root in roots]
                for root, tree, pin in zip(roots, (old, new), (
                    "ed18dd8ca6ecab588fdcf72ee25cc44bde1cdf10c506222efaf7f6ff2e9e8a37",
                    "ff529f97fcba2a1f19685552c735b35c3eb6d7c5480fb31a97f6464736fb8110",
                ), strict=True):
                    self.assertEqual(tree, snapshot(root / "membernames-B"))
                    self.assertEqual(stamp(hashes(tree)), pin)
                change = self.packet["schemaEmbedding"]
                document = old["openapi.json"]
                self.assertEqual(document, old["app/src/openapi.json"])
                self.assertEqual(digest(document), change["schemaSha256"])
                self.assertEqual(len(document), change["schemaBytes"])
                # This fixture is ASCII. Rust's separate boundary tests cover multibyte scalars.
                chunks = [document[i:i + 4096].decode("ascii") for i in range(0, len(document), 4096)]
                self.assertEqual(list(map(len, chunks)), change["fixtureChunkBytes"])
                prior = b'pub fn openapi() -> String { include_str!("openapi.json").to_string() }'
                emitted = (
                    "pub fn openapi() -> String {\n    let mut document = String::new();\n"
                    + "".join(f"    document.push_str({json.dumps(chunk)});\n" for chunk in chunks)
                    + "    document\n}"
                ).encode()
                main = "app/src/main.rt"
                self.assertEqual(old[main].count(prior), 1)
                self.assertEqual(old | {main: old[main].replace(prior, emitted)}, new)

            def test_member_name_difference_is_visible_and_required(self):
                change = self.packet["memberNames"]
                self.assertEqual(change["operation"], "POST /keys/257")
                body = b'{"' + b"k" * 257 + b'":true}'
                escaped = body.replace(b"k", br"\u006b", 1)
                self.assertEqual(
                    change["encodings"],
                    {"literalBytes": len(body), "firstLetterEscapedBytes": len(escaped)},
                )
                expected = {"k" * 257: True}
                self.assertEqual({change["name"]: change["value"]}, expected)
                self.assertEqual(
                    change["oldOutcome"],
                    {"status": 422, "body": {"error": "invalid_input"}, "entered": False},
                )
                self.assertEqual(change["newOutcome"], {"status": 200, "body": expected, "entered": True})
                self.assertEqual(
                    change["limits"], {"encodedBodyBytes": 1024, "stringValueBytes": 256, "enumLabelBytes": 256}
                )
                for field in ("records", "oldOutcome", "newOutcome", "limits"):
                    altered = copy.deepcopy(self.packet)
                    altered["memberNames"][field] = {}
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        refresh.target(self.base, self.pin, altered)
                missing = copy.deepcopy(self.packet)
                del missing["memberNames"]
                with self.assertRaises(ValueError):
                    refresh.target(self.base, self.pin, missing)

    latest = ARGS.signed_r7, ARGS.signed_r7_exports, ARGS.r8, ARGS.r8_exports
    if any(latest):
        if not (all(latest) and all(extra) and ARGS.schema_exports):
            parser.error("R8 requires the complete R7 inputs and both new pairs")

        class Release017(Release):
            schema = 5
            prefix, name = "r7", "r8"
            before, after, wrong = b"0.1.6", b"0.1.7", "0.1.8"
            release = "7401ad6ebaa7fc51324fbec66a004ba59309ebcb"
            reference = "37178295e2f00fc31d5c58f8a463b0dc26ef6a9a"
            previous_sha = Release016.packet_sha
            packet_sha = "774cd66cf941190e76a0e7e3b85b24c079a0431f032dfe030dd5f22a80538c16"
            history = ((prefix, release, reference, packet_sha), *Release016.history)

            def test_member_and_embedding_decisions_belong_to_original_step(self):
                old = pinned(self.previous_path, self.previous_sha)
                for field in ("memberNames", "schemaEmbedding"):
                    self.assertNotIn(field, self.packet)
                    for replacement in (old[field], {}):
                        with self.subTest(field=field), self.assertRaises(ValueError):
                            refresh.target(self.base, self.pin, self.packet | {field: replacement})

    unittest.main(argv=[sys.argv[0], *rest])
