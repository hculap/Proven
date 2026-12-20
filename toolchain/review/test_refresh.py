"""Cross-revision controls with two real exports per application and revision."""

from __future__ import annotations

import argparse
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
from authority import HERE, compact, digest, hashes, object_at, pinned, read_controller, snapshot, stamp
from changes import REQUIRED, control, semantic
from mapping import EXTRA, MAIN, TYPED
from refresh import PINS, REFERENCE, audit, baseline, recover, select, target

PACKET = HERE / "baselines/supplement-r4.json"
PIN = "27e659ef7ee211c9a0ab9f57485013cf2095e3a9d3f420d6f661913c0060af4b"


def view(project, current, sample):
    root, outputs = (ARGS.reference, ARGS.current) if current else (ARGS.historical, ARGS.previous)
    return {
        "application": snapshot(root / "examples" / project),
        "controller": read_controller(root, project),
        "generated": snapshot(outputs / (project + "-" + sample)),
    }


class Refresh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = baseline("inventory")
        cls.pin = PINS["inventory"]
        cls.packet = pinned(PACKET, PIN)
        cls.active = target(cls.base, cls.pin, cls.packet)
        cls.trusted = view("inventory", True, "A")
        cls.generated = cls.trusted["generated"]

    def compare(self, **edits):
        return semantic(self.active, self.trusted, self.trusted | edits)

    def test_exact_recovered_inputs(self):
        for project, pin in PINS.items():
            with self.subTest(project=project):
                historical = view(project, False, "A")
                current = view(project, True, "A")
                self.assertEqual(historical, view(project, False, "B"))
                self.assertEqual(current, view(project, True, "B"))
                base = baseline(project)
                self.assertEqual(historical, recover(base, self.packet, current))
                active, selected = select(base, pin, PACKET, PIN)
                self.assertEqual(stamp(active), selected)
                for section in current:
                    self.assertEqual(base[section], hashes(historical[section]))
                    self.assertEqual(active[section], hashes(current[section]))
                old, new = audit(base, pin, self.packet, current, REFERENCE, "repeat-" + project)
                self.assertEqual("REJECTED", old["decision"])
                self.assertEqual("UNCHANGED", new["decision"])
                self.assertEqual(old["intent"], new["intent"])
                self.assertIsNone(new["externalReviews"])
                self.assertIsNone(new["proofEvidence"])
                self.assertEqual(base["permissions"], active["permissions"])
                before, after = old["comparison"]["binding"].values()
                self.assertEqual(before["sourceMap"], after["sourceMap"][:-2])
                self.assertEqual(
                    EXTRA, {r["source"]["path"]: r["generated"]["path"] for r in after["sourceMap"][-2:]}
                )
                self.assertEqual(
                    {"inventory": 181, "hello": 2, "echo": 27}[project],
                    len(new["intent"]["boundary"]["examples"]),
                )

    def test_supplement_never_implicit(self):
        self.assertEqual((self.base, self.pin), select(self.base, self.pin, None, None))
        with self.assertRaisesRegex(ValueError, "external generated"):
            semantic(self.base, self.trusted, self.trusted)
        for path, digest_ in ((PACKET, None), (None, PIN), (PACKET, "0" * 64)):
            with self.subTest(digest=digest_), self.assertRaises(ValueError):
                select(self.base, self.pin, path, digest_)
        with self.assertRaises(ValueError):
            target(self.base, PINS["hello"], self.packet)

    def test_wrong_profile_or_rights(self):
        for edit in ("project", "reference", "rights", "inverse", "controller", "output", "digest"):
            e = copy.deepcopy(self.packet)
            if edit == "project":
                del e["projects"]["echo"]
            if edit == "reference":
                e["referenceRevision"] = self.base["revision"]
            if edit == "rights":
                e["projects"]["inventory"]["permissions"] = {"writable": ["specs/Contract.antt"]}
            if edit == "inverse":
                e["controller"][TYPED]["restore"][0][2] = "not the earlier generator"
            if edit == "controller":
                e["controller"][TYPED]["after"] = "a" * 64
            if edit == "output":
                e["projects"]["inventory"]["generated"]["app/specs/Lib.antt"] = "a" * 64
            if edit == "digest":
                e["projects"]["inventory"]["generated"][MAIN] = "0" * 64
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                audit(self.base, self.pin, e, self.trusted, REFERENCE, "tamper")

    def test_edited_projects_or_controller_do_not_become_a_reference(self):
        for section, path in (
            ("application", "specs/Contract.antt"),
            ("controller", TYPED),
            ("controller", "toolchain/cli/inputs/reviews/inventory.json"),
            ("generated", "app/src/witnesses.rt"),
            ("generated", "app/proofs/Lib.antt"),
        ):
            current = copy.deepcopy(self.trusted)
            current[section][path] += b"\n"
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "unexpected supplemental"):
                audit(self.base, self.pin, self.packet, current, REFERENCE, "edited")

    def test_omitted_mixed_forged_and_duplicated_maps(self):
        for i in (-1, -2):
            for case in (
                "drop",
                "both",
                "duplicate",
                "other",
                "span",
                "bool",
                "digest",
                "order",
                "unknown",
            ):
                locations = object_at(self.generated, "sources.json")
                rows = locations["assembly"]
                row = rows[i]
                if case == "drop":
                    del rows[i]
                if case == "both":
                    del rows[-2:]
                if case == "duplicate":
                    rows.append(row)
                if case == "other":
                    row["generated"]["path"] = MAIN
                if case == "span":
                    row["source"]["endLine"] -= 1
                if case == "bool":
                    row["generated"]["column"] = True
                if case == "digest":
                    row["sha256"] = "a" * 64
                if case == "order":
                    rows[-2:] = reversed(rows[-2:])
                if case == "unknown":
                    row["overridden"] = True
                with self.subTest(index=i, case=case):
                    gen = self.generated | {"sources.json": compact(locations) + b"\n"}
                    d = self.compare(generated=gen)
                    self.assertEqual("REJECTED", d["decision"])
                    self.assertTrue(d["unresolved"])
                    # Even a supplied matching new hash cannot replace checking the rows.
                    e = copy.deepcopy(self.packet)
                    e["projects"]["inventory"]["generated"]["sources.json"] = digest(gen["sources.json"])
                    with self.assertRaises(ValueError):
                        audit(self.base, self.pin, e, self.trusted | {"generated": gen}, REFERENCE, "map")

    def test_extra_code_fails_historical_reconstruction_even_with_recomputed_new_map(self):
        for addition in (b"\n", b"#[cfg(test)]\nfn unreviewed() {}\n"):
            changed = self.generated | {MAIN: self.generated[MAIN] + addition}
            e = copy.deepcopy(self.packet)
            e["projects"]["inventory"]["generated"][MAIN] = digest(changed[MAIN])
            with self.assertRaisesRegex(ValueError, "restored generated"):
                audit(self.base, self.pin, e, self.trusted | {"generated": changed}, REFERENCE, "code")

    def test_each_control_still_rejected(self):
        for name, (clause, property_id, term) in REQUIRED.items():
            d = self.compare(application=control(self.trusted["application"], name))
            self.assertEqual("REJECTED", d["decision"])
            witness = d["witness"]
            self.assertEqual(
                (clause, property_id, term),
                (witness["clause"], witness["propertyId"], witness["changedDefinition"]),
            )
            self.assertNotEqual(witness["oldOutcome"], witness["newOutcome"])
            self.assertTrue(d["protected"])

    def test_proof_row_is_independent_of_handler_line_numbers(self):
        src, dst = "proofs/Lib.antt", "app/proofs/Lib.antt"
        app = self.trusted["application"]
        changed = app | {src: app[src] + b"\n"}
        gen = self.generated | {dst: self.generated[dst].replace(app[src], changed[src])}
        self.assertEqual("REJECTED", self.compare(application=changed, generated=gen)["decision"])
        maps = object_at(gen, "sources.json")
        target_row = maps["assembly"][-1]
        target_row["source"]["endLine"] += 1
        target_row["generated"]["endLine"] += 1
        target_row["sha256"] = digest(changed[src])
        gen["sources.json"] = compact(maps) + b"\n"
        self.assertEqual(
            "REQUIRES_VERIFICATION", self.compare(application=changed, generated=gen)["decision"]
        )
        gen[MAIN] += b"\n"
        self.assertEqual("REJECTED", self.compare(application=changed, generated=gen)["decision"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("historical", "reference", "previous", "current"):
        parser.add_argument("--" + name, type=Path, required=True)
    ARGS, rest = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *rest])
