"""Reproduce the 0.1.8 SI03 transition on independently exported trees."""

import argparse
import ast
import copy
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import refresh
from authority import (
    HERE,
    digest,
    disjoint,
    hashes,
    pinned,
    read_controller,
    snapshot,
    stamp,
)

RELEASE = "7dde37421827058d57ae24aa291c838d573a4dab"
OLD = "37178295e2f00fc31d5c58f8a463b0dc26ef6a9a"
NEW = "3569861804e7c3dd5fc952a5991e88e100946491"
PARENT = "774cd66cf941190e76a0e7e3b85b24c079a0431f032dfe030dd5f22a80538c16"
PIN = "b5eedd7027fb2caaca1768c1c74e915bd47cfe70f53e76ad1c2a61c37312cd98"
PACKET = HERE / "baselines/supplement-r9.json"
LOCK = "tools/proven/Cargo.lock"
MANIFEST = "tools/proven/Cargo.toml"
EXTRA = {
    "errno": ("0.3.15", ["libc", "windows-sys"]),
    "signal-hook": ("0.3.18", ["libc", "signal-hook-registry"]),
    "signal-hook-registry": ("1.4.9", ["errno", "libc"]),
    "windows-link": ("0.2.1", []),
    "windows-sys": ("0.61.2", ["windows-link"]),
}


def load(root, exports, project):
    a = snapshot(exports / f"{project}-A")
    if a != snapshot(exports / f"{project}-B"):
        raise ValueError("nondeterministic exports")
    return {
        "application": snapshot(root / "examples" / project),
        "controller": read_controller(root, project),
        "generated": a,
    }


def packages(raw):
    return tomllib.loads(raw.decode())["package"]


class DeveloperRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        disjoint(
            ARGS.r8,
            ARGS.signed_r8,
            ARGS.r9,
            ARGS.r8_exports,
            ARGS.signed_r8_exports,
            ARGS.r9_exports,
        )
        cls.packet = pinned(PACKET, PIN)
        cls.parent = pinned(HERE / "baselines/supplement-r8.json", PARENT)
        cls.new = load(ARGS.r9, ARGS.r9_exports, "inventory")

    def test_ci_selects_the_precise_generation_reference(self):
        source = (HERE.parent / "ci/probe.py").read_text()
        names = {"SI_PIN", "SI_FRAMEWORK", "SI_REVISION"}
        values = [
            (node.targets[0].id, ast.literal_eval(node.value))
            for node in ast.parse(source).body
            if isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in names
        ]
        self.assertCountEqual(
            values,
            [
                ("SI_PIN", refresh.PINS["inventory"]),
                ("SI_FRAMEWORK", PIN),
                ("SI_REVISION", NEW),
            ],
        )
        self.assertIn('baseline.with_name("supplement-r9.json")', source)

    def test_exact_package_transition(self):
        for project, pin in refresh.PINS.items():
            with self.subTest(project=project):
                old = load(ARGS.signed_r8, ARGS.signed_r8_exports, project)
                self.assertEqual(old, load(ARGS.r8, ARGS.r8_exports, project))
                new = load(ARGS.r9, ARGS.r9_exports, project)
                self.assertEqual(refresh.before_version(new, 6), old)
                for section in ("application", "generated"):
                    self.assertEqual(old[section], new[section])
                a, b = old["controller"], new["controller"]
                self.assertEqual(a.keys(), b.keys())
                self.assertEqual(
                    {name for name in a if a[name] != b[name]}, {MANIFEST, LOCK}
                )
                for key in (MANIFEST, LOCK):
                    self.assertEqual(
                        refresh.inverse(a[key], b[key]), refresh.R9_RESTORE[key]
                    )
                base = refresh.baseline(project)
                prior = refresh.target(base, pin, self.parent) | {"revision": RELEASE}
                active, selected = refresh.select(base, pin, PACKET, PIN)
                self.assertEqual(selected, stamp(active))
                self.assertEqual(active["revision"], NEW)
                self.assertEqual(prior["permissions"], active["permissions"])
                self.assertEqual(active["permissions"], base["permissions"])
                for section in new:
                    self.assertEqual(prior[section], hashes(old[section]))
                    self.assertEqual(active[section], hashes(new[section]))
                self.assertEqual(
                    self.packet["projects"][project]["r8BaselineSha256"], stamp(prior)
                )
                inputs = (base, pin, self.packet, new, NEW, project)
                direct, current = refresh.version_audit(*inputs)
                original, composed = refresh.audit(*inputs)
                self.assertEqual(direct["decision"], "REJECTED")
                self.assertEqual(original["decision"], "REJECTED")
                self.assertEqual(current, composed)
                self.assertEqual(current["decision"], "UNCHANGED")
                self.assertEqual(direct["intent"], original["intent"])
                self.assertEqual(
                    direct["comparison"]["binding"]["old"],
                    direct["comparison"]["binding"]["new"],
                )
                self.assertEqual(
                    {p["path"] for p in direct["comparison"]["protected"]},
                    {MANIFEST, LOCK},
                )
                self.assertEqual(
                    {p["path"] for p in original["comparison"]["protected"]},
                    {
                        MANIFEST,
                        LOCK,
                        "runtime/src/json/reader.rt",
                        "framework/GENERALITY.md",
                        "tools/proven/src/generation/server.rs",
                        "tools/proven/src/generation/typed.rs",
                        "tools/proven/src/generation/generality/capture.rs",
                        "app/src/main.rt",
                        "sources.json",
                    },
                )

    def test_signal_dependency_only(self):
        a = load(ARGS.signed_r8, ARGS.signed_r8_exports, "inventory")["controller"]
        b = self.new["controller"]
        previous = tomllib.loads(a[MANIFEST].decode())
        self.assertEqual(previous["package"]["version"], "0.1.7")
        previous["package"]["version"] = "0.1.8"
        previous["dependencies"]["signal-hook"] = {
            "version": "=0.3.18",
            "default-features": False,
        }
        self.assertEqual(previous, tomllib.loads(b[MANIFEST].decode()))
        old, new = packages(a[LOCK]), packages(b[LOCK])
        self.assertEqual(
            {p["name"] for p in new} - {p["name"] for p in old}, EXTRA.keys()
        )
        additions = [p for p in new if p["name"] in EXTRA]
        self.assertCountEqual([p["name"] for p in additions], EXTRA.keys())
        added = {p["name"]: p for p in additions}
        for key, (version, dependencies) in EXTRA.items():
            self.assertEqual(added[key]["version"], version)
            self.assertEqual(added[key].get("dependencies", []), dependencies)
            self.assertEqual(
                added[key]["source"],
                "registry+https://github.com/rust-lang/crates.io-index",
            )
            self.assertRegex(added[key]["checksum"], "^[a-f0-9]{64}$")
        (local,) = [p for p in old if p["name"] == "proven"]
        self.assertEqual(local["version"], "0.1.7")
        local["version"] = "0.1.8"
        local["dependencies"] = sorted(local["dependencies"] + ["signal-hook"])
        # Preserve the old ordered records including both versions of winnow.
        self.assertEqual(old, [p for p in new if p["name"] not in EXTRA])

    def test_rejects_rewritten_authority_or_other_edits(self):
        base = refresh.baseline("inventory")
        pin = refresh.PINS["inventory"]
        self.assertEqual(
            self.packet["predecessor"],
            {
                "sourceRevision": RELEASE,
                "referenceRevision": OLD,
                "supplementSha256": PARENT,
            },
        )
        for key, value in (
            ("schemaVersion", 6.0),
            ("schemaVersion", 5),
            ("referenceRevision", OLD),
            ("memberNames", {}),
            ("schemaEmbedding", {}),
            ("predecessor", self.parent["predecessor"]),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                refresh.target(base, pin, self.packet | {key: value})
        for section, key in (
            ("controller", LOCK),
            ("controller", MANIFEST),
            ("controller", "tools/proven/src/generation/server.rs"),
            ("application", "specs/Contract.antt"),
            ("generated", "app/src/main.rt"),
        ):
            altered = copy.deepcopy(self.new)
            altered[section][key] += b"\n"
            forged = copy.deepcopy(self.packet)
            if key in (LOCK, MANIFEST):
                forged[section][key]["after"] = digest(altered[section][key])
                with self.assertRaises(ValueError):
                    refresh.before_version(altered, 6)
            with self.subTest(path=key), self.assertRaises(ValueError):
                refresh.audit(base, pin, forged, altered, NEW, "drift")

    def test_untrusted_or_overlapping_inputs(self):
        with self.assertRaisesRegex(ValueError, "overlaps"):
            refresh.measure_version(ARGS.repo, 6, ARGS.r9_exports, ARGS.r9_exports)
        with tempfile.TemporaryDirectory() as work:
            for name in ("R4_PATH", "R5_PATH", "R6_PATH", "R7_PATH", "R8_PATH"):
                damaged = Path(work) / name
                damaged.write_bytes(getattr(refresh, name).read_bytes() + b"\n")
                with (
                    patch.object(refresh, name, damaged),
                    self.assertRaises(ValueError),
                ):
                    refresh.select(
                        refresh.baseline("inventory"),
                        refresh.PINS["inventory"],
                        PACKET,
                        PIN,
                    )

    def test_full_export_pair(self):
        self.assertEqual(
            refresh.measure_version(
                ARGS.repo, 6, ARGS.signed_r8_exports, ARGS.r9_exports
            ),
            self.packet,
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for argument in (
        "repo",
        "r8",
        "r8-exports",
        "signed-r8",
        "signed-r8-exports",
        "r9",
        "r9-exports",
    ):
        parser.add_argument(
            "--" + argument, type=lambda s: Path(s).absolute(), required=True
        )
    ARGS, rest = parser.parse_known_args()
    unittest.main(argv=[sys.argv[0], *rest])
