"""Offline control checks. No SDK program, downloaded asset or guest is launched."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import pilot as p


class Scope(unittest.TestCase):
    def test_only_one_trial_and_positive_counter(self):
        for suite in (*p.SUITES, "all"):
            self.assertEqual(
                p.selection(f"{suite} 1\n".encode()), {"suite": suite, "number": 1}
            )
        for raw in (
            b"checks 0\n",
            b"* 1\n",
            b"all 00\n",
            b"all 3",
            b"checks 3\ndev 2\n",
        ):
            with self.assertRaises(ValueError):
                p.selection(raw)

    def test_signed_base_and_different_cargo_inputs(self):
        sdk = p.ticket.descriptor(p.DESCRIPTOR.read_bytes(), p.DESCRIPTOR_PIN)
        self.assertTrue(sdk["signed"])
        self.assertEqual(sdk["identity"]["revision"], p.R8)
        self.assertEqual(sdk["fixtureSha256"], p.sha(p.FIXTURE))
        self.assertEqual(
            sdk["release"]["authority"]["workflowSha256"],
            p.sha(p.REPO / p.ticket.SIGNER),
        )
        manifest = (p.build.CRATE / "Cargo.toml").read_bytes()
        cargo = (p.build.CRATE / "Cargo.lock").read_bytes()
        inputs = p.dependencies(manifest, cargo)
        self.assertEqual(inputs["version"], p.VERSION)
        for invalid in (
            cargo.replace(p.VERSION.encode(), b"0.1.7"),
            cargo + b'\n[[package]]\nname="other"',
        ):
            with self.assertRaises(ValueError):
                p.dependencies(manifest, invalid)

    def test_derivation_is_exact_and_remains_unsigned(self):
        compiler = "b" * 64
        fresh = "c" * 64
        base = {
            "origin": {
                "version": "0.1.7",
                "sourceRevision": p.R8,
                "cargoLockSha256": p.OLD_CARGO,
                "compilerSha256": compiler,
            },
            "entries": {
                "bin": {"kind": "directory"},
                p.CARGO: {"kind": "file", "sha256": p.OLD_CARGO, "executable": False},
            },
        }
        raw = p.rust_bytes(base)
        sdk = {"sdkLockSha256": p.digest(raw), "compilerSha256": compiler}
        expected = raw.replace(b"0.1.7", p.VERSION.encode()).replace(
            p.OLD_CARGO.encode(), fresh.encode()
        )
        self.assertEqual(p.derive(raw, sdk, fresh), expected)
        self.assertEqual(
            p.EXCLUSION,
            {"scope": "engineering-only", "signed": False, "releaseCredit": False},
        )
        for candidate, recorded, cargo in (
            (raw, {**sdk, "sdkLockSha256": "0" * 64}, fresh),
            (raw, {**sdk, "compilerSha256": "1" * 64}, fresh),
            (raw, sdk, p.OLD_CARGO),
            (raw, sdk, "invalid"),
            (raw[:-1], {**sdk, "sdkLockSha256": p.digest(raw[:-1])}, fresh),
        ):
            with self.assertRaises(ValueError):
                p.derive(candidate, recorded, cargo)


class Copies(unittest.TestCase):
    def setUp(self):
        data = tempfile.TemporaryDirectory()
        self.addCleanup(data.cleanup)
        self.root = Path(data.name)
        self.original = self.root / "signed"
        self.view = self.root / "unsigned"
        self.replacements = {}
        for name in (p.LOCK, p.CLI, p.CARGO):
            old = self.original / name
            old.parent.mkdir(parents=True, exist_ok=True)
            old.write_bytes(name.encode())
            old.chmod(0o555 if name == p.CLI else 0o444)
            new = self.root / old.name
            new.write_bytes(b"replacement " + name.encode())
            self.replacements[name] = (new, p.sha(old), p.sha(new))
        (self.original / "untouched").write_bytes(b"preserve")

    def test_three_separate_files_and_signed_preimages(self):
        signed = p.tree(self.original)
        delta = p.overlay(self.original, self.view, self.replacements)
        self.assertEqual(signed, p.tree(self.original))
        self.assertEqual(set(delta), {p.LOCK, p.CARGO, p.CLI})
        self.assertEqual(
            p.tree(self.view),
            {**signed, **{k: row["after"] for k, row in delta.items()}},
        )
        for name in signed:
            path = self.view / name
            self.assertFalse(path.samefile(self.original / name))
            self.assertEqual(path.stat().st_mode, (self.original / name).stat().st_mode)

    def test_no_extra_substitutions_or_overlap(self):
        with self.assertRaises(ValueError):
            p.overlay(self.original, self.original / "inside", self.replacements)
        with self.assertRaises(ValueError):
            p.overlay(self.original, self.view, {**self.replacements, "other": ()})

    def test_reject_stale_replacement(self):
        self.replacements[p.CLI][0].write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            p.overlay(self.original, self.view, self.replacements)

    def test_reject_indirect_preimage(self):
        path = self.original / p.CLI
        path.unlink()
        path.symlink_to("../untouched")
        with self.assertRaises(ValueError):
            p.overlay(self.original, self.view, self.replacements)

    def test_seal_filters_evidence_and_keeps_real_layouts(self):
        out = self.root / "out"
        paths = (
            "build/evidence/runner.txt",
            "developer-pilot/evidence/result/failure.log",
            "developer-pilot/evidence/controls/plan.json",
            "developer-pilot/original/evidence/sdk.lock.json",
            "developer-pilot/state/guest/my-api/out/p-01/state.json",
            "developer-pilot/state/controller/development/id/seal.json",
            "developer-pilot/state/checks/guest/cache/proven/key/development/data/unit/state/theorem.cache",
        )
        excluded = (
            "build/home/.cargo/registry",
            "developer-pilot/original/download/assets/sdk.tar.zst",
            "developer-pilot/unsigned/bin/proven",
            "developer-pilot/state/controller/settings",
            "developer-pilot/state/guest/cache/proven/key/jobs/transient",
        )
        for name in (*paths, *excluded):
            file = out / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(name.encode())
        (out / "developer-pilot/state/controller/development/id/other").symlink_to(
            out / excluded[0]
        )
        subprocess.run(
            ["bash", HERE / "pilot-seal.sh"],
            cwd=self.root,
            check=True,
            stdout=subprocess.PIPE,
        )
        for name, members in (("pilot", paths), ("pilot-quick", paths[:2])):
            archive = out / (name + ".tar.zst")
            listing = subprocess.check_output(
                ["tar", "--zstd", "-tf", archive], text=True
            )
            self.assertCountEqual(
                listing.splitlines(), [*members, "pilot-scope.txt", name + ".sha256"]
            )
            subprocess.run(
                ["sha256sum", "--strict", "--quiet", "-c", name + ".sha256"],
                cwd=out,
                check=True,
            )


if __name__ == "__main__":
    unittest.main()
