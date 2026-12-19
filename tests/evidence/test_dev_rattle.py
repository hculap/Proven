"""Parser exercises with synthetic command lines and inert files. No compiler runs."""

import contextlib
import importlib.util
import io
import json
import shlex
import tarfile
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
LIBRARIES = ("core", "os", "access", "global", "alloc", "heap", "std")


class TestDevRattle(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        module = importlib.util.spec_from_file_location(
            "dev_rattle", ROOT / "toolchain/dev-rattle.py"
        )
        self.dev = importlib.util.module_from_spec(module)
        module.loader.exec_module(self.dev)
        self.dev.WORK = self.work
        self.dev.COMPILER = self.work / "private/rattle"
        self.dev.COMPILER.parent.mkdir()
        self.dev.sandbox = lambda *a, **kw: self.fail("unexpected sandbox launch")
        self.runfiles = self.work / "runfiles"
        self.script = self.runfiles / "_main/program.dev"
        self.script.parent.mkdir(parents=True)
        self.archive = self.work / "fixture.tar.gz"
        self.options = []

        def dependency(flag, path, name=""):
            self.options.extend([flag, name + "../" + path])
            target = self.runfiles / path
            if flag in ("--checked-logic", "--logic"):
                target /= "parser-fixture"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(b"synthetic parser fixture")
            if flag == "--contracts":
                Path(str(target) + ".below").touch()

        dependency("--logic-hashes", "rattle+/bazel/logic.hashes")
        dependency("--checked-logic", "rattle+/bazel/checked_logic")
        dependency("--logic", "rattle+/antt/lib/src", "std=")
        dependency("--logic", "rattle++call_table+call_table/src", "RattleCallTable=")
        for name in ("core", "std"):
            dependency("--interface", f"rattle+/library/{name}/{name}.rti")
        for flag, extension in (
            ("--contracts", ".contracts"),
            ("--records", ".contracts.records"),
        ):
            for name in LIBRARIES:
                dependency(flag, f"rattle+/library/{name}/{name}{extension}")
        self.launcher(self.options)

    def launcher(self, options):
        self.script.write_text(
            "# parser exercise only\n"
            './../rattle+/rattle theorem --threads "$(nproc)" "$@" --untracked '
            "--output \"$state/theorem\" '--trial' '--crate-name' 'program' "
            + shlex.join(options)
            + " 'src/main.rt'\n"
        )

    def pack(self, extra=None, kind=tarfile.REGTYPE):
        with tarfile.open(self.archive, "w:gz") as archive:
            if extra is None:
                archive.add(self.runfiles, arcname=".")
            else:
                item = tarfile.TarInfo(extra)
                item.type = kind
                archive.addfile(item)
        return self.dev.digest(self.archive)

    def test_parser_exercise_and_recheck(self):
        sha = self.pack()
        with contextlib.redirect_stdout(io.StringIO()):
            self.dev.import_bundle(self.archive, sha)
        base = self.dev.COMPILER.parent
        self.assertEqual(
            json.loads((base / "runfiles.json").read_text())["archive"], sha
        )
        options = self.dev.dev_args(base / sha)
        self.assertIn(
            "RattleCallTable=/deps/rattle++call_table+call_table/src", options
        )
        self.assertEqual(options.count("--records"), len(LIBRARIES))
        (base / sha / "rattle+/library/core/core.rti").write_bytes(b"substitution")
        with self.assertRaisesRegex(ValueError, "modified trial dependency"):
            self.dev.check(
                SimpleNamespace(
                    command="trial",
                    crate=self.work,
                    name="sample",
                    tests=False,
                )
            )

    def test_reject_substitutions(self):
        self.pack()
        with self.assertRaisesRegex(ValueError, "wrong development bundle hash"):
            self.dev.import_bundle(self.archive, "0" * 64)
        self.dev.COMPILER.write_bytes(b"incorrect compiler fixture")
        with self.assertRaisesRegex(ValueError, "wrong compiler hash"):
            self.dev.compiler()

    def test_reject_unexpected_trial_arguments(self):
        for extra in (
            ["--axiom", "bad"],
            ["--unproved-module", "bad"],
            ["--only", "other"],
            ["--logic", "Alias=../rattle+/../_main"],
            ["--logic", "Alias=/outside"],
            self.options[-2:],
        ):
            with self.subTest(extra=extra):
                self.launcher(self.options + extra)
                with self.assertRaises(ValueError):
                    self.dev.dev_args(self.runfiles)

    def test_incomplete_trial_dependencies(self):
        self.launcher(self.options[:-2])
        with self.assertRaisesRegex(ValueError, "incomplete --records"):
            self.dev.dev_args(self.runfiles)
        self.launcher(self.options)
        (self.runfiles / "rattle+/library/std/std.contracts.below").unlink()
        with self.assertRaisesRegex(ValueError, "missing .*contracts.below"):
            self.dev.dev_args(self.runfiles)

    def test_unsafe_archive_members(self):
        for path, kind in (
            ("../outside", tarfile.REGTYPE),
            ("/outside", tarfile.REGTYPE),
            ("rattle+/bad", tarfile.SYMTYPE),
            ("rattle+/bad", tarfile.LNKTYPE),
            ("rattle+/bad", tarfile.FIFOTYPE),
        ):
            with self.subTest(path=path, kind=kind):
                sha = self.pack(path, kind)
                with self.assertRaises(ValueError):
                    self.dev.import_bundle(self.archive, sha)

    def test_source_projection(self):
        crate = self.work / "sample"
        for path in (
            "src/main.rt",
            "proofs/Lib.antt",
            "proofs/Impls.antt",
            "proofs/Impls/A.antt",
            "lemmas/E.antt",
            "specs/Lib.antt",
        ):
            (crate / path).parent.mkdir(parents=True, exist_ok=True)
            (crate / path).touch()
        self.assertEqual(
            self.dev.application(crate, self.work / "stage", True),
            [
                "--spec",
                "Lib.antt=/crate/specs/Lib.antt",
                "--spec",
                "Lemmas/E.antt=/crate/lemmas/E.antt",
                "--spec",
                "../proofs/Impls/A.antt=/crate/proofs/Impls/A.antt",
                "--spec",
                "../proofs/Impls.antt=/crate/proofs/Impls.antt",
                "--antt",
                "Impls/A.antt=/crate/proofs/Impls/A.antt",
                "--antt",
                "Impls.antt=/crate/proofs/Impls.antt",
                "--antt",
                "Lib.antt=/crate/proofs/Lib.antt",
                "/crate/src/main.rt",
            ],
        )
        (crate / "src/link.rt").symlink_to("main.rt")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.dev.application(crate, self.work / "bad", True)


if __name__ == "__main__":
    unittest.main()
