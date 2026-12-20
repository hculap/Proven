"""Offline data controls for assembly. No execution of candidate binaries."""

import argparse
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from release import assemble
from toolchain.distribution import build, payload


class Offline(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.revision = "a" * 40

    def write(self, name, data):
        file = self.root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(data if isinstance(data, str) else json.dumps(data))
        return file

    def test_preflight_has_no_release_sequence(self):
        options = argparse.Namespace(
            preflight=True, run_id=57, attempt=1, sequence=None, source_ref="refs/heads/candidate"
        )
        identity = assemble.identity(options, "0.1.0")
        self.assertEqual(identity, "proven-0.1.0+build.57-x86_64-linux-v3")
        options.sequence = 2
        with self.assertRaisesRegex(ValueError, "identity"):
            assemble.identity(options, "0.1.0")
        options.preflight = False
        with self.assertRaisesRegex(ValueError, "wrong release tag"):
            assemble.identity(options, "0.1.0")
        options.source_ref = "refs/tags/sdk-v0.1.0-r2"
        self.assertEqual(assemble.identity(options, "0.1.0"), "proven-0.1.0-r2-x86_64-linux-v3")
        for value in (0, -1, True, 2**53):
            options.sequence = value
            with self.assertRaisesRegex(ValueError, "identity"):
                assemble.identity(options, "0.1.0")

    def test_mixed_runner_evidence(self):
        self.write("evidence/runner.txt", f"{self.revision}\n148\n2\nlinux\nv1\n")
        self.write("evidence/run-id", "gh-148-2\n")
        self.write("evidence/ref", "refs/heads/reviewed\n")
        self.write("evidence/proven.sha256", "source fixture")
        image = self.write("evidence/guest-image.jsonl", "image fixture")
        self.write("evidence/guest-image.sha256", payload.sha(image) + "  evidence/guest-image.jsonl\n")
        self.assertEqual(payload.runner(self.root)["revision"], self.revision)
        self.write("evidence/run-id", "gh-148-1\n")
        with self.assertRaisesRegex(ValueError, "identity"):
            payload.runner(self.root)
        self.write("evidence/run-id", "gh-148-2\n")
        image.write_text("changed image")
        with self.assertRaisesRegex(ValueError, "image"):
            payload.runner(self.root)

    def test_registry_and_starter_inputs(self):
        starter = "examples/hello"
        shutil.copytree(REPO / starter, self.root / starter)
        registry = {
            "revision": self.revision,
            "starter": starter,
            "policies": ["reviews/hello.json"],
            "image": "fixture",
        }
        self.write("projects.json", registry)
        review = {"baseline": starter, "publication": "local", "b15": False}
        for key in ("claims", "mutations", "tests", "reference"):
            review[key] = "reviews/" + key
            self.write(review[key], "input")
        self.write(registry["policies"][0], review)

        def project():
            return payload.projects(self.root, payload.snapshot(self.root), self.revision)

        self.assertEqual(project(), starter)
        self.write("projects.json", {**registry, "revision": "b" * 40})
        with self.assertRaisesRegex(ValueError, "registry"):
            project()
        self.write("projects.json", registry)
        for key, bad in [("tests", "../outside"), ("claims", "missing"), ("b15", True)]:
            self.write("reviews/hello.json", {**review, key: bad})
            with self.assertRaises(ValueError):
                project()
        self.write("reviews/hello.json", review)
        extra = self.write("examples/inventory/api.toml", "private")
        with self.assertRaisesRegex(ValueError, "inadmissible"):
            project()
        extra.unlink()
        (self.root / "alias").symlink_to(self.root / starter)
        with self.assertRaisesRegex(ValueError, "indirect"):
            project()

    def test_collisions_and_unknown_fields(self):
        src = self.write("source", "content")
        dest = self.root / "copy"
        digest = payload.sha(src)
        payload.install(src, dest, digest)
        payload.install(src, dest, digest)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            payload.install(src, dest, digest, execute=True)
        with self.assertRaisesRegex(ValueError, "conflicting"):
            payload.install(src, dest, "a" * 64)
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            payload.read(self.write("authority", '{"revision":"one","revision":"two"}'))

    def test_reject_stale_cargo_artifact(self):
        path = self.write("inert", "inert input used for metadata rejection only")
        path.chmod(0o500)
        artifact = {
            "reason": "compiler-artifact",
            "target": {"name": "proven", "kind": ["bin"]},
            "executable": str(path),
            "fresh": False,
        }
        final = {"reason": "build-finished", "success": True}
        for records in (
            [{**artifact, "fresh": True}, final],
            [artifact, artifact, final],
            [{**artifact, "executable": "/other"}, final],
            [artifact],
            [artifact, {**final, "success": False}],
        ):
            log = self.write("events", "\n".join(map(json.dumps, records)))
            with self.assertRaises(ValueError):
                build.cargo_product(log, "bin", "proven", path)

    def test_full_assumptions(self):
        note = payload.assumptions(REPO, {"revision": self.revision}).decode()
        self.assertIn(self.revision, note)
        for line in (REPO / "Proven-PRD.md").read_text().splitlines():
            if line.startswith("| A0"):
                self.assertIn(line, note)

    @unittest.skipUnless(os.environ.get("PROVEN_BUILD_EVIDENCE"), "requires retained upstream action log")
    def test_upstream_replay(self):
        root = Path(os.environ["PROVEN_BUILD_EVIDENCE"]).resolve()
        library = payload.read(REPO / "toolchain/library.lock.json")
        self.assertEqual(payload.controller_inputs(), library["provenInputs"])
        replay = payload.provenance(library, root / "upstream/spawns.json")
        replay["lockSha256"] = payload.sha(REPO / "toolchain/library.lock.json")
        self.assertEqual(replay, payload.read(root / "upstream/reuse.json"))

    @unittest.skipUnless(
        os.environ.get("PROVEN_CHECKER_EVIDENCE"), "requires protected checker ELF and binding"
    )
    def test_checker_binding(self):
        root = Path(os.environ["PROVEN_CHECKER_EVIDENCE"]).resolve()
        lock = payload.read(REPO / "toolchain/cycle/acceptance.lock.json")
        compiler = payload.read(REPO / "toolchain/compiler.lock.json")["compilerSha256"]
        self.assertEqual(payload.checker(root, lock, compiler)["program"], lock["programSha256"])
        for name in ("binding.json", "program"):
            shutil.copyfile(root / name, self.root / name)
        with (self.root / "program").open("ab") as file:
            file.write(b"\n")
        with self.assertRaisesRegex(ValueError, "changed acceptance checker"):
            payload.checker(self.root, lock, compiler)


if __name__ == "__main__":
    unittest.main()
