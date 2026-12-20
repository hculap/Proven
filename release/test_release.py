"""Offline unit controls only. All synthetic payloads are inert text.

No signing, GH API, credentials, executable SDK, or release acceptance.
"""

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import assemble
import compare
import sbom


class Offline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.scratch = self.work / "private"
        self.scratch.mkdir()
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(self.work), "LC_ALL": "C.UTF-8", "TZ": "UTC"}

    def shell(self, command, *args, refuse=False):
        result = subprocess.run(
            [
                "/bin/bash",
                "-p",
                "-c",
                'source "$1"; shift; scratch=$HOME/private; ' + command,
                "_",
                HERE / "install.sh",
                *args,
            ],
            cwd=self.work,
            env=self.env,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode == 0, not refuse, (result.returncode, result.stderr))
        return result

    def test_links(self):
        for target in ["../other", "x/../../outside", "/absolute", "a", "missing", "foo\nbar"]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                assemble.links({"a": {"kind": "link", "target": target}})
        with self.assertRaises(ValueError):
            assemble.links({"a": {"kind": "link", "target": "b"}, "a/file": {"kind": "directory"}})

    def test_registry_terms_are_file_specific(self):
        base = "https://bcr.bazel.build/modules/rules_cc/0.2.18/"
        registry = {"kind": "registry", "origin": base + "MODULE.bazel"}
        patch = {"kind": "patch", "origin": base + "patches/module_dot_bazel_version.patch"}
        terms = {sbom.BCR_TERMS: sbom.BCR_LICENSE}
        for row in (registry, patch):
            self.assertEqual(sbom.registry_terms(row, terms), [sbom.BCR_TERMS])
            for notices in ({}, {sbom.BCR_TERMS: "0" * 64}):
                with self.assertRaises(ValueError):
                    sbom.registry_terms(row, notices)
        for row in (
            {**registry, "kind": "archive"},
            {**registry, "origin": base + "other.json"},
            {**registry, "origin": registry["origin"].replace(".build/", ".build.invalid/")},
            {**patch, "kind": "registry"},
            {**patch, "origin": patch["origin"].replace("0.2.18", "..")},
        ):
            with self.assertRaises(ValueError):
                sbom.registry_terms(row, terms)

    def test_archive_path_controls(self):
        for i, rows in enumerate(
            [
                [("../outside", "f", "")],
                [("/absolute", "f", "")],
                [("same", "f", ""), ("same", "f", "")],
                [("link", "l", "../out")],
                [("a", "l", "b"), ("b", "l", "a")],
                [("a", "d", ""), ("b", "l", "a"), ("b/child", "f", "")],
                [("a", "f", ""), ("b", "h", "a")],
                [("a", "p", "")],
                [("a\nb", "f", "")],
            ]
        ):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                for name, kind, link in rows:
                    node = tarfile.TarInfo(name)
                    node.type = {
                        "l": tarfile.SYMTYPE,
                        "d": tarfile.DIRTYPE,
                        "f": tarfile.REGTYPE,
                        "p": tarfile.FIFOTYPE,
                        "h": tarfile.LNKTYPE,
                    }[kind]
                    node.mode = {"l": 0o777, "d": 0o755}.get(kind, 0o444)
                    node.linkname = link
                    archive.addfile(node)
            data = self.work / f"bad{i}.tar.zst"
            with data.open("xb") as file:
                subprocess.run(
                    ["zstd", "-q", "-c"], env=self.env, input=buffer.getvalue(), stdout=file, check=True
                )
            with self.subTest(rows=rows):
                self.shell('archive_layout "$1"', data, refuse=True)

    def tree(self):
        root = self.work / "inert"
        root.mkdir()
        for path in [
            assemble.CLI,
            "bin/proven-prepare",
            assemble.COMPILER,
            "bin/bazel",
            "share/runtime/main.rt",
            "share/templates/hello/data",
            "lib/unicode'⊕.fixture",
            "LICENSE",
        ]:
            file = root / path
            file.parent.mkdir(exist_ok=True, parents=True)
            file.write_bytes(b"Non-executable test bytes\n")
            if path in {assemble.CLI, assemble.COMPILER, "bin/bazel", "bin/proven-prepare"}:
                file.chmod(0o555)
        (root / "bin/sample").symlink_to("../lib/unicode'⊕.fixture")
        (root / "bin/alias").symlink_to("sample")
        entries = {}
        for file in root.rglob("*"):
            if file.is_symlink():
                entry = {"kind": "link", "target": os.readlink(file)}
            elif file.is_dir():
                entry = {"kind": "directory"}
            else:
                entry = {"kind": "file", "sha256": assemble.sha(file), "executable": os.access(file, os.X_OK)}
            entries[file.relative_to(root).as_posix()] = entry
        cli = entries.pop(assemble.CLI)
        origin = {
            "compilerSha256": entries[assemble.COMPILER]["sha256"],
            "bazelSha256": entries["bin/bazel"]["sha256"],
        }
        assemble.write(
            root / assemble.LOCK,
            {"format": 1, "target": assemble.TARGET, "origin": origin, "entries": entries},
        )
        lock_sha = assemble.sha(root / assemble.LOCK)
        entries[assemble.LOCK] = {"kind": "file", "sha256": lock_sha, "executable": False}
        entries[assemble.CLI] = cli
        assemble.write(
            self.work / "fixture.json",
            {
                "origin": origin,
                "compatibility": {"target": assemble.TARGET},
                "cliSha256": cli["sha256"],
                "sdkLockSha256": lock_sha,
                "runtime": "share/runtime",
                "starter": "share/templates/hello",
                "notices": {"LICENSE": entries["LICENSE"]["sha256"]},
                "locks": {},
            },
        )
        return root, entries

    def test_layout_and_every_installed_file(self):
        tree, entries = self.tree()
        assemble.links(entries)
        assemble.matching_paths(tree, entries)
        archive = self.work / "one.tar.zst"
        package = assemble.pack(tree, archive, entries)
        self.assertEqual(package["sha256"], assemble.pack(tree, self.work / "two.tar.zst", entries)["sha256"])
        listing = self.shell('archive_layout "$1"', archive).stdout
        self.assertEqual(hashlib.sha256(listing).hexdigest(), package["layoutSha256"])
        (self.scratch / "layout").write_bytes(listing)
        target = self.work / "extract"
        target.mkdir()
        self.shell(
            'tar --zstd -xf "$1" -C "$2" --keep-old-files --no-same-owner --same-permissions', archive, target
        )
        verify = 'manifest=$HOME/fixture.json; verify_tree "$1"'
        self.shell(verify, target)
        operator = target / "bin/proven-prepare"
        operator.chmod(0o444)
        self.assertIn(b"tree differ", self.shell(verify, target, refuse=True).stderr)
        operator.chmod(0o555)
        self.shell(verify, target)
        (target / "lib/unicode'⊕.fixture").chmod(0o644)
        (target / "lib/unicode'⊕.fixture").write_text("different bytes")
        (target / "lib/unicode'⊕.fixture").chmod(0o444)
        self.assertIn(b"file digest", self.shell(verify, target, refuse=True).stderr)
        (target / "bin/alias").unlink()
        (target / "bin/alias").symlink_to("/outside")
        self.assertIn(b"tree differ", self.shell(verify, target, refuse=True).stderr)
        (tree / "unexpected").write_text("uncatalogued")
        with self.assertRaises(ValueError):
            assemble.matching_paths(tree, entries)
        with self.assertRaises(ValueError):
            assemble.elf(tree / assemble.CLI)

    def candidate(self, version, sequence):
        folder = self.scratch / "candidate"
        folder.mkdir()
        (folder / "sdk").mkdir()
        (folder / "sdk/fixture").write_text(version)
        name = f"proven-{version}-r{sequence}-{assemble.TARGET}"
        assemble.write(
            folder / "manifest.json",
            {
                "package": name,
                "sequence": sequence,
                "compatibility": {"proven": version},
                "archive": {"sha256": hashlib.sha256(version.encode()).hexdigest()},
            },
        )
        return name

    def test_activation_rollback_and_symlinks(self):
        # Exercise only the filesystem switch. No signature bypass exists in
        # the installer entry point. Neither directory contains executable code.
        activate = 'name=$1; manifest=$scratch/candidate/manifest.json; activate "$2" "$HOME/prefix"'
        prefix = self.work / "prefix"
        first = self.candidate("1.2.0", 10)
        self.shell(activate, first, "install")
        for version, sequence in [("1.1.9", 11), ("1.2.1", 8), ("1.2.0", 12)]:
            name = self.candidate(version, sequence)
            self.shell(activate, name, "update", refuse=True)
            self.assertEqual((prefix / "current/fixture").read_text(), "1.2.0")
            shutil.rmtree(self.scratch / "candidate")
        new = self.candidate("1.10.0", 11)
        (prefix / "current").unlink()
        (prefix / "current").symlink_to("../foreign")
        self.shell(activate, new, "update", refuse=True)
        (prefix / "current").unlink()
        (prefix / "current").symlink_to(f"releases/{first}/sdk")
        escape = prefix / "current/unexpected"
        escape.symlink_to(self.work)
        self.assertIn(b"installed link", self.shell(activate, new, "update", refuse=True).stderr)
        escape.unlink()
        self.shell(activate, new, "update")
        self.assertEqual((prefix / "current/fixture").read_text(), "1.10.0")
        self.assertEqual((prefix / f"releases/{first}/sdk/fixture").read_text(), "1.2.0")
        # A stale pointer cannot silently downgrade the newest retained version.
        (prefix / "current").unlink()
        (prefix / "current").symlink_to(f"releases/{first}/sdk")
        old = self.candidate("1.9.9", 12)
        self.assertIn(b"downgrade", self.shell(activate, old, "update", refuse=True).stderr)
        self.assertEqual((prefix / f"releases/{new}/sdk/fixture").read_text(), "1.10.0")

    def test_wrong_trust_and_bad_version(self):
        trust = self.work / "policy"
        roots = self.work / "roots"
        roots.write_text("invalid inert data")
        profile = {
            "sdkFormat": 1,
            "target": assemble.TARGET,
            "proven": "1.2.3",
            "rattleRevision": "a" * 40,
            "anttRevision": "a" * 40,
            "bazel": "1.0.0",
            "zig": "1.0.0",
            "llvm": "1.0.0",
            "rust": "nightly-2026-08-15",
        }
        policy = {
            "format": "proven.verification.v1",
            "trustedRootSha256": "1" * 64,
            "signerRevision": "a" * 40,
            "sourceRevision": "b" * 40,
            "sourceRef": "refs/tags/unit",
            "sequence": 1,
            "compilerSha256": "2" * 64,
            "bazelSha256": "3" * 64,
            "bootstrapLockSha256": "4" * 64,
            "compatibility": profile,
        }
        assemble.write(trust, policy)
        command = "policy=$HOME/policy; roots=$HOME/roots; load_policy"
        self.assertIn(b"untrusted root digest", self.shell(command, refuse=True).stderr)
        policy["trustedRootSha256"] = assemble.sha(roots)
        trust.write_text(json.dumps(policy))
        self.assertIn(b"source tag", self.shell(command, refuse=True).stderr)
        policy["sourceRef"] = "refs/tags/sdk-v1.2.3-r1"
        profile["target"] = "aarch64-linux"
        trust.write_text(json.dumps(policy))
        self.assertIn(b"unsupported target", self.shell(command, refuse=True).stderr)
        profile["target"] = assemble.TARGET
        trust.write_text(json.dumps(policy))
        self.shell(command)
        self.assertIn(b"incompatible ELF", self.shell('check_abi "$1"', roots, refuse=True).stderr)

        # Isolated jq grammar check only. No signing or verifier is involved.
        name = "proven-1.2.3-r1-" + assemble.TARGET
        artifact = {"sha256": assemble.sha(roots), "bytes": roots.stat().st_size}
        candidate = self.work / "grammar.json"
        manifest = {
            "format": "proven.release.v1",
            "package": name,
            "sequence": 1,
            "compatibility": profile,
            "source": {
                "repository": assemble.REPOSITORY,
                "workflow": assemble.WORKFLOW,
                "revision": policy["sourceRevision"],
                "ref": policy["sourceRef"],
                "run": 1,
                "attempt": 1,
            },
            "origin": {
                **{
                    k: policy[k]
                    for k in ("sourceRevision", "compilerSha256", "bazelSha256", "bootstrapLockSha256")
                },
                "version": profile["proven"],
                "rattleRevision": profile["rattleRevision"],
                "bootstrapRun": 1,
                "cargoLockSha256": "5" * 64,
            },
            "cliSha256": "6" * 64,
            "sdkLockSha256": "7" * 64,
            "archive": {**artifact, "file": name + ".tar.zst", "layoutSha256": "8" * 64, "members": 1},
            "sbom": {**artifact, "file": name + ".sbom.json"},
            "runtime": "share/runtime",
            "starter": "share/templates/hello",
            "locks": {
                "share/locks/compiler.lock.json": policy["bootstrapLockSha256"],
                "share/locks/Cargo.lock": "5" * 64,
            },
            "notices": {"LICENSE": "9" * 64, "NOTICE": "a" * 64},
        }
        grammar = command + '; verify_manifest "$1"'
        assemble.write(candidate, manifest)
        self.shell(grammar, candidate)
        manifest["origin"]["compilerSha256"] = "e" * 64
        candidate.unlink()
        assemble.write(candidate, manifest)
        self.assertIn(b"manifest identity", self.shell(grammar, candidate, refuse=True).stderr)
        candidate.write_bytes(candidate.read_bytes() + b"\n")
        self.assertIn(b"noncanonical", self.shell(grammar, candidate, refuse=True).stderr)
        profile["proven"] = "../1.2.3"
        trust.write_text(json.dumps(policy))
        self.assertIn(b"invalid verification policy", self.shell(command, refuse=True).stderr)

    def test_comparison_refuses_mixed_evidence(self):
        def capture(name, *, ir, elf):
            folder = self.work / name
            folder.mkdir()
            files = {}
            for key, value in {
                "ir": ir,
                "published": elf,
                "verdict": elf,
                "claims": "claims",
                "decision": "decision",
                "openapi": "contract",
                "archive": "inert",
                "sbom": "inert",
            }.items():
                (folder / key).write_text(value)
                files[key] = {"file": key, "sha256": assemble.sha(folder / key)}
            release = {
                "format": "proven.release.v1",
                "source": {"run": name, "revision": "fixture"},
                "cliSha256": "inert",
                "origin": {"compilerSha256": "inert"},
                "archive": {**files["archive"], "bytes": 5},
                "sbom": {**files["sbom"], "bytes": 5},
            }
            assemble.write(folder / "manifest", release)
            files["manifest"] = {"file": "manifest", "sha256": assemble.sha(folder / "manifest")}
            assemble.write(folder / "index", {"runId": name, "sourceRevision": "fixture", "files": files})
            return folder / "index"

        first = capture("first", ir="canonical", elf="first")
        second = capture("second", ir="modified", elf="different")
        report = compare.compare(first, second, None)
        self.assertEqual(report["differencesRequiringReview"], ["ir", "unexplained application ELF"])
        (second.parent / "published").write_text("swapped")
        with self.assertRaisesRegex(ValueError, "changed evidence"):
            compare.compare(first, second, None)

    @unittest.skipUnless(os.environ.get("PROVEN_SDK_SUPPLEMENT"), "requires retained SDK supplement")
    def test_supplement_inventory(self):
        # Strictly a metadata test. The supplement has no executable CLI,
        # startup template or runtime. Never pass it to the release assembler.
        original = Path(os.environ["PROVEN_SDK_SUPPLEMENT"])
        record = assemble.read(original / "sdk/sdk.lock.json")
        entries = record["entries"]
        assemble.links(entries)
        # Round-trip all retained paths and link targets using empty regular files.
        raw = self.work / "empty.tar"
        expected_layout = hashlib.sha256()
        with tarfile.open(raw, mode="w", format=tarfile.GNU_FORMAT) as tar:
            for path, row in sorted(entries.items()):
                if row["kind"] == "file":
                    info = tarfile.TarInfo(path)
                    info.mode = 0o555 if row["executable"] else 0o444
                    tar.addfile(info)
                else:
                    assemble.add(tar, None, path, row)
                expected_layout.update(assemble.layout(path, row))
        subprocess.run(["/usr/bin/zstd", "-q", "-1", str(raw)], check=True, env=self.env)
        result = self.shell('archive_layout "$1"', str(raw) + ".zst")
        self.assertEqual(result.stderr, b"")
        self.assertEqual(hashlib.sha256(result.stdout).digest(), expected_layout.digest())
        print(f"Retained layout digest {expected_layout.hexdigest()}")
        tree = self.work / "notice-fixtures"
        repo = HERE.parent
        for path, source in {
            "share/notices/rust/crates.json": original / "rust/notices/crates.json",
            "share/notices/repository/repository-inputs.json": original
            / "sdk/components/repository-inputs.json",
            "share/locks/Cargo.lock": repo / "tools/proven/Cargo.lock",
            "share/locks/pins.env": repo / "toolchain/pins.env",
            "share/locks/zig.env": repo / "toolchain/sdk/zig.env",
            "share/locks/rust.txt": original / "rust/versions.log",
        }.items():
            self.assertEqual(assemble.sha(source), entries[path]["sha256"])
            (tree / path).parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(source, tree / path)
        readme = tree / "share/notices/upstream/README.md"
        readme.parent.mkdir()
        with tarfile.open(original / "notices.tar.gz") as arc:
            readme.write_bytes(arc.extractfile("notices/README.md").read())
        self.assertEqual(assemble.sha(readme), entries["share/notices/upstream/README.md"]["sha256"])
        profile = assemble.compatibility(tree, record["origin"])
        self.assertNotIn("bin/proven", entries)
        with self.assertRaises(KeyError):
            sbom.document(tree, entries, record["origin"], profile, "share/runtime", "share/templates/hello")
        # Isolate the metadata generator using a byte digest of the word
        # "inert" in memory. There are no SDK files, output manifest or seal.
        entries = {**entries, "bin/proven": {"kind": "file", "sha256": hashlib.sha256(b"inert").hexdigest()}}
        document = sbom.document(tree, entries, record["origin"], profile, "share", "share")
        components = document["components"]
        ids = {c["bom-ref"] for c in components}
        self.assertEqual(len(ids), len(components))
        observed = {c.removeprefix("repository:") for c in ids if c.startswith("repository:")}
        expected = {r["sha256"] for r in assemble.read(original / "sdk/components/repository-inputs.json")}
        self.assertEqual(observed, expected)
        registry = [row for row in components if row["type"] == "file"]
        counts = {}
        for row in registry:
            path = next(x["value"] for x in row["properties"] if x["name"] == "proven:origin")
            suffix = path.rsplit("/", 1)[-1]
            counts[suffix] = counts.get(suffix, 0) + 1
            self.assertIn({"name": "proven:notice", "value": sbom.BCR_TERMS}, row["properties"])
            self.assertEqual(row["licenses"], [{"license": {"id": "Apache-2.0", "url": sbom.BCR_SOURCE}}])
        self.assertEqual(counts, {"MODULE.bazel": 168, "source.json": 29, "bazel_registry.json": 1,
                                  "module_dot_bazel_version.patch": 7})
        print(
            f"Retained inventory {len(record['entries'])} paths, {len(expected)} CAS inputs, {len(ids)} unit component records"
        )


if __name__ == "__main__":
    unittest.main()
