"""Data-only controls for the candidate workflow. These tests issue no approvals or network requests."""

import copy
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path

import yaml

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import collect
import products
import review
import trust
import updates
from common import REPO, digest, parse, read, sha, write

REV = "f" * 40
ROOTS = "a" * 64
VERSION = tomllib.loads((REPO / "tools/proven/Cargo.toml").read_text())["package"]["version"]


def candidate():
    return {
        "format": "proven.release.plan.v1",
        "revision": REV,
        "intent": "candidate",
        "version": VERSION,
        "sequence": 1,
        "workflowSha256": sha(REPO / trust.WORKFLOW),
        "trustedRootSha256": ROOTS,
        "reviewer": "negative-control-only",
        "reviewSha256": "b" * 64,
        "previousPolicy": None,
    }


class Controls(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def test_external_pins_and_version(self):
        data = candidate()
        ref = trust.REF + trust.tag(VERSION, 1)
        active, prior = trust.pair(data, REV, ref, ROOTS)
        self.assertIsNone(prior)
        self.assertEqual(active["sourceRevision"], REV)
        self.assertEqual(active["compatibility"]["proven"], VERSION)
        self.assertEqual(active["bootstrapLockSha256"], sha(REPO / "toolchain/compiler.lock.json"))
        for key, value in [
            ("sequence", True),
            ("sequence", 0),
            ("version", "00.1.0"),
            ("version", "1.2.3+build"),
            ("intent", "release"),
            ("workflowSha256", ROOTS),
            ("revision", "0" * 40),
            ("trustedRootSha256", "b" * 64),
            ("reviewer", ""),
            ("reviewSha256", "x"),
            ("extra", 1),
        ]:
            with self.subTest(key), self.assertRaises(ValueError):
                trust.pair(dict(data, **{key: value}), REV, ref, ROOTS)
        with self.assertRaises(ValueError):
            trust.pair(data, REV, "refs/heads/not-a-tag", ROOTS)
        with self.assertRaises(ValueError):
            parse('{"version":"same","version":"same"}')

    def test_previous_version(self):
        data = dict(candidate(), sequence=2)
        ref = trust.REF + trust.tag(VERSION, 2)
        with self.assertRaises(ValueError):
            trust.pair(data, REV, ref, ROOTS)
        old = trust.profile("d" * 40, VERSION, 1, "e" * 64)
        with self.assertRaises(ValueError):
            trust.pair(dict(data, previousPolicy=old), REV, ref, ROOTS)
        old["compatibility"]["proven"] = "0.0.0"
        old["sourceRef"] = trust.REF + trust.tag("0.0.0", 1)
        _, result = trust.pair(dict(data, previousPolicy=old), REV, ref, ROOTS)
        self.assertEqual(result["trustedRootSha256"], ROOTS)
        self.assertEqual(old["trustedRootSha256"], "e" * 64)
        for key, value in (("sourceRevision", REV), ("sequence", 2), ("signerRevision", "2" * 40)):
            with self.subTest(key), self.assertRaises(ValueError):
                trust.pair(dict(data, previousPolicy=dict(old, **{key: value})), REV, ref, ROOTS)

    def test_transfer(self):
        path = self.root / "proven-0.1.0-r1-x86_64-linux-v3.tar.zst"
        path.write_bytes(b"synthetic binary transfer only")
        chunks = self.root / "parts"
        archive = {"file": path.name, "bytes": path.stat().st_size, "sha256": sha(path)}
        subprocess.run(
            [REPO / "release/transport.sh", path, sha(path), chunks], stdout=subprocess.PIPE, check=True
        )
        a, b = products.chunks(archive, chunks)
        self.assertEqual((chunks / a).read_bytes() + (chunks / b).read_bytes(), path.read_bytes())
        (chunks / b).write_bytes((chunks / a).read_bytes())
        with self.assertRaises(ValueError):
            products.chunks(archive, chunks)
        (chunks / a).write_bytes(b"")
        with self.assertRaises(ValueError):
            products.chunks(archive, chunks)

    def test_agreement_fields(self):
        lane = {"runnerBootSha256": ROOTS, "job": {"job": "build"}, "payload": {"part": "00"}}
        build = {
            "assets": {"manifest": "value"},
            "identity": {"revision": REV},
            "elapsed": 327,
            **{
                k: digest(k.encode())
                for k in (
                    "cliSha256",
                    "operatorSha256",
                    "compilerSha256",
                    "sdkLockSha256",
                    "measurementToolSha256",
                )
            },
        }
        repeat = dict(lane, runnerBootSha256="b" * 64, job={"job": "repeat"})
        other = dict(build, elapsed=80)
        products.agreement([(lane, build), (repeat, other)])
        changes = [
            (dict(repeat, runnerBootSha256=ROOTS), other),
            (dict(repeat, job=lane["job"]), other),
            (dict(repeat, payload={"part": "01"}), other),
        ] + [(repeat, dict(other, **{key: "f" * 64})) for key in build if key != "elapsed"]
        for row in changes:
            with self.assertRaises(ValueError):
                products.agreement([(lane, build), row])

    def test_member_inventory(self):
        evidence = self.root / "evidence"
        evidence.mkdir()
        (evidence / "input").write_bytes(b"record")
        listing = sha(evidence / "input") + "  evidence/input\n"
        check = self.root / "checksums.txt"
        check.write_text(listing)
        self.assertEqual(review.originals(self.root), sha(check))
        for bad in (listing + listing, listing.replace("input", "another"), listing.replace("  ", " "), ""):
            check.write_text(bad)
            with self.assertRaises(ValueError):
                review.originals(self.root)
        check.write_text(listing)
        (evidence / "extra").write_bytes(b"")
        with self.assertRaises(ValueError):
            review.originals(self.root)

    def test_import_only_direct_names_and_plain_files(self):
        malicious = self.root / "data.zip"
        with zipfile.ZipFile(malicious, "x") as archive:
            archive.writestr("../escaped", b"data only")
        with self.assertRaises(ValueError):
            collect.files(self.root / "unpacked", malicious)
        self.assertFalse((self.root / "escaped").exists())
        name = collect.STARTER + "/sample"
        content = b"original data"
        for bad in (False, True):
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode="w") as tar:
                listing = digest(content).encode() + b"  " + name.encode() + b"\n"
                for path, body in ((name, content), ("checksums.txt", listing)):
                    info = tarfile.TarInfo(path)
                    info.size = len(body)
                    info.mode = 0o600
                    if bad and path == name:
                        info.type = tarfile.SYMTYPE
                        info.linkname = "../../escaped"
                        info.size = 0
                    tar.addfile(info, io.BytesIO(body))
            tape = self.root / "sample.zst"
            tape.write_bytes(subprocess.check_output(["zstd", "-qc"], input=data.getvalue()))
            if bad:
                with self.assertRaises(ValueError):
                    collect.unpack(tape, self.root / "links")
            else:
                path = self.root / "plain"
                self.assertEqual(collect.unpack(tape, path), digest(listing))
                self.assertEqual((path / name).stat().st_mode & 0o777, 0o600)

    def test_publication(self):
        required = {str(i): digest(bytes([i])) for i in range(5)}
        expected = {"tag": "sdk-v" + VERSION + "-r1", "payload": required}
        draft = {
            "id": 7,
            "draft": True,
            "tag_name": expected["tag"],
            "prerelease": True,
            "assets": [
                {
                    "id": i + 1,
                    "name": str(i),
                    "digest": "sha256:" + required[str(i)],
                    "state": "uploaded",
                    "size": 10,
                }
                for i in range(5)
            ],
        }
        complete = dict(
            draft,
            draft=False,
            published_at="time",
            html_url="https://github.com/hculap/Proven/releases/tag/" + expected["tag"],
        )
        write(self.root / "draft.json", draft)
        public = self.root / "published.json"
        write(public, complete)
        self.assertEqual(review.published(self.root, expected)["id"], 7)
        for name, value in (
            ("assets", draft["assets"][:-1]),
            ("draft", True),
            ("prerelease", False),
            ("id", 8),
            ("tag_name", "diff"),
        ):
            public.unlink()
            write(public, dict(complete, **{name: value}))
            with self.assertRaises(ValueError):
                review.published(self.root, expected)

    def test_byte_change(self):
        value = b"12345678"
        path = self.root / "label"
        path.write_bytes(value)
        change = {
            "originalByte": "35",
            "replacementByte": "34",
            "offset": 4,
            "file": "label",
            "beforeSha256": sha(path),
            "afterSha256": digest(b"12344678"),
        }
        updates.single_byte(path, change)
        self.assertEqual(path.read_bytes(), value)
        for key, bad in (
            ("offset", 0),
            ("file", "other"),
            ("beforeSha256", ROOTS),
            ("afterSha256", sha(path)),
            ("replacementByte", "00"),
            ("originalByte", "01"),
        ):
            with self.assertRaises(ValueError):
                updates.single_byte(path, dict(change, **{key: bad}))

    def test_preserved_activation(self):
        path = self.root / "negative"
        path.mkdir()
        policy = self.root / "policy.json"
        roots = self.root / "anchors"
        policy.write_bytes(b"data control")
        roots.write_bytes(b"data control")
        (path / "stdout").write_bytes(b"")
        (path / "stderr").write_bytes(b"REFUSED archive bytes\n")
        prior = {"active": "old", "treeSha256": "a" * 64}
        write(path / "after.json", prior)
        write(
            path / "process.json",
            {
                "status": 3,
                "startNs": 4,
                "endNs": 6,
                "stdoutSha256": sha(path / "stdout"),
                "stderrSha256": sha(path / "stderr"),
            },
        )
        write(
            path / "invocation.json",
            {
                "before": prior,
                "clock": "CLOCK_MONOTONIC",
                "installerSha256": sha(REPO / "release/install.sh"),
                "policySha256": sha(policy),
                "trustedRootsSha256": sha(roots),
                "argv": [
                    "/bin/bash",
                    "-p",
                    "/release/install.sh",
                    "update",
                    str(policy),
                    str(roots),
                    "data",
                    "prefix",
                ],
            },
        )
        updates.observation(path, "corrupt-archive", policy, roots, prior, prior)
        with self.assertRaises(ValueError):
            updates.observation(path, "corrupt-sbom", policy, roots, prior, prior)
        changed = {"active": "old", "treeSha256": "b" * 64}
        (path / "after.json").unlink()
        write(path / "after.json", changed)
        with self.assertRaises(ValueError):
            updates.observation(path, "corrupt-archive", policy, roots, prior, changed)

    def test_verifier_metadata_binding(self):
        src = {"sourceRef": "refs/tags/unit"}
        subject = {"file": "file.json", "sha256": ROOTS}
        ref = {
            "verifiedTimestamps": [{"test": True}],
            "signature": {
                "certificate": {
                    "sourceRepositoryIdentifier": "1503483368",
                    "sourceRepositoryOwnerIdentifier": "2321124",
                    "buildSignerURI": "https://github.com/hculap/Proven/.github/workflows/release.yml@refs/tags/unit",
                }
            },
            "statement": {
                "predicateType": "https://slsa.dev/provenance/v1",
                "subject": [{"name": "file.json", "digest": {"sha256": ROOTS}}],
            },
        }
        row = [{"verificationResult": ref}]
        review.signature(row, subject, src)
        for trail in (
            ("verifiedTimestamps",),
            ("statement", "subject"),
            ("statement", "predicateType"),
            ("signature", "certificate", "sourceRepositoryOwnerIdentifier"),
            ("signature", "certificate", "buildSignerURI"),
        ):
            saved = copy.deepcopy(row)
            target = saved[0]["verificationResult"]
            for key in trail[:-1]:
                target = target[key]
            target[trail[-1]] = []
            with self.assertRaises(ValueError):
                review.signature(saved, subject, src)
        with self.assertRaises(ValueError):
            review.signature(row, dict(subject, sha256="2" * 64), src)
        with self.assertRaises(ValueError):
            review.signature(row + row, subject, src)

    def test_partition_and_shell_syntax(self):
        config = yaml.safe_load((REPO / trust.WORKFLOW).read_text())
        self.assertEqual(config.get("on", config.get(True)), {"push": {"tags": ["sdk-v*"]}})
        self.assertEqual(config["permissions"], {"contents": "read", "actions": "read"})
        jobs = config["jobs"]
        write = {}
        for name, job in jobs.items():
            writes = {k for k, v in job.get("permissions", {}).items() if v == "write"}
            self.assertEqual(job["runs-on"], "ubuntu-24.04")
            if writes:
                write[name] = writes
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"^actions/[a-z-]+@[0-9a-f]{40}$")
                    if step["uses"].startswith("actions/checkout@"):
                        self.assertFalse(step["with"]["persist-credentials"])
                        self.assertNotEqual(name, "sign")
                    if step["uses"].startswith("actions/attest@"):
                        self.assertEqual(name, "sign")
                        self.assertEqual(
                            step["with"]["subject-path"], "$" + "{{ needs.compare.outputs.subject }}"
                        )
                if "run" in step:
                    subprocess.run(["bash", "-n"], input=step["run"].encode(), check=True)
                    if "GH_TOKEN" in step.get("env", {}):
                        self.assertIn(name, ["build", "repeat", "publish"])
        self.assertEqual(write, {"sign": {"id-token", "attestations"}, "publish": {"contents"}})
        self.assertEqual(jobs["build"], jobs["repeat"])
        self.assertEqual(set(jobs["compare"]["needs"]), {"authorize", "build", "repeat"})
        self.assertEqual(set(jobs["sign"]["needs"]), {"authorize", "compare"})
        self.assertIn("sign", jobs["authenticate"]["needs"])
        self.assertIn("authenticate", jobs["publish"]["needs"])
        for task in ("timing", "installed", "second", "update"):
            self.assertIn("publish", jobs[task]["needs"])
        self.assertEqual(jobs["standalone"]["needs"], "installed")
        self.assertEqual(jobs["replay"]["needs"], "second")
        self.assertEqual(
            {k for k, _ in review.families(True)},
            set(jobs) - {"authorize", "compare", "sign", "authenticate", "publish"},
        )
        for script in HERE.glob("*.sh"):
            self.assertTrue(os.access(script, os.X_OK))
            subprocess.run(["bash", "-n", script], check=True)
        for script in ("release/install.sh", "release/transport.sh", "release/download.sh"):
            self.assertTrue(os.access(REPO / script, os.X_OK))

    def test_origin_records_if_supplied(self):
        origin = os.environ.get("PROVEN_CANDIDATE_CONTROLS")
        if not origin:
            self.skipTest("provide separately authenticated measurements and roots for a real data replay")
        d = Path(origin)
        folder = d / "evidence/distribution"
        build = read(folder / "result.json", os.environ["PROVEN_BUILD_PIN"])
        rows = products.measured(folder, build)
        self.assertEqual(set(rows), {"measure", "proven-prepare", "proven"})
        self.assertEqual(
            {row["compilation"] for row in rows.values()},
            {sha(d / "evidence/rust" / (n + ".jsonl")) for n in rows},
        )
        roots = Path(os.environ["PROVEN_FRESH_ROOTS"])
        self.assertEqual(sha(roots), os.environ["PROVEN_ROOTS_PIN"])
        distinct = trust.other_authority(roots.read_bytes())
        self.assertTrue(distinct and distinct != roots.read_bytes())
        with self.assertRaises(ValueError):
            trust.other_authority(distinct + distinct)
        with self.assertRaises(ValueError):
            trust.other_authority(roots.read_bytes() + distinct)


if __name__ == "__main__":
    unittest.main()
