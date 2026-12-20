"""Transport, invocation, identity and mixed-timing controls, independent of hosted credentials."""

import copy
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import hosted
import qualification as q
import recovery
import supplement
from test_qualification import HASH, NUM, REV, fixture


def job_data():
    v = fixture()["github"]
    start = "2026-01-02T03:04:05Z"
    v["run"].update(
        head_branch=supplement.REF.removeprefix("refs/heads/"),
        created_at=start,
        conclusion="success",
        path=supplement.FLOW,
    )
    timing = next(j for j in v["jobs"]["jobs"] if j["name"] == "timing")
    timing["steps"] = [
        {
            "name": "Download anonymously and measure the signed SDK on an empty worker",
            "conclusion": "success",
        }
    ]
    v["jobs"] = {"total_count": 1, "jobs": [timing]}
    item = v["artifacts"]["artifacts"][0]
    item["name"] = "timing-supplement-1"
    v["artifacts"] = {"total_count": 1, "artifacts": [item]}
    return v


class Controls(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.prior = {"id": 999, "completed_at": "2026-01-02T03:00:00Z"}

    def test_supplemental_schedule(self):
        ok = job_data()
        ref = recovery.completed(ok, REV, self.prior)
        self.assertEqual(ref["name"], "timing-supplement-1")
        for field, value in (
            ("head_branch", "ci/proven-qualification"),
            ("status", "in_progress"),
            ("run_attempt", 2),
            ("conclusion", "failure"),
            ("event", "workflow_dispatch"),
            ("created_at", "2026-01-02T02:59:59Z"),
            ("path", ".github/workflows/release.yml"),
            ("head_sha", "f" * 40),
            ("actor", {"login": "unauthorized"}),
        ):
            other = copy.deepcopy(ok)
            other["run"][field] = value
            with self.subTest(field), self.assertRaises(ValueError):
                recovery.completed(other, REV, self.prior)
        for field, value in (
            ("id", self.prior["id"]),
            ("conclusion", "failure"),
            ("run_id", NUM + 1),
            ("name", "installed"),
            ("steps", []),
            ("run_attempt", 2),
        ):
            other = copy.deepcopy(ok)
            other["jobs"]["jobs"][0][field] = value
            with self.subTest(field), self.assertRaises(ValueError):
                recovery.completed(other, REV, self.prior)
        for field, value in (
            ("expired", True),
            ("digest", ""),
            ("name", "observation-timing-1"),
        ):
            other = copy.deepcopy(ok)
            other["artifacts"]["artifacts"][0][field] = value
            with self.subTest(field), self.assertRaises(ValueError):
                recovery.completed(other, REV, self.prior)

    def test_ordinary_unchanged(self):
        original = fixture()
        hosted.verify_live(original, original["github"], original["published"])
        with self.assertRaises(ValueError):
            hosted.verify_live(
                original, original["github"], original["published"], job_data()
            )
        with self.assertRaises(ValueError):
            q.spec({**original, "timing": {"control": REV, "github": job_data()}})
        with self.assertRaises(ValueError):
            q.spec({**original, "format": recovery.FORMAT})

    def test_nested_inventory(self):
        census = self.root / "checksums.txt"
        census.write_text(HASH + "  evidence/record.json\n")
        inner = self.root / "timing.tar.zst"
        subprocess.run(
            ["tar", "--zstd", "-cf", inner, "checksums.txt"], cwd=self.root, check=True
        )
        archive = self.root / "original.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.write(inner, inner.name)
        record = {
            "size_in_bytes": archive.stat().st_size,
            "digest": "sha256:" + q.sha(archive),
        }
        recovery.verify_archive(archive, record, inner, q.sha(census))
        with self.assertRaisesRegex(ValueError, "inventory"):
            recovery.verify_archive(archive, record, inner, HASH)
        with self.assertRaisesRegex(ValueError, "ZIP"):
            recovery.verify_archive(
                archive, {**record, "digest": "sha256:" + HASH}, inner, q.sha(census)
            )
        inner.write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "compressed"):
            recovery.verify_archive(archive, record, inner, q.sha(census))

    def test_command_closure(self):
        signer = self.root / "signer"
        files = {
            "toolchain/install-checks/measure.py",
            "tests/sdk/profile.c",
            "release/install.sh",
            "toolchain/actions.py",
            "toolchain/edges.json",
            "toolchain/stdlib.json",
            "toolchain/library.lock.json",
            "toolchain/compiler.lock.json",
            "toolchain/cycle/acceptance.lock.json",
            "toolchain/cli/hello-control.json",
        }
        for key in files:
            q.write_once(signer / key, key.encode())
        (self.root / "build.json").write_text("receipt")
        source = {
            k: q.sha(signer / k) for k in files if not k.startswith("toolchain/cli")
        }
        argv = [
            "/tmp/tag/toolchain/install-checks/measure.py",
            "--out",
            "records",
            "--work",
            "worker",
            "--session",
            "gh-2-1-timing",
            "--policy",
            "policy",
            "--roots",
            "roots",
            "--assets",
            "assets",
            "--receipt",
            "build.json",
            "--receipt-sha256",
            q.sha(self.root / "build.json"),
            "--fixture",
            "fixture",
            "--fixture-sha256",
            q.sha(signer / "toolchain/cli/hello-control.json"),
        ]

        def verify(items):
            (self.root / "controller.json").write_bytes(
                q.canonical(
                    {"argv": items, "sources": source, "session": "gh-2-1-timing"}
                )
            )
            recovery.check_commands(self.root, signer)

        verify(argv)
        for items in (
            argv + ["--operator", "foreign"],
            argv[:-1],
            [*argv[:-1], HASH],
            [*argv[:6], "gh-1-1-timing", *argv[7:]],
        ):
            with self.assertRaises(ValueError):
                verify(items)
        del source["tests/sdk/profile.c"]
        with self.assertRaises(ValueError):
            verify(argv)

    def test_cross_run_denials(self):
        src = {"runId": "gh-1-1", "revision": REV}
        root = self.root
        exercise = root / "first/installed/evidence"
        supplemental = root / recovery.EXTRA / "evidence"
        receipt = q.canonical({"identity": src})
        pin = q.digest(receipt)
        q.write_once(root / "review/build.json", receipt)
        q.write_once(root / "jobs.json", b"{}")
        for side in (exercise, supplemental):
            for name in (
                "manifest.json",
                "sbom.json",
                "sdk.lock.json",
                "build.json",
                "lane.json",
            ):
                q.write_once(side / name, receipt)
        shared = {
            "package": "fixture",
            "buildReceiptSha256": pin,
            "sourceRevision": REV,
            "archive": HASH,
            "signedInstall": True,
        }
        original = {
            **shared,
            "session": "gh-1-1-installed",
            "job": {"controller": REV, "job": "installed", "runId": "gh-1-1"},
        }
        q.write_once(exercise / "result.json", q.canonical(original))
        audit = {
            "status": "CROSS_CHECKED",
            "archiveSha256": HASH,
            "buildReceiptSha256": pin,
            "controllerResults": {
                "exercise": {
                    "file": "installed/evidence/result.json",
                    "sha256": q.identity(original),
                }
            },
        }
        q.write_once(root / "first/audit-result.json", q.canonical(audit))
        job = {"controller": "d" * 40, "job": "timing", "runId": "gh-2-1"}
        correct = {**shared, "session": "gh-2-1-timing", "job": job}

        def deny(row):
            link = SimpleNamespace(identity={**job, "resultSha256": q.identity(row)})
            (supplemental / "result.json").write_bytes(q.canonical(row))
            with self.assertRaisesRegex(ValueError, "mixed original"):
                recovery.summary(root, q.identity(audit), link)

        for k, v in (
            ("archive", "f" * 64),
            ("package", "other"),
            ("session", "gh-1-1-timing"),
            ("sourceRevision", "1" * 40),
            ("signedInstall", False),
            ("buildReceiptSha256", "c" * 64),
        ):
            with self.subTest(k):
                deny({**correct, k: v})
        for k, v in (("controller", REV), ("runId", "gh-1-1"), ("job", "installed")):
            with self.subTest(k):
                deny({**correct, "job": {**job, k: v}})
        (supplemental / "lane.json").write_bytes(b"other")
        deny(correct)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
