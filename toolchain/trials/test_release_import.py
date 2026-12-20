"""Data-only denial checks. No test creates an authorization, signature or remote action."""

import copy
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.trials import release_import as release
from toolchain.trials.channel import Refusal, canonical, identity

H = "a" * 64
REV = "3" * 40
INFO = {"revision": REV, "ref": "refs/tags/sdk-v0.1.0-r1"}
TAG = INFO["ref"].removeprefix("refs/tags/")


def sample():
    jobs = [
        {
            "run_id": 42,
            "run_attempt": 3,
            "head_sha": REV,
            "status": "completed",
            "conclusion": "success",
            "name": key,
            "id": n,
        }
        for n, key in enumerate(release.ROLES, 1)
    ]
    jobs.append({"name": "installed", "status": "in_progress"})
    repository = {
        "id": 1503483368,
        "full_name": "hculap/Proven",
        "owner": {"id": 2321124},
    }
    run = {
        "repository": repository,
        "head_repository": copy.deepcopy(repository),
        "id": 42,
        "run_attempt": 3,
        "head_sha": REV,
        "head_branch": TAG,
        "event": "push",
        "actor": {"login": "hculap"},
        "triggering_actor": {"login": "hculap"},
        "path": ".github/workflows/release.yml",
        "status": "in_progress",
    }
    public = {
        "id": 72,
        "draft": False,
        "prerelease": True,
        "tag_name": TAG,
        "html_url": "https://github.com/hculap/Proven/releases/tag/" + TAG,
        "published_at": "UTC",
        "assets": [
            {
                "id": i + 1,
                "name": str(i),
                "digest": "sha256:" + H,
                "state": "uploaded",
                "size": 12,
                "browser_download_url": f"https://github.com/hculap/Proven/releases/download/{TAG}/{i}",
            }
            for i in range(5)
        ],
    }
    return {
        "run": run,
        "jobs": {"total_count": len(jobs), "jobs": jobs},
        "published": public,
        "commit": {"sha": REV},
    }


class SignedTrial(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def test_exact_published_provenance(self):
        first = release.github(INFO, 42, 3, **sample())
        self.assertEqual(list(first["jobs"]), list(release.ROLES))
        substitutions = [
            ("run", "head_branch", "feat/proven-native"),
            ("run", "run_attempt", 4),
            ("run", "event", "pull_request"),
            ("run", "actor", "login", "unrelated"),
            ("run", "triggering_actor", "login", "other"),
            ("run", "path", ".github/workflows/distribution.yml"),
            ("run", "head_repository", "id", 42),
            ("run", "repository", "owner", "id", 99),
            ("jobs", "jobs", 0, "conclusion", "failure"),
            ("jobs", "jobs", 1, "status", "queued"),
            ("jobs", "jobs", 2, "name", "build"),
            ("jobs", "jobs", 3, "head_sha", "9" * 40),
            ("jobs", "jobs", 4, "id", 1),
            ("jobs", "jobs", 5, "run_attempt", 1),
            ("jobs", "jobs", 6, "conclusion", "skipped"),
            ("commit", "sha", "c" * 40),
            ("published", "draft", True),
            ("published", "prerelease", False),
            ("published", "assets", 0, "id", 3),
            ("published", "assets", 1, "size", 2**31),
            (
                "published",
                "assets",
                2,
                "browser_download_url",
                "https://invalid.invalid/",
            ),
            ("published", "assets", 3, "state", "failed"),
            ("published", "assets", 4, "name", "0"),
        ]
        for *trail, bad in substitutions:
            event = sample()
            ptr = event
            for key in trail[:-1]:
                ptr = ptr[key]
            ptr[trail[-1]] = bad
            with self.subTest(path=trail), self.assertRaises(ValueError):
                release.github(INFO, 42, 3, **event)

    def test_archives_are_per_job(self):
        artifacts = [
            {
                "workflow_run": {
                    "id": 42,
                    "repository_id": 1503483368,
                    "head_repository_id": 1503483368,
                    "head_sha": REV,
                },
                "id": i + 1,
                "name": key + "-3",
                "digest": "sha256:" + H,
                "size_in_bytes": 341,
                "expired": False,
            }
            for i, key in enumerate(release.SUPPORT)
        ]

        def identify(items):
            return release.artifact_set(
                INFO, 42, 3, {"total_count": len(items), "artifacts": items}
            )

        self.assertEqual(tuple(identify(artifacts)), release.SUPPORT)
        for key, bad in (
            ("id", 2),
            ("name", artifacts[1]["name"]),
            ("expired", True),
            ("size_in_bytes", 0),
            ("digest", "sha256:unsigned"),
            ("workflow_run", dict(artifacts[0]["workflow_run"], id=99)),
        ):
            entries = copy.deepcopy(artifacts)
            entries[0][key] = bad
            with self.subTest(key), self.assertRaises(ValueError):
                identify(entries)

    def test_unsigned_cannot_select_installer(self):
        old = release.read(REPO / "docs/operator/targets/gh-50572984497-1/sdk.json")
        for supplied in (
            old,
            dict(old, signed=False),
            dict(old, signed=1),
            dict(old, signed=True, release={"format": "proven.preflight.v1"}),
        ):
            with self.assertRaises(Refusal):
                release.signed_descriptor({"sdk": supplied})

    def test_default_materials_are_standalone(self):
        revision = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=REPO, text=True
        ).strip()
        paths = release.starter(revision)
        self.assertEqual(len(paths), 31)
        self.assertEqual(paths["AGENTS.md"], paths["CLAUDE.md"])
        for dst, expected in paths.items():
            src = dst.removeprefix(".claude/").removeprefix(".agents/")
            if dst in ("AGENTS.md", "CLAUDE.md"):
                src = "APPLICATION.md"
            elif not src.startswith("skills/"):
                src = "examples/hello/" + src
            raw = release.blob(revision, src)
            self.assertEqual(release.digest(raw), expected)
            self.assertNotRegex(
                raw.decode().lower(),
                r"\b(?:inventory|reserve|can_reserve|voting|t13|v11)\b",
            )
            for part in ("templates", "examples"):
                path = self.root / "share" / part / "hello" / dst
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
        (self.root / "share/examples/hello-edited").mkdir()
        registry = {
            "revision": revision,
            "starter": "examples/hello",
            "policies": ["reviews/hello.json", "reviews/hello-edited.json"],
        }
        release.write(self.root / "share/projects.json", registry)
        release.inspect_starter(self.root, revision, identity(paths))
        with self.assertRaises(Refusal):
            release.inspect_starter(self.root, revision, H)
        altered = self.root / "share/templates/hello/AGENTS.md"
        altered.write_bytes(altered.read_bytes() + b"\n")
        with self.assertRaises(Refusal):
            release.inspect_starter(self.root, revision, identity(paths))

    def test_bound_receipts_if_supplied(self):
        name = os.environ.get("PROVEN_SIGNED_SDK")
        if not name:
            self.skipTest(
                "requires trusted release evidence after independent publication"
            )
        p = Path(name)
        sdk = release.read(p, os.environ["PROVEN_SIGNED_SDK_SHA256"])
        data = release.signed_descriptor({"sdk": sdk})
        primary = data["identity"]
        folder = p.parent / (p.name + ".records")
        meta = release.read(folder / "identity.json")
        actual, _, _ = release.authenticated(
            data["release"]["authority"],
            primary["run"],
            primary["attempt"],
            meta,
            folder,
        )
        self.assertEqual(canonical(actual), canonical(sdk))
        f = copy.deepcopy(data["release"]["authority"])
        f["reviewSha256"] = H
        with self.assertRaises(ValueError):
            release.authenticated(f, primary["run"], primary["attempt"], meta, folder)
        for field in (
            "fixtureSha256",
            "identity",
            "receiptSha256",
            "cliSha256",
            "operatorSha256",
            "compilerSha256",
            "measurementToolSha256",
            "sdkLockSha256",
            "archiveSha256",
            "artifact",
            "intentSha256",
            "straceSha256",
        ):
            self.assertIn(field, sdk)


if __name__ == "__main__":
    unittest.main()
