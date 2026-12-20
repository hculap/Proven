"""Offline provenance and inert ZIP controls. These cannot grade checker decisions."""

import argparse
import copy
import json
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).absolute().parent))
import collect

REV = "f" * 40
CHOSEN = "cli-proof"
CAPTURE = []


def example():
    repo = {"full_name": collect.NAME, "id": collect.PROJECT}
    run = dict(
        id=1,
        name="example",
        repository=dict(repo),
        head_repository=dict(repo),
        path=collect.FLOW,
        event="push",
        actor={"login": "hculap"},
        triggering_actor={"login": "hculap"},
        head_branch=collect.BRANCH,
        head_sha=REV,
        run_attempt=1,
    )
    job = dict(
        id=2,
        name=f"decisions ({CHOSEN})",
        run_id=1,
        workflow_name=run["name"],
        status="completed",
        run_attempt=1,
        conclusion="success",
        head_branch=collect.BRANCH,
        head_sha=REV,
        started_at="2026-01-01T12:00:00Z",
        completed_at="2026-01-01T13:00:00Z",
        labels=["ubuntu-24.04"],
        steps=[
            dict(name=step, conclusion="success", status="completed", number=i)
            for i, step in enumerate(("setup", collect.TEST, collect.SAVE), 1)
        ],
    )
    obj = dict(
        id=3,
        name=f"decision-{CHOSEN}-1",
        workflow_run=dict(
            id=1,
            head_sha=REV,
            head_branch=collect.BRANCH,
            repository_id=collect.PROJECT,
            head_repository_id=collect.PROJECT,
        ),
        expired=False,
        size_in_bytes=25,
        digest="sha256:" + "1" * 64,
        created_at="2026-01-01T12:50:00Z",
    )
    return run, dict(total_count=1, jobs=[job]), dict(total_count=1, artifacts=[obj])


class Origin(unittest.TestCase):
    def test_allowed_groups(self):
        for group in ("cli-proof", "legacy-writes", "modern-late"):
            run, jobs, objects = example()
            jobs["jobs"][0]["name"] = f"decisions ({group})"
            objects["artifacts"][0]["name"] = f"decision-{group}-1"
            job, artifact = collect.verify(1, REV, group, run, jobs, objects)
            self.assertEqual((job["id"], artifact["id"]), (2, 3))

    def test_honest_failure(self):
        run, jobs, objects = example()
        job = jobs["jobs"][0]
        job["conclusion"] = job["steps"][1]["conclusion"] = "failure"
        selected, _ = collect.verify(1, REV, CHOSEN, run, jobs, objects)
        self.assertEqual(selected["conclusion"], "failure")

    def test_invalid_claims(self):
        for path, replacement in (
            ((0, "head_repository", "id"), 4),
            ((0, "actor", "login"), "unauthorized"),
            ((0, "run_attempt"), 2),
            ((0, "head_sha"), "0" * 40),
            ((0, "event"), "pull_request"),
            ((0, "head_branch"), "unrelated"),
            ((0, "path"), "other.yml"),
            ((1, "total_count"), 2),
            ((1, "jobs", 0, "status"), "in_progress"),
            ((1, "jobs", 0, "labels"), ["self-hosted"]),
            ((1, "jobs", 0, "conclusion"), "failure"),
            ((1, "jobs", 0, "steps", 0, "conclusion"), "failure"),
            ((1, "jobs", 0, "steps", 1, "number"), 5),
            ((1, "jobs", 0, "steps", 2, "conclusion"), "failure"),
            ((2, "total_count"), 3),
            ((2, "artifacts", 0, "name"), "decision-cli-proof-2"),
            ((2, "artifacts", 0, "digest"), "sha256:missing"),
            ((2, "artifacts", 0, "expired"), True),
            ((2, "artifacts", 0, "size_in_bytes"), collect.LIMIT + 1),
            ((2, "artifacts", 0, "created_at"), "2026-01-01T13:01:00Z"),
            ((2, "artifacts", 0, "workflow_run", "head_sha"), "0" * 40),
        ):
            with self.subTest(path=path):
                data = current = example()
                for key in path[:-1]:
                    current = current[key]
                current[path[-1]] = replacement
                with self.assertRaises(ValueError):
                    collect.verify(1, REV, CHOSEN, *data)

    def test_duplicates(self):
        for index, key in ((1, "jobs"), (2, "artifacts")):
            with self.subTest(key=key):
                data = example()
                rows = data[index][key]
                rows.append(copy.deepcopy(rows[0]))
                data[index]["total_count"] += 1
                with self.assertRaises(ValueError):
                    collect.verify(1, REV, CHOSEN, *data)

    def test_saved_records(self):
        if not CAPTURE:
            self.skipTest("supply --capture for recorded observations")
        for path in CAPTURE:
            with self.subTest(path=path):
                receipt = json.loads(path.read_bytes())
                source = path.with_name("observed.json")
                raw = json.loads(source.read_bytes())
                job, obj = collect.verify(
                    raw["run"]["id"], receipt["source"], receipt["group"],
                    raw["run"], raw["jobs"], raw["artifacts"],
                )
                self.assertEqual(receipt["job"], job["id"])
                self.assertEqual(receipt["conclusion"], job["conclusion"])
                self.assertEqual(receipt["artifact"], obj["id"])
                self.assertEqual(receipt["zipSha256"], obj["digest"][7:])
                self.assertEqual(receipt["observationSha256"], collect.digest(source))
                self.assertEqual(receipt["archiveSha256"], collect.digest(path.with_name("decision.tar.zst")))


class InertArchive(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "source.zip"
        self.destination = self.root / "decision.tar.zst"

    def prepare(self, name="decision.tar.zst", mode=stat.S_IFREG, extra=False):
        with zipfile.ZipFile(self.source, "w") as archive:
            part = zipfile.ZipInfo(name)
            part.external_attr = (mode | 0o600) << 16
            archive.writestr(part, b"inert")
            if extra:
                archive.writestr("extra", b"extra")
        return {
            "digest": "sha256:" + collect.digest(self.source),
            "size_in_bytes": self.source.stat().st_size,
        }

    def test_preserve_original(self):
        meta = self.prepare()
        for _ in range(2):
            digest = collect.check_zip(self.source, meta, self.destination)
            self.assertEqual(self.destination.read_bytes(), b"inert")
            self.assertEqual(digest, collect.digest(self.destination))
        self.destination.write_bytes(b"other")
        with self.assertRaises(ValueError):
            collect.check_zip(self.source, meta, self.destination)
        self.assertEqual(self.destination.read_bytes(), b"other")

    def test_unsafe_members(self):
        for args in (dict(name="../file"), dict(mode=stat.S_IFLNK), dict(extra=True)):
            with self.subTest(args=args):
                meta = self.prepare(**args)
                with self.assertRaises(ValueError):
                    collect.check_zip(self.source, meta, self.destination)
                self.assertFalse(self.destination.exists())

    def test_substituted_source(self):
        meta = self.prepare()
        meta["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(ValueError):
            collect.check_zip(self.source, meta, self.destination)
        self.assertFalse(self.destination.exists())


if __name__ == "__main__":
    cli = argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument("--capture", action="append", type=Path)
    args, rest = cli.parse_known_args()
    CAPTURE = args.capture
    unittest.main(argv=[sys.argv[0], *rest])
