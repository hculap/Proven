"""Metadata and preserved-failure controls. No network, release submission or guest invocation."""

import copy
import os
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import supplement as s
import test_qualification as originals

q = s.q


class Controls(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.data = s.fresh(self.root / "evidence")
        base = originals.fixture()
        self.jobs, self.artifacts = (base["github"][k] for k in ("jobs", "artifacts"))
        self.sdk = base["sdk"]
        approval = self.sdk["release"]["authority"]
        rev = q.git("rev-parse", "HEAD").decode().strip()
        self.sdk["identity"]["revision"] = rev
        profile = approval["policy"]
        self.version = s.r.trust.policy_fields(profile)
        approval["policy"] = s.r.trust.profile(rev, self.version, 1, originals.HASH)
        for item in self.artifacts["artifacts"]:
            item["workflow_run"]["head_sha"] = rev
        self.job = next(j for j in self.jobs["jobs"] if j["name"] == "timing")
        self.job.update(
            head_sha=rev,
            conclusion="failure",
            steps=[
                {
                    "name": "Record actual public transfer, installation and the isolated command history",
                    "conclusion": "failure",
                }
            ],
            created_at="2026-01-01T10:00:00Z",
            started_at="2026-01-01T10:00:01Z",
            completed_at="2026-01-01T10:00:08Z",
        )
        task = {
            "job": "timing",
            "controller": rev,
            "runId": self.sdk["identity"]["runId"],
            "timeNs": s.r.review.times.instant("2026-01-01T10:00:02Z"),
        }
        s.write(
            self.data / "host.json",
            {
                "job": task,
                "source": s.original(self.sdk),
                "runnerBootSha256": originals.HASH,
            },
        )
        for k, t in (("start", "03"), ("end", "06")):
            (self.data / ("download-" + k)).write_text("2026-01-01T10:00:" + t + "Z\n")
        self.rec = {
            "argv": [
                "/work/release/download.sh",
                self.sdk["release"]["tag"],
                self.version,
                "1",
                "/assets",
            ],
            "clock": "CLOCK_MONOTONIC",
            "reader": "anonymous HTTPS",
            "exit": 56,
            "startNs": 1,
            "endNs": 8,
            "elapsedNs": 7,
            "scriptSha256": s.digest(q.git("show", rev + ":release/download.sh")),
        }
        stem = f"proven-{self.version}-r1-{s.r.trust.PLATFORM}."
        self.published = {
            "id": 52,
            "assets": [
                {"name": stem + k, "size": 100}
                for k in (
                    "manifest.json",
                    "sigstore.json",
                    "sbom.json",
                    "tar.zst.part01",
                    "tar.zst.part02",
                )
            ],
        }
        self.complete(50)

    def complete(self, count):
        assets = self.published["assets"]
        (self.data / "download.stdout").write_text(
            "".join(
                f"{row['name']} 200 {count if i == 3 else 100} 0.4\n"
                for i, row in enumerate(assets[:-1])
            )
        )
        (self.data / "download.stderr").write_text(
            "curl: (56) Recv failure: Connection reset by peer\n"
        )

    def classify(self):
        for k in ("stdout", "stderr"):
            self.rec[k + "Sha256"] = s.sha(self.data / ("download." + k))
        (self.data / "download.json").write_bytes(q.canonical(self.rec))
        (self.root / "checksums.txt").write_text(
            "".join(
                f"{v}  evidence/{k}\n" for k, v in sorted(s.tree(self.data).items())
            )
        )
        return s.failure(self.root, self.sdk, self.job, self.published)

    def test_exact_refusal_only(self):
        self.assertEqual(self.classify()["received"], 50)
        for key, replacement in (
            ("exit", 0),
            ("exit", 22),
            ("scriptSha256", originals.HASH),
            ("clock", "UTC"),
            ("elapsedNs", 8),
        ):
            original = self.rec[key]
            self.rec[key] = replacement
            with self.subTest(key), self.assertRaises(ValueError):
                self.classify()
            self.rec[key] = original
        for count in (0, 100, 101):
            self.complete(count)
            with self.subTest(count), self.assertRaises(ValueError):
                self.classify()
        self.complete(50)
        (self.data / "download.stderr").write_text("other error")
        with self.assertRaises(ValueError):
            self.classify()
        self.complete(50)
        (self.data / "result.json").write_text("{}")
        with self.assertRaises(ValueError):
            self.classify()

    def test_job_identity_and_inventory(self):
        row, blob = s.failed_job(self.sdk, self.jobs, self.artifacts)
        self.assertEqual(row, self.job)
        self.assertEqual(blob["name"], "observation-timing-1")
        for field, value in (
            ("conclusion", "success"),
            ("run_attempt", 2),
            ("run_id", 1),
            ("head_sha", originals.REV),
            ("steps", [{"name": "setup", "conclusion": "failure"}]),
        ):
            old = self.job[field]
            self.job[field] = value
            with self.subTest(field), self.assertRaises(ValueError):
                s.failed_job(self.sdk, self.jobs, self.artifacts)
            self.job[field] = old
        altered = copy.deepcopy(self.artifacts)
        for item in altered["artifacts"]:
            item["workflow_run"]["id"] = 1
        with self.assertRaises(ValueError):
            s.failed_job(self.sdk, self.jobs, altered)

    def test_assignment(self):
        _, ref = s.failed_job(self.sdk, self.jobs, self.artifacts)
        assignment = {
            "source": self.job["head_sha"],
            "format": s.FORMAT,
            "sdk": self.sdk,
            "failure": self.classify(),
            "published": self.published,
            "artifact": ref,
        }
        self.assertEqual(s.check(assignment), self.sdk)
        q.public(assignment)
        for extra in (
            {"override": True},
            {"format": "other"},
            {"published": {"id": 12}},
        ):
            with self.subTest(extra), self.assertRaises(ValueError):
                s.check({**assignment, **extra})

    def test_read_only_workflow(self):
        flow = yaml.load((q.REPO / s.FLOW).read_text(), Loader=yaml.BaseLoader)
        self.assertEqual(flow["permissions"], {"actions": "read", "contents": "read"})
        self.assertEqual(
            flow["on"], {"push": {"branches": [s.REF.removeprefix("refs/heads/")]}}
        )
        self.assertEqual(set(flow["jobs"]), {"timing"})
        task = flow["jobs"]["timing"]
        self.assertIn("github.run_attempt == 1", task["if"])
        self.assertEqual(task["runs-on"], "ubuntu-24.04")
        self.assertEqual(
            [x.get("run") for x in task["steps"] if x.get("env")],
            ["python3 -IB toolchain/release/supplement.py fetch"],
        )
        self.assertEqual(task["steps"][0]["with"]["persist-credentials"], "false")
        for x in task["steps"]:
            if "uses" in x:
                self.assertRegex(
                    x["uses"], r"^actions/(checkout|upload-artifact)@[a-f0-9]{40}$"
                )


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
