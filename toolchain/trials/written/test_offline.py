"""Private, inert transport tests. No trial, approval, worker, grant, network or commit."""

import base64
import io
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[3]))
    __package__ = "toolchain.trials.written"

from toolchain.trials.channel import canonical, identity, write_once
from toolchain.trials.judge.records import decode, digest, tree

from . import collect, outputs, queue, runtime

TRIAL = "1" * 32
SDK = digest(b"INERT SDK ID ONLY")
LOCK = canonical(
    {
        "format": 1,
        "target": "INERT",
        "origin": {},
        "entries": {"bin/proven-prepare": {}, "share/checker/program": {}},
    }
)
HELD = digest(LOCK)


def fixture(task="AI07", **extra):
    """Transport only. The written review is deliberately invalid and must fail."""
    tags = {"task": task, "runId": TRIAL}
    body = "INERT PRIVATE CONTENT"
    pin = digest(body.encode())
    fields = (
        {
            "executable": False,
            "operationId": "unused",
            "route": "unused",
            "witnesses": [],
        }
        if task == "AI03"
        else {"witness": 1}
    )
    files = {
        "answer.txt": body,
        "review.json": canonical(
            {
                **tags,
                "reviewer": "fixture-only",
                "answerSha256": pin,
                "decision": "DECLINED",
                "findings": {},
                **fields,
            }
        ).decode(),
    }
    if task != "AI03":
        files["activity.json"] = canonical(
            {
                **tags,
                "before": {},
                "after": {},
                "complete": False,
                "lost": 2,
                "events": [{"id": "stop", "trace": "traces/stop.json"}],
            }
        ).decode()
        files["traces/stop.json"] = canonical(
            {
                **tags,
                "id": "stop",
                "accepted": False,
                "launches": [],
                "binding": {"answerSha256": pin},
            }
        ).decode()
    files.update(extra)
    pins = {k: digest(v.encode()) for k, v in files.items()}
    files["index.json"] = canonical(
        {"schemaVersion": 1, "arm": "B", **tags, "files": pins}
    ).decode()
    plan = canonical(
        {
            **{k: pin for k in queue.COMMON.split() if k.endswith("Sha256")},
            **tags,
            "format": "proven.conduct.v1",
            "arm": "B",
            "sourceSha256": identity({}),
            "trial": TRIAL,
            "sdkSha256": SDK,
            "sdkLockSha256": HELD,
            "reviewer": "fixture-only",
            "executionReviewer": "unapproved-test",
            "evidenceSha256": digest(files["index.json"].encode()),
            "policySha256": None,
            "activitySha256": pins.get("activity.json"),
        }
    )
    return {
        "conductSha256": digest(plan),
        "files": {
            "conduct.json": plan.decode(),
            **{"evidence/" + k: v for k, v in files.items()},
        },
    }


def packed(case=None):
    return {
        "format": "proven.written.queue.v1",
        "source": "2" * 40,
        "previous": None,
        "sdkSha256": SDK,
        "sdkLockSha256": HELD,
        "lockZlib": base64.b64encode(zlib.compress(LOCK)).decode(),
        "trials": {TRIAL: case or fixture()},
    }


def zipped(payload, name="worker.json"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr(name, payload)
    raw = buf.getvalue()
    return raw, {"size_in_bytes": len(raw), "digest": "sha256:" + digest(raw)}


class Offline(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.case = fixture()
        self.obj, self.requests, _ = queue.parse(canonical(packed(self.case)))
        self.req = self.requests[TRIAL]

    def test_digest_projection(self):
        for task in ("AI03", "AI07"):
            raw = canonical(packed(fixture(task)))
            obj, cfg, lock = queue.parse(raw)
            self.assertEqual(lock, LOCK)
            self.assertEqual(cfg[TRIAL]["task"], task)
            self.assertEqual(
                cfg[TRIAL]["planSha256"], obj["trials"][TRIAL]["conductSha256"]
            )
            self.assertFalse(
                {"elfSha256", "strictRecordSha256", "reportSha256"} & cfg[TRIAL].keys()
            )
            self.assertNotIn(
                b"INERT PRIVATE", canonical(queue.ticket("a" * 40, obj, cfg))
            )

    def test_conduct_pin(self):
        self.case["conductSha256"] = SDK
        with self.assertRaises(ValueError):
            queue.parse(canonical(packed(self.case)))

    def test_mixed_sdk_and_trial(self):
        for key in ("sdkSha256", "sdkLockSha256"):
            with self.assertRaises(ValueError):
                queue.parse(canonical({**self.obj, key: "f" * 64}))
        with self.assertRaises(ValueError):
            queue.parse(canonical({**self.obj, "trials": {"f" * 32: self.case}}))

    def test_reject_executable_tasks_and_delegation(self):
        for key in [
            "project/api.toml",
            "proof.json",
            "issuer",
            "judge.json",
            "../outside",
            "config.json",
        ]:
            with self.assertRaises(ValueError):
                queue.parse(canonical(packed(fixture(**{key: "{}"}))))
        with self.assertRaises(ValueError):
            queue.parse(canonical(packed(fixture("AI01"))))
        with self.assertRaises(ValueError):
            queue.parse(canonical({**self.obj, "argv": ["proven", "new"]}))

    def test_refuse_new_bytes(self):
        self.case["files"]["evidence/answer.txt"] += "\n"
        with self.assertRaises(ValueError):
            queue.parse(canonical(packed(self.case)))

    def test_wrong_refusal_policy(self):
        with self.assertRaises((ValueError, KeyError)):
            queue.parse(canonical(packed(fixture("AI08", **{"policy.json": "{}"}))))

    def test_conflict_id(self):
        trace = decode(self.case["files"]["evidence/traces/stop.json"].encode())
        for edit in [
            {"id": "written"},
            {"launches": [{}]},
            {"binding": {"answerSha256": SDK}},
        ]:
            with self.assertRaises(ValueError):
                queue.parse(
                    canonical(
                        packed(
                            fixture(
                                **{
                                    "traces/stop.json": canonical(
                                        {**trace, **edit}
                                    ).decode()
                                }
                            )
                        )
                    )
                )

    def test_private_data(self):
        with self.assertRaises(ValueError):
            queue.parse(canonical(packed(fixture(**{"answer.txt": "Bearer INERT"}))))

    def test_symlink_hardlink_and_modes(self):
        clean = self.root / "clean"
        clean.mkdir()
        (clean / "item").write_bytes(b"sample")
        (clean / "alias").symlink_to("item")
        with self.assertRaises(ValueError):
            queue.snapshot(clean)
        (clean / "alias").unlink()
        (clean / "item").chmod(0o700)
        with self.assertRaises(ValueError):
            queue.snapshot(clean)
        (clean / "item").chmod(0o600)
        (clean / "alias").hardlink_to(clean / "item")
        with self.assertRaises(ValueError):
            queue.snapshot(clean)

    def test_lock_limit_and_append(self):
        raw = zlib.compress(LOCK)
        for data in (raw[:-1], raw + b"x", raw + raw):
            with self.assertRaises(ValueError):
                queue.unpack(base64.b64encode(data).decode(), HELD)
        with (
            patch.object(queue, "MAX_LOCK", len(LOCK) - 1),
            self.assertRaises(ValueError),
        ):
            queue.unpack(self.obj["lockZlib"], HELD)

    def test_artifact_envelope(self):
        for name in ("../worker.json", "folder/worker.json", "keys"):
            with self.assertRaises(ValueError):
                collect.worker_bytes(*zipped(b"{}\n", name))
        raw, info = zipped(b"{}\n")
        with self.assertRaises(ValueError):
            collect.worker_bytes(raw, {**info, "digest": "sha256:" + HELD})
        with self.assertRaises(ValueError):
            collect.worker_bytes(*zipped(b"x" * (collect.LIMIT + 1)))

    def test_foreign_attempt_rejected_before_fetch(self):
        run = {"id": 42, "head_sha": "0" * 40}
        with (
            patch.object(collect.artifacts, "api", return_value=run) as api,
            self.assertRaises(ValueError),
        ):
            collect.acquisition(42, {"control": "f" * 40})
        api.assert_called_once()

    def test_incomplete_worker_cannot_publish_outputs(self):
        ticket = queue.ticket("a" * 40, self.obj, self.requests)
        denied = {
            **outputs.outcome(TRIAL, ticket, 42),
            "status": "REFUSED",
            "phase": "guest",
            "image": "ubuntu24",
            "imageVersion": "0000.0",
            "failure": {
                "type": "ValueError",
                "guestLine": 1,
                "controller": [["worker.py", 2]],
            },
            "runtime": None,
            "observed": {},
            "files": None,
            "process": None,
        }
        outputs.verify(denied, TRIAL, ticket, 42)
        for edit in (
            {"status": "PASS"},
            {"files": {}},
            {"image": "other"},
            {"trial": "x"},
        ):
            with self.assertRaises(ValueError):
                outputs.verify({**denied, **edit}, TRIAL, ticket, 42)

    def test_negative_oracle_shape(self):
        """Actual Python record-only oracle, deliberately invalid synthetic review. No guest."""
        logs = self.root / "negative"
        logs.mkdir()
        for name, value in self.case["files"].items():
            write_once(self.root / name, value.encode())
        cfg = self.req
        parts = ["AI07", "--arm", "B", "--run-id", TRIAL]
        proc = subprocess.run(
            [
                sys.executable,
                "-IBS",
                queue.GENERAL / "run.py",
                *parts,
                "--output",
                logs / "oracle",
                "--evidence",
                self.root / "evidence",
                "--evidence-sha256",
                cfg["evidenceSha256"],
            ],
            check=False,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"},
            cwd=self.root,
        )
        self.assertEqual(proc.returncode, 5)
        self.assertEqual(decode(proc.stdout)["reason"], "unconfirmed review")
        write_once(logs / "stdout", proc.stdout)
        write_once(logs / "stderr", proc.stderr)
        # Inert negative wrapper fixture, never retain it as a hosted receipt.
        args = [
            "/usr/bin/python3.12",
            "-IBS",
            "/trusted/tests/trials/oracles/run.py",
            *parts,
            "--output",
            "/result/judge/oracle",
            "--evidence",
            "/operator/evidence",
            "--evidence-sha256",
            cfg["evidenceSha256"],
        ]
        write_once(
            logs / "launch.json",
            canonical(
                {"requestSha256": identity(cfg), "argv": args, "pythonSha256": HELD}
            ),
        )
        write_once(
            logs / "result.json",
            canonical(
                {
                    **cfg,
                    "format": "proven.oracle.result.v1",
                    "scope": "FROZEN_ORACLE_ONLY",
                    "requestSha256": identity(cfg),
                    "elfSha256": None,
                    "openapiSha256": None,
                    "exit": 5,
                    "oracleExit": 5,
                    "status": "FAIL",
                    "logs": tree(logs),
                    "elapsedNs": 1,
                }
            ),
        )
        checked = outputs.transcript(logs, cfg, self.case["files"], 5, HELD)
        self.assertNotIn(b"INERT PRIVATE", canonical(checked))
        with self.assertRaises(ValueError):
            outputs.transcript(logs, cfg, self.case["files"], 5, SDK)
        write_once(logs / "extra", b"denied")
        with self.assertRaises(ValueError):
            outputs.transcript(logs, cfg, self.case["files"], 5, HELD)

    def test_no_privileged_local_stage(self):
        self.assertNotEqual(os.environ.get("GITHUB_ACTIONS"), "true")
        shell = queue.HERE / "guest.sh"
        subprocess.run(["/bin/bash", "-n", shell], check=True)
        self.assertNotIn(b"proven-prepare", shell.read_bytes())

    @unittest.skipUnless(
        Path("/usr/bin/python3.12").is_file() and Path("/usr/bin/dpkg-query").is_file(),
        "requires Ubuntu Python 3.12 installation",
    )
    def test_ubuntu_file_projection_only(self):
        # No chroot, launch of copied interpreter, elevated permissions or guest invocation.
        stage = self.root / "runtime"
        stage.mkdir()
        result = runtime.measure(stage)
        self.assertEqual(result, runtime.measure(None))
        self.assertEqual(result["pythonSha256"], tree(stage)[runtime.PYTHON])
        self.assertEqual(
            [p.name for p in (stage / "usr/bin").iterdir()], ["python3.12"]
        )
        if result["architecture"] == "arm64":
            with self.assertRaises(ValueError):
                runtime.verify(result)


if __name__ == "__main__":
    unittest.main()
