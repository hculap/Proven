"""Inert negative controls only. Never invoke a supplied application or create a review."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE.parents[2]))

from toolchain.trials.judge import run
from toolchain.trials.judge.records import decode, digest, read, sha, tree, write

WRONG = digest(b"intentionally missing")


def refusal():
    return {
        "format": "proven.oracle.request.v1",
        "task": "AI08",
        "arm": "A",
        "trial": "0" * 32,
        "project": "controls-api",
        "runId": "refusal-only",
        "planSha256": WRONG,
        "sdkLockSha256": WRONG,
        "driverSha256": run.pins()["driverSha256"],
        "evaluatorSha256": run.GENERAL_PIN,
        "evidenceSha256": WRONG,
        "policySha256": run.POLICIES["A"],
    }


class Refusals(unittest.TestCase):
    def test_hashes(self):
        actual = run.pins()
        self.assertEqual(
            actual["evaluatorSha256"],
            subprocess.check_output(
                [sys.executable, "-IBS", run.GENERAL / "run.py", "--pin"], env={}
            )
            .decode()
            .strip(),
        )
        for arm, expected in run.POLICIES.items():
            self.assertEqual(
                sha(run.TRUSTED / "tests/trials/frozen/AI08" / arm / "policy.json"),
                expected,
            )
        self.assertEqual(
            sha(run.TRUSTED / "tests/contract/reference/extension.openapi.json"),
            run.EXTENSION_OAS,
        )
        self.assertEqual(len(set(actual.values())), 3)

    def test_assignment(self):
        cfg = refusal()
        run.validate(cfg, cfg["runId"])
        for key, wrong in (
            ("planSha256", None),
            ("arm", "C"),
            ("policySha256", run.POLICIES["C"]),
            ("trial", "../another"),
            ("runId", "other"),
            ("elfSha256", WRONG),
            ("project", "unapproved"),
            ("evaluatorSha256", run.WIRE_PIN),
            ("task", "AI07"),
            ("argv", []),
        ):
            with self.subTest(key=key), self.assertRaises((ValueError, KeyError)):
                run.validate({**cfg, key: wrong}, cfg["runId"])
        with self.assertRaisesRegex(ValueError, "cannot launch"):
            run.invocation(
                cfg, Path("/work/guest/controls-api"), None, Path("/result/judge")
            )

    def test_duplicate_diagnostic_builds_refused(self):
        cfg = refusal()
        del cfg["evidenceSha256"], cfg["policySha256"]
        cfg.update(
            task="T13",
            arm="T13",
            project="inventory",
            reportSha256=WRONG,
            strictRecordSha256=WRONG,
            elfSha256=WRONG,
            openapiSha256=run.EXTENSION_OAS,
            evaluatorSha256=run.WIRE_PIN,
        )
        run.validate(cfg, cfg["runId"])
        for bad in (
            {"pressureSha256": WRONG},
            {"pressureSha256": WRONG, "instrumentedSha256": WRONG},
        ):
            with self.assertRaises(ValueError):
                run.validate(dict(cfg, diagnostics=bad), cfg["runId"])
        with self.assertRaisesRegex(ValueError, "projected extension path"):
            run.active_run(cfg, Path("/work/guest/inventory"), None)

    def test_indirect_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a").write_bytes(b"inert")
            os.link(d / "a", d / "b")
            with self.assertRaises(ValueError):
                tree(d)
            (d / "b").unlink()
            (d / "b").symlink_to("a")
            with self.assertRaises(ValueError):
                tree(d)
            (d / "b").unlink()
            (d / "a").unlink()
            (d / "__pycache__").mkdir()
            with self.assertRaises(ValueError):
                run.modules(d, True)
        with self.assertRaises(ValueError):
            decode(b'{"sha":0,"sha":1}')

    def test_real_evaluator_rejects_missing_review_and_detects_log_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            bundle = out / "empty"
            bundle.mkdir()
            (bundle / "answer.txt").write_bytes(b"No submission")
            write(bundle / "review.json", {})
            meta = {"task": "AI03", "arm": "B", "runId": "rejection"}
            write(
                bundle / "index.json", dict(meta, schemaVersion=1, files=tree(bundle))
            )
            pin = sha(bundle / "index.json")
            process = subprocess.run(
                [
                    sys.executable,
                    "-IBS",
                    run.GENERAL / "run.py",
                    "AI03",
                    "--run-id",
                    "rejection",
                    "--arm",
                    "B",
                    "--output",
                    out / "oracle",
                    "--evidence",
                    bundle,
                    "--evidence-sha256",
                    pin,
                ],
                capture_output=True,
                check=False,
                env={},
            )
            self.assertEqual(process.returncode, 5)
            (out / "stdout").write_bytes(process.stdout)
            cfg = dict(meta, evaluatorSha256=run.GENERAL_PIN)
            self.assertEqual(run.reviewed_output(out, cfg, 5, pin)["status"], "FAIL")
            with self.assertRaises(ValueError):
                run.reviewed_output(out, cfg, 0, pin)
            (out / "oracle/events.jsonl").write_bytes(b"edited")
            with self.assertRaises(ValueError):
                run.reviewed_output(out, cfg, 5, pin)

    @unittest.skipUnless(
        shutil.which("bwrap") and os.geteuid(), "non-root bubblewrap required"
    )
    def test_empty_offline_guest_refuses_before_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = [
                "bwrap",
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
            ]
            for name in ("bin", "lib", "lib64"):
                if Path("/usr", name).is_dir():
                    args += ["--symlink", "usr/" + name, "/" + name]
            for name in ("result", "trusted", "operator", "sdk"):
                (root / name).mkdir()
                args += [
                    "--bind" if name == "result" else "--ro-bind",
                    root / name,
                    "/" + name,
                ]
            for directory in (HERE, run.GENERAL):
                dest = root / "trusted" / directory.relative_to(run.TRUSTED)
                dest.mkdir(parents=True)
                for file in directory.glob("*.py"):
                    if not file.name.startswith("test_"):
                        shutil.copyfile(file, dest / file.name)
            (root / "sdk/sdk.lock.json").write_bytes(b"wrong sdk")
            cfg = root / "operator/judge.json"
            write(cfg, refusal())
            args += [
                "/usr/bin/python3",
                "-IBS",
                "/trusted/toolchain/trials/judge/run.py",
                "--config",
                "/operator/judge.json",
                "--config-sha256",
                sha(cfg),
                "--run-id",
                "refusal-only",
                "--output",
                "/result/judge",
            ]
            proc = subprocess.run(args, check=False, capture_output=True)
            self.assertEqual(proc.returncode, 3, proc.stderr)
            denied = read(root / "result/judge/result.json")
            self.assertEqual(denied, decode(proc.stdout))
            self.assertEqual(denied["status"], "REFUSED")
            self.assertFalse(denied["logs"])


if __name__ == "__main__":
    unittest.main()
