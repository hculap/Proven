"""Synthetic transport rejection tests. No SDK or verifiers are launched."""

import os
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import observe as observer
import retired
from observe import c, control, worker

from toolchain.trials.channel import Refusal

# The signed installation code has a different top-level collect module.
with patch.dict(sys.modules, {"collect": c}):
    from toolchain.developer.collect_tests import fixture as developer_fixture


def fixture(lane, failed=False):
    a, _, meta = developer_fixture(lane, failed)
    branch = "ci/proven-developer-faults"
    meta["run"].update(head_branch=branch, path=control.WORKFLOW)
    roster = meta["jobs"]["jobs"]
    roster[:] = [job for job in roster if job["name"] != "developer (checks)"]
    meta["jobs"]["total_count"] = len(roster)
    for job in [meta["job"], *roster]:
        job.update(
            head_branch=branch, name=job["name"].replace("developer ", "controls ")
        )
        job["steps"][5]["name"] = "Check rejection and intact controls"
    artifacts = meta["artifacts"]["artifacts"]
    artifacts[:] = [row for row in artifacts if row["name"] != "developer-checks-1"]
    meta["artifacts"]["total_count"] = len(artifacts)
    for row in artifacts:
        row["workflow_run"]["head_branch"] = branch
        row["name"] = row["name"].replace("developer-", "developer-faults-")
    return a, meta


class Control(unittest.TestCase):
    def hosted(self, a, meta):
        with patch.object(observer, "git", return_value=b"c" * 40 + b"\n"):
            return observer.hosted(a, meta, [a.source])

    def test_completed_and_failed_are_distinct(self):
        for lane in ("strict", "background", "dev"):
            for failed in (False, True):
                row = self.hosted(*fixture(lane, failed))
                self.assertEqual(
                    row["jobConclusion"], "failure" if failed else "success"
                )
                self.assertEqual(bool(row["failures"]), failed)
                self.assertEqual(row["artifact"]["name"], f"developer-faults-{lane}-1")

    def test_operator_observation_requires_every_negative_layer(self):
        release = {
            "source": {"revision": "d" * 40},
            "cliSha256": "a" * 64,
            "sdkLockSha256": "b" * 64,
        }
        sdk = {
            "identity": release["source"],
            "cliSha256": "a" * 64,
            "sdkLockSha256": "b" * 64,
        }
        for lane, (total, mounts, losses) in worker.MATRIX.items():
            cases = {
                "format": "proven.decision.development.replay.v1",
                "suite": lane,
                "releaseCredit": False,
                "status": "OBSERVED",
                "release": release,
                "cases": total,
                "mountRefusals": mounts,
                "lost": losses,
                "stages": worker.STAGES[lane],
                "consumed": {"dev": 28, "background": 82, "strict": 35}[lane],
            }
            worker.matrix(cases, lane, sdk)
            for key, bad in (
                ("lost", losses[::-1]),
                ("mountRefusals", mounts - 1),
                ("stages", {}),
                ("consumed", 0),
                ("cases", total - 1),
                ("status", "PASS"),
                ("releaseCredit", True),
            ):
                with self.assertRaises(ValueError):
                    worker.matrix(cases | {key: bad}, lane, sdk)

    def test_mixed_or_repeated_history_never_accepted(self):
        a, meta = fixture("dev")
        for path, value in (
            (("run", "run_attempt"), 2),
            (("run", "path"), control.assignment.WORKFLOW),
            (("run", "actor", "login"), "contributor"),
            (("commit", "parents", 0, "sha"), "c" * 40),
            (("commit", "tree", "sha"), "b" * 40),
            (("jobs", "jobs", 0, "head_sha"), "d" * 40),
            (("jobs", "jobs", 0, "name"), "controls (checks)"),
            (("jobs", "jobs", 1, "id"), a.job),
            (("job", "steps", 5, "conclusion"), "skipped"),
            (("artifacts", "artifacts", 0, "name"), "developer-dev-1"),
            (("artifacts", "artifacts", 0, "workflow_run", "id"), 987),
            (("artifacts", "total_count"), 4),
        ):
            with self.subTest(path=path):
                bad = deepcopy(meta)
                node = bad
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
                with self.assertRaises((Refusal, ValueError, RuntimeError)):
                    self.hosted(a, bad)

    def test_missing_or_different_observer(self):
        sdk = (control.REPO / "docs/evidence/sdk-r9/descriptor.json").read_bytes()
        pin = "6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3"
        signed = {"sdk": control.assignment.installed.descriptor(sdk, pin)}
        source = "1" * 40
        paths = [
            control.WORKFLOW,
            *control.SUPPORT,
            *(
                control.HOST + k
                for k in (
                    "control.py",
                    "worker.py",
                    "retired.py",
                    "test_controls.py",
                    "observe.py",
                    "seal.sh",
                )
            ),
            *(
                control.GUEST + k
                for k in (
                    "guest.sh",
                    "mounts.py",
                    "cases.py",
                    "control.py",
                    "records.py",
                    "run.py",
                    "audit.py",
                    "test_offline.py",
                )
            ),
        ]
        files = dict.fromkeys(paths, ("100644", "a" * 40))

        def evaluate(entries):
            with (
                patch.object(control.assignment, "request", return_value=signed),
                patch.object(control, "inventory", side_effect=[entries, files]),
                patch.object(control, "git", return_value=b"data"),
            ):
                return control.request(source, sdk, pin)

        self.assertEqual(evaluate(files)["suites"], ["dev", "background", "strict"])
        for missing in paths:
            with self.assertRaises(Refusal):
                evaluate({k: v for k, v in files.items() if k != missing})
        for path in (
            control.WORKFLOW,
            control.GUEST + "guest.sh",
            control.SUPPORT[0],
            control.POLICY,
        ):
            with self.assertRaises(Refusal):
                evaluate({**files, path: ("120000", "b" * 40)})

    def test_different_clean_or_changed_observer(self):
        a, _ = fixture("background")
        for head, changes in (
            ("c" * 40, b""),
            (a.source, b" M tests/sdk/developer/authorizations.py\n"),
            (a.source, b"?? toolchain/install-checks/unknown.py\n"),
        ):
            with (
                patch.object(observer, "git", side_effect=[head.encode(), changes]),
                self.assertRaisesRegex(Refusal, "clean checkout"),
            ):
                observer.source(a)

    def test_faults_cannot_fill_signed_timing_suites(self):
        self.assertNotEqual(control.POLICY, control.assignment.POLICY)
        self.assertNotEqual(control.WORKFLOW, control.assignment.WORKFLOW)
        self.assertNotEqual(control.REF, control.assignment.REF)
        with self.assertRaises(ValueError):
            worker.audit_argv(Path("/ev"), Path("/state"), "checks")

    def test_failure_retains_only_closed_requests(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work).resolve()
            evidence = base / "evidence"
            evidence.mkdir()
            key = "a" * 64
            requests = base / "state/guest/cache/proven" / key / "checker/requests"
            for n in range(1, 12):
                folder = requests / str(n)
                folder.mkdir(parents=True)
                if n != 9:
                    (folder / "work").mkdir()
                if n == 10:
                    (folder / "work/pending").touch()
                if n == 11:
                    (folder / "work").rmdir()
                    (folder / "work").symlink_to(requests / "1/work")
                challenge = {"request": n, "nonce": 4}
                rec = {
                    "challenge": challenge,
                    "status": "consumed",
                    "failure": None,
                    "files": {},
                }
                for name in retired.CHECKER:
                    payload = c.canonical({"challenge": challenge})
                    (folder / name).write_bytes(payload)
                    rec["files"][name] = c.digest(payload)
                if n == 2:
                    rec.update(
                        status="refused",
                        failure={
                            "kind": {"cause": "storage"},
                            "message": "missing checker trace file",
                            "request": n,
                        },
                    )
                    (folder / "stdout").rename(folder / "lost-stdout")
                if n == 3:
                    continue
                if n == 4:
                    rec["status"] = "pending"
                if n == 5:
                    (folder / "stdin").write_bytes(b"changed")
                if n == 6:
                    (folder / "worker.json").touch()
                if n == 7:
                    (folder / "stderr").unlink()
                    (folder / "stderr").symlink_to(folder / "stdout")
                if n == 8:
                    rec["challenge"] = {"request": 8, "nonce": 7}
                (folder / "final.json").write_bytes(c.canonical(rec))
            retired.retain(base)
            saved = evidence / "failed-terminal" / key
            self.assertEqual(sorted(os.listdir(saved)), ["1", "2"])
            self.assertEqual(
                sorted(os.listdir(saved / "1")),
                sorted(retired.CHECKER | {"final.json"}),
            )
            self.assertTrue((saved / "2/lost-stdout").is_file())
            self.assertFalse((saved / "2/stdout").exists())

    def test_seal_limits_state_and_rejects_reuse(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "out"

            def write(name):
                target = folder / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"fixture")
                return target

            keep = [
                "developer/evidence/result/journal/event.json",
                "developer/state/guest/my-api/out/p-123/test.json",
            ]
            # The live cache never leaves the guest.
            hidden = write(
                "developer/state/guest/cache/proven/key/background/active.json"
            )
            for name in keep:
                write(name)
            (folder / "developer/evidence/symlink").symlink_to(hidden)

            def run():
                return subprocess.run(
                    ["/bin/bash", HERE / "seal.sh"],
                    cwd=work,
                    env={"PATH": "/usr/bin:/bin"},
                    capture_output=True,
                    check=False,
                ).returncode

            self.assertEqual(run(), 0)
            rows, summary = c.unpack(
                folder / "developer.tar.zst", Path(work) / "checked", "dev"
            )
            self.assertEqual(sorted(rows), keep)
            self.assertEqual(summary["files"], 2)
            self.assertNotEqual(run(), 0)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
