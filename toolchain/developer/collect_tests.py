"""Offline hostile-input tests for the read-only developer capture reader."""

import io
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import collect as c


def fixture(lane, failed=False):
    a = SimpleNamespace(
        control="a" * 40,
        lane=lane,
        job=7,
        run=77,
        source="b" * 40,
        workflow_sha256="e" * 64,
        request_sha256="f" * 64,
    )
    spec = c.layout(lane)
    pilot = lane in c.PILOT
    content = c.PILOT_STEPS if pilot else c.SIGNED_STEPS
    steps = ("Set up job", c.CHECKOUT, *content, "Post " + c.CHECKOUT, "Complete job")
    when = "2026-12-21T11:04:46Z"
    history = [
        {
            "name": name,
            "number": i + 1,
            "status": "completed",
            "started_at": when,
            "completed_at": when,
            "conclusion": "success",
        }
        for i, name in enumerate(steps)
    ]
    if failed:
        history[7 if pilot else 5]["conclusion"] = "failure"
    choice = "failure" if failed else "success"
    condition = {
        "status": "completed",
        "conclusion": choice,
        "head_sha": a.control,
        "run_attempt": 1,
        "head_branch": spec["branch"],
    }
    job = {
        **condition,
        "run_id": a.run,
        "id": a.job,
        "name": spec["job"],
        "runner_group_name": "GitHub Actions",
        "started_at": when,
        "completed_at": when,
        "labels": ["ubuntu-24.04"],
        "steps": history,
    }
    actor = {"login": "hculap", "id": c.OWNER_ID}
    repo = {"full_name": c.REPOSITORY, "id": c.REPO_ID, "owner": actor}
    worker = {
        **condition,
        "repository": repo,
        "head_repository": repo,
        "actor": actor,
        "triggering_actor": actor,
        "id": a.run,
        "head_commit": {"id": a.control},
        "event": "push",
        "path": spec["workflow"],
    }
    link = {
        "repository_id": c.REPO_ID,
        "head_repository_id": c.REPO_ID,
        "head_sha": a.control,
        "id": a.run,
        "head_branch": spec["branch"],
    }
    lanes = c.PILOT if pilot else c.SUITES
    artifacts = [
        {
            "name": c.layout(name)["artifact"],
            "id": 20 + i,
            "digest": "sha256:" + "d" * 64,
            "expired": False,
            "workflow_run": link,
            "size_in_bytes": 4000,
        }
        for i, name in enumerate(lanes)
    ]
    jobs = [job]
    if not pilot:
        jobs.extend(
            {**job, "name": c.layout(v)["job"], "id": 100 + i}
            for i, v in enumerate(lanes)
            if v != lane
        )
    commit = {
        "sha": a.control,
        "tree": {"sha": "c" * 40},
        "parents": [{"sha": a.source}],
    }
    return (
        a,
        {"tree": "c" * 40, "parents": [a.source]},
        {
            "commit": commit,
            "job": job,
            "jobs": {"total_count": len(jobs), "jobs": deepcopy(jobs)},
            "run": worker,
            "artifacts": {"total_count": len(artifacts), "artifacts": artifacts},
        },
    )


class Boundaries(unittest.TestCase):
    def test_correct_job_each_lane_and_failed_attempt(self):
        for lane in (*c.PILOT, *c.SUITES):
            for failed in (False, True):
                result = c.verify_host(*fixture(lane, failed))
                self.assertEqual(
                    result["jobConclusion"], "failure" if failed else "success"
                )
                self.assertEqual(result["artifact"]["name"], c.layout(lane)["artifact"])
                self.assertEqual(bool(result["failures"]), failed)

    def test_actor_attempt_tree_branch_and_zip_link_are_independent(self):
        a, local, original = fixture("quick")
        for path, wrong in (
            (("run", "actor", "login"), "different"),
            (("run", "triggering_actor", "id"), 5),
            (("run", "head_branch"), "ci/proven-developer"),
            (("run", "run_attempt"), 2),
            (("run", "status"), "in_progress"),
            (("commit", "tree", "sha"), "8" * 40),
            (("commit", "parents", 0, "sha"), "9" * 40),
            (("jobs", "jobs", 0, "steps", 2, "name"), "altered"),
            (("jobs", "jobs", 0, "run_id"), 5),
            (("job", "id"), 999),
            (("artifacts", "total_count"), 3),
            (("artifacts", "artifacts", 0, "workflow_run", "head_sha"), "9" * 40),
            (("artifacts", "artifacts", 0, "size_in_bytes"), c.MAX_ZIP + 1),
            (("artifacts", "artifacts", 0, "expired"), True),
            (("artifacts", "artifacts", 1, "id"), 20),
        ):
            meta = deepcopy(original)
            node = meta
            for part in path[:-1]:
                node = node[part]
            node[path[-1]] = wrong
            with self.assertRaises(ValueError, msg=str(path)):
                c.verify_host(a, local, meta)

    def test_failed_step_cannot_be_hidden_by_green_conclusion(self):
        a, _, meta = fixture("full")
        job = meta["job"]
        job["steps"][7]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            c.steps(job, a.lane)
        job["conclusion"] = "failure"
        self.assertEqual(c.steps(job, a.lane), [c.PILOT_STEPS[5]])
        job["steps"][10]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            c.steps(job, "full")
        self.assertTrue(c.steps(job, "quick"))

    def test_signed_suite_marker_and_sdk_root(self):
        args, _, _ = fixture("checks")
        sdk = {
            "format": "proven.operator.sdk.v1",
            "signed": True,
            "identity": {"revision": "c" * 40},
            "release": {
                "format": "proven.operator.release.v1",
                "authority": {"policy": {"sourceRevision": "c" * 40}},
            },
        }
        args.sdk_sha256 = c.digest(c.canonical(sdk))
        obj = {
            "format": "proven.developer.request.v1",
            "source": args.source,
            "sdkSha256": args.sdk_sha256,
            "sdk": sdk,
            "workflowSha256": args.workflow_sha256,
            "suites": list(c.SUITES),
        }
        args.request_sha256 = c.digest(c.canonical(obj))
        self.assertEqual(
            c.validate_request(args, c.canonical(obj))["sdkRevision"], "c" * 40
        )
        for wrong in (
            {"source": "d" * 40},
            {"sdkSha256": "a" * 64},
            {"sdk": {**sdk, "signed": False}},
            {"suites": list(reversed(c.SUITES))},
            {"added": "grant"},
        ):
            raw = c.canonical({**obj, **wrong})
            args.request_sha256 = c.digest(raw)
            with self.assertRaises(ValueError):
                c.validate_request(args, raw)

    def test_distinct_marker_and_unedited_signed_host(self):
        a, _, _ = fixture("quick")
        a.source = None
        a.sdk_sha256 = None
        a.request_sha256 = c.digest(b"checks 1\n")
        self.assertEqual(c.validate_request(a, b"checks 1\n")["number"], 1)
        with self.assertRaises(ValueError):
            c.validate_request(a, b"checks 2\n")
        paths = dict.fromkeys(
            c.FROZEN | {k + "marker" for k in c.TREES}, ("100644", "a" * 40)
        )
        c.compare_signed(paths, paths)
        for changed in (
            "tools/proven/another",
            "tests/sdk/developer/marker",
            "release/install.sh",
        ):
            with self.assertRaises(ValueError):
                c.compare_signed({**paths, changed: ("100644", "b" * 40)}, paths)


def tape(rows, listing=None, stem="pilot"):
    memory = io.BytesIO()
    if listing is None:
        listing = b"".join(
            f"{c.digest(content)}  {key}\n".encode() for key, content in rows
        )
    with tarfile.open(fileobj=memory, mode="w", format=tarfile.GNU_FORMAT) as stream:
        for key, content in [*rows, (stem + ".sha256", listing)]:
            row = tarfile.TarInfo(key)
            row.size = len(content)
            row.mode = 0o777
            stream.addfile(row, io.BytesIO(content))
    return memory.getvalue()


class Archive(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.key = "developer-pilot/evidence/result/session.json"
        self.expanded = (
            "developer-pilot/state/checks/guest/cache/proven/"
            + "c" * 64
            + "/development/long/path/state/theorem.cache"
        )
        self.counter = 0

    def read(self, raw, lane="full"):
        self.counter += 1
        self.checked = self.root / str(self.counter)
        return c.scan(io.BytesIO(raw), self.checked, lane)

    def archive(self, key, content, other=None):
        self.counter += 1
        path = self.root / f"{self.counter}.zip"
        with zipfile.ZipFile(path, "x") as archive:
            archive.writestr(key, content)
            if other:
                archive.writestr(other, b"second")
        return path, {
            "size_in_bytes": path.stat().st_size,
            "digest": "sha256:" + c.sha(path),
        }

    def test_one_authenticated_zip_and_closed_nonexecutable_records(self):
        target = self.root / "pilot.tar.zst"
        raw = tape([(self.key, b"a"), (self.expanded, b"measured")])
        packed = subprocess.check_output(["/usr/bin/zstd", "-qc"], input=raw)
        archive, meta = self.archive(target.name, packed)
        self.assertEqual(c.unzip(archive, meta, target), c.digest(packed))
        dest = self.root / "verified"
        files, result = c.unpack(target, dest, "full")
        self.assertEqual(
            files, {self.key: c.digest(b"a"), self.expanded: c.digest(b"measured")}
        )
        self.assertEqual(result["files"], 2)
        self.assertEqual(c.sha(dest / "pilot.sha256"), result["manifestSha256"])
        self.assertFalse((dest / self.key).stat().st_mode & 0o111)

    def test_zip_reader_blocks_wrong_name_extra_member_and_changed_digest(self):
        target = self.root / "pilot.tar.zst"
        for key, other in (("../pilot.tar.zst", None), (target.name, "another")):
            path, meta = self.archive(key, b"x", other)
            with self.assertRaises(ValueError):
                c.unzip(path, meta, target)
        path, meta = self.archive(target.name, b"x")
        meta["digest"] = "sha256:" + "0" * 64
        with self.assertRaises(ValueError):
            c.unzip(path, meta, target)
        self.assertFalse(target.exists())

    def test_gnu_long_names_from_actual_tar(self):
        data = self.root / self.expanded
        data.parent.mkdir(parents=True)
        data.write_bytes(b"theorems")
        (self.root / "pilot.sha256").write_text(f"{c.sha(data)}  {self.expanded}\n")
        raw = subprocess.check_output(
            [
                "/usr/bin/tar",
                "--hard-dereference",
                "-cf",
                "-",
                self.expanded,
                "pilot.sha256",
            ],
            cwd=self.root,
        )
        self.assertEqual(self.read(raw)[0], {self.expanded: c.sha(data)})

    def test_checksum_missing_extra_mixed_and_repeated(self):
        line = f"{c.digest(b'x')}  {self.key}\n".encode()
        for bad in (
            b"",
            line[:-1],
            line + line,
            line.replace(b"  ", b" *"),
            line.replace(b"session", b"session2"),
        ):
            with self.assertRaises(ValueError):
                self.read(tape([(self.key, b"x")], bad))
        with self.assertRaises(ValueError):
            self.read(tape([(self.key, b"y")], line))

    def test_reject_unsafe_names_other_lanes_and_unreviewed_state(self):
        for name in (
            "developer-pilot/evidence//other",
            "/developer-pilot/evidence/root",
            "developer-pilot/evidence/../outside",
            "developer-pilot/evidence/./alias",
            "developer-pilot/evidence/escaped\\key",
            "developer-pilot/state/controller/checker/ids/22",
            "developer-pilot/state/controller/checker/requests/123/work/unexpected",
            "developer-pilot/state/guest/home/.config",
            "developer/evidence/inputs.sha256",
        ):
            with self.assertRaises(ValueError):
                self.read(tape([(name, b"")]))
        for name in (
            self.expanded,
            "developer-pilot/evidence/controls/plan.json",
            "developer-pilot/evidence/sdk.lock.json",
        ):
            with self.assertRaises(ValueError):
                self.read(tape([(name, b"")], stem="pilot-quick"), "quick")

    def test_aliases_links_padding_limits_and_second_tape(self):
        valid = tape([(self.key, b"x")])
        for kind in (
            tarfile.LNKTYPE,
            tarfile.SYMTYPE,
            tarfile.FIFOTYPE,
            tarfile.CHRTYPE,
            tarfile.DIRTYPE,
            tarfile.XHDTYPE,
        ):
            info = tarfile.TarInfo(self.key)
            info.type = kind
            info.linkname = "elsewhere"
            with self.assertRaises(ValueError):
                self.read(info.tobuf() + valid[512:])
        for raw in (
            tape([(self.key, b""), (self.key, b"")]),
            valid[:515],
            valid + valid,
            valid[:513] + b"x" + valid[514:],
        ):
            with self.assertRaises(ValueError):
                self.read(raw)
        with patch.object(c, "MAX_FILE", 0), self.assertRaises(ValueError):
            self.read(valid)

    def test_checker_must_be_closed_and_content_addressed(self):
        path = "developer/state/controller/checker/requests/12/"
        (self.root / path).mkdir(parents=True)
        challenge = {"request": 12, "nonce": 7}
        values = {
            "session.json": {
                "challenge": challenge,
                "version": 1,
                "stage": "display",
                "operatorUnixMicros": 350,
                "timeoutMicros": 6,
                "checker": dict.fromkeys(
                    ("binding", "compiler", "verdictAction", "publishAction", "elf"),
                    "a" * 64,
                ),
            },
            "invocation.json": {
                key: {} for key in ("authority", "proposal", "trusted", "observed")
            },
            "identities.json": [],
            "process.json": {
                "elapsedMicros": 1,
                "exit": 0,
                "signal": None,
                "failure": None,
                "sent": 2,
            },
        }
        entries = {
            k: c.store(self.root / path / k, c.canonical(value))
            for k, value in values.items()
        }
        for key in ("stdin", "stdout", "stderr"):
            entries[key] = c.store(
                self.root / path / key, b"" if key == "stderr" else b"1\n"
            )
        files = {path + k: v for k, v in entries.items()}
        with self.assertRaises(ValueError):
            c.terminal_records(self.root, files)

        final = {
            "status": "consumed",
            "challenge": challenge,
            "failure": None,
            "files": entries,
        }
        files[path + "final.json"] = c.store(
            self.root / path / "final.json", c.canonical(final)
        )
        self.assertEqual(
            c.terminal_records(self.root, files)["closedCheckerRecords"], 1
        )
        files[path + "stdin"] = c.digest(b"x")
        with self.assertRaises(ValueError):
            c.terminal_records(self.root, files)

    def test_denies_unapproved_fields_and_live_authorization_material(self):
        private = self.root / "session.json"
        private.write_bytes(
            c.canonical({"challenge": {}, "newState": "not exportable"})
        )
        with self.assertRaises(ValueError):
            c.checker_types(self.root, {}, ["session.json"])
        private.write_bytes(c.canonical({"field": "Bearer example"}))
        with self.assertRaises(ValueError):
            c.public_record(private)
        (self.root / "stdin").write_bytes(b"not a numeric capture\n")
        with self.assertRaises(ValueError):
            c.checker_types(self.root, {}, ["stdin"])

    def test_open_background_is_not_public(self):
        folder = "developer/state/controller/background/"
        path = folder + "p-" + "a" * 32 + ".json"
        (self.root / folder).mkdir(parents=True)
        value = {"jobId": "p-" + "a" * 32, "phase": "QUEUED", "challenge": "0" * 64}
        files = {path: c.store(self.root / path, c.canonical(value))}
        with self.assertRaises(ValueError):
            c.terminal_records(self.root, files)


if __name__ == "__main__":
    unittest.main()
