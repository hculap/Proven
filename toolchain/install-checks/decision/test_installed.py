"""Inert inputs to the installed observation reader. No SDK, GitHub or signed result."""

import copy
import hashlib
import io
import os
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import installed as reader
import installed_archive as archive
from installed_calls import frames, loss, mcp, transaction

CONTROL = "a" * 40


def fixture():
    repo = {"id": reader.REPOSITORY, "owner": {"id": reader.OWNER}, "full_name": reader.REPO}
    run = {
        "id": 101,
        "head_sha": CONTROL,
        "head_branch": reader.BRANCH,
        "event": "push",
        "path": reader.ticket.WORKFLOW,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "failure",
        "name": "Installed SDK checker controls",
        "repository": copy.deepcopy(repo),
        "head_repository": repo,
        "actor": {"login": "hculap", "id": reader.OWNER},
        "triggering_actor": {"login": "hculap", "id": reader.OWNER},
    }
    job = {
        "id": 102,
        "run_id": 101,
        "run_attempt": 1,
        "head_sha": CONTROL,
        "head_branch": reader.BRANCH,
        "status": "completed",
        "conclusion": "failure",
        "name": "installed",
        "workflow_name": run["name"],
        "runner_group_name": "GitHub Actions",
        "labels": ["ubuntu-24.04"],
        "started_at": "2020-01-01T10:00:00Z",
        "completed_at": "2020-01-01T11:00:00Z",
        "steps": [
            {
                "number": i,
                "name": name,
                "status": "completed",
                "conclusion": "failure" if i == 5 else "success",
            }
            for i, name in reader.STEPS.items()
        ],
    }
    item = {
        "id": 103,
        "name": "installed-controls-1",
        "expired": False,
        "created_at": "2020-01-01T10:58:00Z",
        "size_in_bytes": 1,
        "digest": "sha256:" + "b" * 64,
        "workflow_run": {
            "id": 101,
            "head_sha": CONTROL,
            "head_branch": reader.BRANCH,
            "repository_id": reader.REPOSITORY,
            "head_repository_id": reader.REPOSITORY,
        },
    }
    return {
        "run": run,
        "jobs": {"total_count": 1, "jobs": [job]},
        "artifacts": {"total_count": 1, "artifacts": [item]},
    }


def stream(change=None):
    dest = io.BytesIO()
    with tarfile.open(fileobj=dest, mode="w|") as tf:

        def add(name, data):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tf.addfile(entry, io.BytesIO(data))

        name = {
            "traversal": "evidence/../foreign",
            "absolute": "/evidence/foreign",
            "extra": "unknown/file",
            "home": "state/guest/home/user",
        }.get(change, "evidence/inert")
        add(name, b"fixture")
        if change == "duplicate":
            add(name, b"fixture")
        if change == "link":
            entry = tarfile.TarInfo("evidence/indirect")
            entry.type = tarfile.SYMTYPE
            entry.linkname = "inert"
            tf.addfile(entry)
        if change == "unlisted":
            add("state/other/trace", b"unknown")
        digest = hashlib.sha256(b"foreign" if change == "digest" else b"fixture").hexdigest()
        add("checksums.txt", f"{digest}  {name}\n".encode())
    if change == "trailing":
        dest.write(b"more records")
    dest.seek(0)
    return dest


class Installed(unittest.TestCase):
    def test_failed_worker_metadata_is_not_a_command_result(self):
        job, _ = reader.verify(101, 102, CONTROL, fixture())
        self.assertEqual(job["conclusion"], "failure")
        with tempfile.TemporaryDirectory() as work:
            args = SimpleNamespace(
                out=Path(work), run=101, job=102, ticket=None, ticket_sha256="b" * 64
            )
            record = {
                "request": {"sdkSha256": "a" * 64, "workflowSha256": "b" * 64, "source": "a" * 40},
                "control": CONTROL,
                "sha256": "b" * 64,
            }
            item = fixture()["artifacts"]["artifacts"][0]

            def partial(path, artifact, root):
                (root / "checksums.txt").write_bytes(b"partial")
                return {}, {}, {}

            with (
                patch.object(reader, "approval", return_value=record),
                patch.object(reader, "acquire", return_value=(None, "c" * 64, None, job, item)),
                patch.object(reader, "unpack", side_effect=partial),
                patch.object(reader, "replay") as replay,
            ):
                with self.assertRaisesRegex(ValueError, "failed installed worker"):
                    reader.observe(args)
                replay.assert_not_called()
            self.assertTrue((args.out / "custody.json").is_file())
            self.assertFalse((args.out / "replay.json").exists())

    def test_collection_keeps_failed_download_separate(self):
        meta = fixture()
        steps = {row["number"]: row for row in meta["jobs"]["jobs"][0]["steps"]}
        steps[4]["conclusion"] = "failure"
        steps[5]["conclusion"] = "skipped"
        job, _ = reader.verify(101, 102, CONTROL, meta)
        self.assertEqual(job["conclusion"], "failure")
        steps[4]["conclusion"] = "success"
        with self.assertRaises(ValueError):
            reader.verify(101, 102, CONTROL, meta)
        job["conclusion"] = meta["run"]["conclusion"] = "success"
        with self.assertRaises(ValueError):
            reader.verify(101, 102, CONTROL, meta)

    def test_wrong_owner_revision_or_attempt(self):
        for field, value in (
            ("run.event", "pull_request"),
            ("run.actor.login", "other"),
            ("run.run_attempt", 2),
            ("run.triggering_actor.id", 900),
            ("run.run_attempt", True),
            ("job.run_attempt", True),
            ("run.head_repository.id", 1),
            ("run.repository.owner.id", 1),
            ("run.path", "foreign"),
            ("jobs.total_count", 2),
            ("job.labels", ["self-hosted"]),
            ("job.id", 103),
            ("job.runner_group_name", "other"),
            ("job.head_sha", "b" * 40),
            ("job.conclusion", "success"),
            ("item.name", "decision-cli-1"),
            ("item.expired", True),
            ("item.size_in_bytes", 0),
            ("item.digest", "b" * 64),
            ("item.workflow_run.id", 1),
            ("item.workflow_run.head_branch", "main"),
            ("item.created_at", "2021-01-01T10:58:00Z"),
        ):
            meta = fixture()
            where = meta | {
                "job": meta["jobs"]["jobs"][0],
                "item": meta["artifacts"]["artifacts"][0],
            }
            *keys, name = field.split(".")
            for key in keys:
                where = where[key]
            where[name] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                reader.verify(101, 102, CONTROL, meta)
        meta = fixture()
        meta["jobs"]["jobs"][0]["steps"][-1]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            reader.verify(101, 102, CONTROL, meta)

    def test_local_replay_rejects_mixed_external_digests_without_network(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(reader, "api") as api:
            path = Path(tmp) / "observed.json"
            reader.save(path, fixture())
            args = SimpleNamespace(
                mode="replay",
                capture=path.parent,
                run=101,
                job=102,
                metadata_sha256="b" * 64,
                zip_sha256="c" * 64,
            )
            with self.assertRaisesRegex(ValueError, "metadata"):
                reader.acquire(args, CONTROL)
            args.metadata_sha256 = reader.sha(path)
            with self.assertRaisesRegex(ValueError, "ZIP digest"):
                reader.acquire(args, CONTROL)
            api.assert_not_called()

    def test_collection_rechecks_the_remote_digest(self):
        data = fixture()
        item = data["artifacts"]["artifacts"][0]
        changed = item | {"digest": "sha256:" + "f" * 64}
        with (
            tempfile.TemporaryDirectory() as td,
            patch.dict(os.environ, {"GH_HOST": "github.com"}),
            patch.object(
                reader, "api", side_effect=[data["run"], data["jobs"], data["artifacts"], changed]
            ),
            patch.object(reader, "download") as download,
        ):
            args = SimpleNamespace(mode="collect", out=Path(td), run=101, job=102)
            with self.assertRaisesRegex(ValueError, "changed during transfer"):
                reader.acquire(args, CONTROL)
            download.assert_called_once_with(args.out / "original.zip", item)

    def test_invalid_checker_trace_names_before_any_use(self):
        with tempfile.TemporaryDirectory() as td, patch.object(loss, "session") as session:
            path = Path(td)
            for name in loss.FILES:
                (path / name).touch()
            reader.save(
                path / "final.json", {"files": dict.fromkeys(loss.FILES | {"../unexpected"}, "00")}
            )
            with self.assertRaisesRegex(ValueError, "unrecognized checker trace"):
                transaction(path, CONTROL, None, False)
            session.assert_not_called()
        self.assertTrue(archive.keep("state/guest/sample/out/openapi.json"))

    def test_bad_tar_and_unlisted_log(self):
        with tempfile.TemporaryDirectory() as td:
            paths, summary = archive.scan(stream(), Path(td))
            self.assertEqual(set(paths), {"evidence/inert"})
            self.assertEqual(summary["members"], 1)
            self.assertEqual((Path(td) / "evidence/inert").stat().st_mode & 0o777, 0o400)
        for change in (
            "traversal",
            "absolute",
            "extra",
            "home",
            "duplicate",
            "link",
            "unlisted",
            "digest",
            "trailing",
        ):
            with (
                self.subTest(change=change),
                tempfile.TemporaryDirectory() as td,
                self.assertRaises(ValueError),
            ):
                archive.scan(stream(change), Path(td))

    def test_no_unpack_before_raw_zip_authentication(self):
        with tempfile.TemporaryDirectory() as td, patch.object(archive, "decompress") as untrusted:
            path = Path(td) / "raw.zip"
            with zipfile.ZipFile(path, "x") as z:
                z.writestr(archive.MEMBER, b"fixture")
                z.writestr("injected", b"extra")
            for pin in ("b" * 64, reader.sha(path)):
                with self.assertRaises(ValueError):
                    archive.unpack(
                        path,
                        {"size_in_bytes": path.stat().st_size, "digest": "sha256:" + pin},
                        path.parent,
                    )
            untrusted.assert_not_called()

    def test_mcp_requires_single_refusal_and_matching_text(self):
        meta = {
            mcp.MCP + "protocolVersion": mcp.MODERN,
            mcp.MCP + "clientInfo": mcp.CLIENT,
            mcp.MCP + "clientCapabilities": {},
        }
        sent, received = [], []
        for i, k in enumerate(("server/discover", "tools/list", "tools/call"), 1):
            sent.append({"jsonrpc": "2.0", "id": i, "method": k, "params": {"_meta": meta}})
            received.append(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "result": {
                        "resultType": "complete",
                        "_meta": {
                            mcp.MCP + "serverInfo": {"name": "proven"},
                            "dev.proven/schemaVersion": 1,
                        },
                    },
                }
            )
        sent[-1]["params"].update(name="proven_describe", arguments={})
        received[0]["result"].update(supportedVersions=[mcp.MODERN], capabilities={"tools": {}})
        received[1]["result"]["tools"] = [{"name": "proven_" + nm} for nm in mcp.SUCCESSES]
        reply = {"exit": 3}
        received[2]["result"].update(
            isError=True, structuredContent=reply, content=[{"type": "text", "text": '{"exit":3}'}]
        )
        frames(sent, received, "describe", {}, reply)
        for field, bad in (
            ("isError", False),
            ("structuredContent", {}),
            ("content", [{"type": "text", "text": '{"exit":0}'}]),
        ):
            altered = copy.deepcopy(received)
            altered[2]["result"][field] = bad
            with self.subTest(field=field), self.assertRaises(ValueError):
                frames(sent, altered, "describe", {}, reply)
        with self.assertRaises(ValueError):
            frames(sent + sent[-1:], received, "describe", {}, reply)
        with self.assertRaises(ValueError):
            frames(sent, received[:-1], "describe", {}, reply)


if __name__ == "__main__":
    unittest.main()
