"""Inert transport controls only. Never invoke a worker, compiler, adjudicator or network."""

import copy
import io
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials.channel import canonical, digest, identity, write_once
from toolchain.trials.judge.records import sha, tree

from . import collect, invoke, queue, transport, worker
from . import observations as obs
from . import sources as s

PIN = digest(b"inert")
NAME = "evidence/file"


def role(k):
    n = s.ROLES.index(k) + 1
    trial = k in s.TRIALS
    run = "p-" + str(n) * 32
    snap = PIN if trial else None
    data = {
        "format": "proven.adjudication.source.v1",
        "role": k,
        "runId": run,
        "directory": s.address(k, run, snap),
        "job": n + 20,
        "run": n,
        "attempt": 1,
        "commit": "0" * 40,
        "control": "1" * 40,
        "repository": "hculap/Proven",
        "ref": "refs/heads/ci/proven-" + ("studies" if trial else "acceptance"),
        "workflow": ".github/workflows/"
        + ("study" if trial else "qualification")
        + ".yml",
    }
    for field in ("report", "measurement", "record", "archive", "manifest"):
        data[field + "Sha256"] = identity([field, k])
    if trial:
        data.update(
            trial=str(n) * 32,
            snapshot=snap,
            files=3,
            submissionSha256=PIN,
            assignmentSha256=PIN,
        )
    else:
        data.update(baseline="a" * 40, admissionSha256=PIN, inputsSha256=PIN)
    data["artifact"] = {
        "name": "trial-" + data["trial"] + "-1" if trial else "qualification-1",
        "id": n,
        "digest": "sha256:" + PIN,
        "size_in_bytes": 123,
    }
    return data


def archive(names, malformed=False, kind=tarfile.REGTYPE):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        manifest = b""
        for name in names:
            content = b"inert byte string"
            f = tarfile.TarInfo(name)
            f.type = kind
            f.size = len(content)
            tar.addfile(f, io.BytesIO(content))
            manifest += (digest(content) + "  " + name + "\n").encode()
        if malformed:
            manifest = manifest.replace(digest(content).encode(), PIN.encode())
        f = tarfile.TarInfo("checksums.txt")
        f.size = len(manifest)
        tar.addfile(f, io.BytesIO(manifest))
    return out.getvalue()


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        self.rows = {k: role(k) for k in s.ROLES}

    def test_role_path_and_snapshot(self):
        s.roster(self.rows)
        for k, change in (
            ("extension", {"directory": "../a"}),
            ("base", {"attempt": True}),
            ("extension", {"snapshot": "a" * 64}),
            ("extension", {"ref": self.rows["base"]["ref"]}),
            ("base", {"job": self.rows["replay"]["job"]}),
            ("reproduction", {"commit": "c" * 40}),
            ("replay", {"submissionSha256": "a" * 64}),
            ("base", {"raw": True}),
        ):
            with self.subTest(k=k, change=change), self.assertRaises(ValueError):
                s.roster({**self.rows, k: {**self.rows[k], **change}})

    def test_role_strict_record_uniqueness(self):
        self.rows["reproduction"]["recordSha256"] = self.rows["base"]["recordSha256"]
        with self.assertRaises(ValueError):
            s.roster(self.rows)

    def test_refused_actor_and_retried_run(self):
        row = self.rows["base"]
        repo = {"full_name": row["repository"], "id": 1503483368}
        actor = {"login": "hculap", "id": 2321124}
        data = {
            "event": "push",
            "id": row["run"],
            "head_sha": row["control"],
            "path": row["workflow"],
            "actor": actor,
            "triggering_actor": actor,
            "head_branch": row["ref"].split("heads/")[1],
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "failure",
            "repository": repo,
            "head_repository": repo,
        }
        for change in (
            {"triggering_actor": {"login": "different"}},
            {"run_attempt": 2},
            {"head_sha": "b" * 40},
        ):
            with (
                patch.object(
                    transport.artifacts, "api", return_value={**data, **change}
                ),
                self.assertRaises(ValueError),
            ):
                transport.hosted(row)

    def test_stream_guards(self):
        for i, bad in enumerate(
            (
                archive([NAME, NAME]),
                archive(["../foreign"]),
                archive(["evidence/./file"]),
                archive(["evidence//file"]),
                archive([NAME], True),
                archive([NAME], kind=tarfile.SYMTYPE),
                archive([NAME], kind=tarfile.LNKTYPE),
                archive([NAME]) + b"trailing",
            )
        ):
            dest = self.temp / str(i)
            dest.mkdir()
            with self.subTest(i=i), self.assertRaises(ValueError):
                transport.scan(io.BytesIO(bad), dest, {"evidence"}, lambda _: True)

    def test_discarded_members_still_hashed(self):
        data = archive([NAME, "evidence/unselected"])
        manifest, files = transport.scan(
            io.BytesIO(data), self.temp, {"evidence"}, lambda k: k == NAME
        )
        self.assertEqual(len(files), 2)
        self.assertEqual(sha(self.temp / "checksums.txt"), manifest)
        self.assertEqual(set(tree(self.temp)), {NAME, "checksums.txt"})

    def test_zip_authentication_and_member_type(self):
        for i, key in enumerate(("wrong.zst", "member.zst", "member.zst")):
            z = self.temp / str(i)
            with zipfile.ZipFile(z, "w") as f:
                part = zipfile.ZipInfo(key)
                if i == 1:
                    part.external_attr = (stat.S_IFLNK | 0o700) << 16
                f.writestr(part, b"inert")
            info = {
                "size_in_bytes": z.stat().st_size,
                "digest": "sha256:" + (PIN if i == 2 else sha(z)),
            }
            with self.subTest(i=i), self.assertRaises(ValueError):
                transport.unzip(z, info, "member.zst", self.temp / "raw")
            self.assertFalse((self.temp / "raw").exists())

    def test_dossier_no_extra_or_changed_data(self):
        audit = {
            "operatorSha256": PIN,
            "checkerSha256": s.BINDING,
            "origin": {},
            "inventories": {k: identity(k) for k in self.rows},
        }
        inputs, files = queue.subjects(audit, self.rows)
        self.assertEqual(len({v["acquisitionSha256"] for v in inputs.values()}), 4)
        # No criterion verdicts. This tests transport shape only.
        info = {
            "format": "proven.release.docket.v1",
            "controller": self.rows["base"]["commit"],
            "scope": "native",
            "inputs": inputs,
            "records": {},
            "differences": {},
            "bootstrapMs": 0,
            "recheckMs": 0,
            "reviewer": "",
            "operatorSha256": PIN,
            "checkerSha256": s.BINDING,
        }
        files["docket.json"] = canonical(info).decode()
        doc = {
            "operator": {"operatorSha256": PIN},
            "roles": self.rows,
            "audit": audit,
            "docket": {"sha256": identity(info), "files": files},
            "mode": "native",
        }
        queue.check_docket(doc)
        for key, value in (
            ("support/free.txt", "x"),
            ("support/../x.md", "x"),
            ("support/acquisition/reproduction.json", "{}\n"),
            ("docket.json", '{"id":0,"id":1}'),
        ):
            altered = copy.deepcopy(doc)
            altered["docket"]["files"][key] = value
            with self.assertRaises(ValueError):
                queue.check_docket(altered)

    def test_no_candidate_command_path(self):
        config = {"roles": self.rows, "mode": "audit"}
        calls = dict(invoke.commands(config))
        self.assertEqual(len(calls), 10)
        self.assertTrue(all(v[0] == "/operator/adjudicate" for v in calls.values()))
        self.assertEqual(calls["inspect-base"][2], "/sealed/runs/base")
        for mode in s.RELEASE:
            [(name, args)] = invoke.commands(
                {**config, "mode": mode, "docketSha256": PIN}
            )
            self.assertEqual(
                (name, args[:3]), ("release", ["/operator/adjudicate", "release", mode])
            )
            self.assertIn("/result/state", args)
        with self.assertRaises(ValueError):
            list(invoke.commands({**config, "mode": "unrecognized"}))

    def test_prior_reservation_preserved_and_private(self):
        src = self.temp / "old"
        reserved = src / "ids/9"
        write_once(reserved, b"inert")
        write_once(src / "format.json", canonical("proven.checker.v1"))
        root = self.temp / "state"
        root.mkdir()
        with self.assertRaises(ValueError):
            worker.restore_state(src, root, PIN)
        pin = identity(tree(src))
        before = worker.restore_state(src, root, pin)
        self.assertEqual(stat.S_IMODE((root / "ids/9").stat().st_mode), 0o400)
        write_once(self.temp / "prior.json", canonical(before))
        obs.store(self.temp, {"stateSha256": pin})
        (root / "ids/9").unlink()
        with self.assertRaises(ValueError):
            obs.store(self.temp, {"stateSha256": pin})

    def test_hydration_original_bytes_required(self):
        roots = {}
        pkg = self.temp / "pkg"
        new = pkg / "new/report.json"
        write_once(new, b"inert new view")
        ledgers = {}
        for role_name in self.rows:
            folder = self.temp / role_name
            roots[role_name] = folder
            write_once(folder / "log", role_name.encode())
            write_once(folder / "report.json", b"inert old view")
            ledgers[role_name] = tree(folder)
            write_once(
                pkg / "inventories" / (role_name + ".json"),
                canonical(ledgers[role_name]),
            )
        carried = obs.layout(ledgers, {})
        output = {k: v[2] for k, v in carried.items()} | {"report.json": sha(new)}
        write_once(pkg / "output.json", canonical(output))
        dest = self.temp / "out"
        doc = {"docket": {"files": {}}}
        collect.hydrate(pkg, doc, roots, dest)
        self.assertEqual(tree(dest), output)
        self.assertEqual(
            (dest / "release/runs/base/report.json").read_bytes(), b"inert old view"
        )
        self.assertEqual((dest / "report.json").read_bytes(), b"inert new view")
        (roots["replay"] / "log").write_bytes(b"edited")
        with self.assertRaises(ValueError):
            collect.hydrate(pkg, doc, roots, self.temp / "edited")
        with self.assertRaises(ValueError):
            obs.delta({**output, "foreign": PIN}, carried, True)
        with self.assertRaises(ValueError):
            obs.delta({**output, "log": PIN}, carried, True)

    def test_denial_never_publishes_and_empty_dirs_need_no_member(self):
        obs.verify_transfer(self.temp, {}, {}, False)
        write_once(self.temp / "new/report.json", b"inert")
        with self.assertRaisesRegex(ValueError, "refusal published"):
            obs.verify_transfer(self.temp, {"report.json": PIN}, {}, False)
        with self.assertRaisesRegex(ValueError, "incomplete reproduction"):
            obs.verify_transfer(self.temp, {}, {"log": ("base", "log", PIN)}, True)

    def test_denial_is_separate_from_aborted_or_positive_invocation(self):
        doc = {
            "mode": "native",
            "roles": self.rows,
            "operator": {"operatorSha256": PIN},
            "docket": {"sha256": PIN},
        }
        plan = obs.launch(doc, PIN)
        write_once(self.temp / "request.json", canonical(plan))
        flags = {k: os.ST_RDONLY for k in ("/", "/operator", "/proc", "/sealed")}
        flags["/result"] = os.ST_NOEXEC
        flags["/sealed"] |= os.ST_NOEXEC
        # Deliberately inert and untrusted. No receipt, run or product is present.
        guest = {
            "requestSha256": identity(plan),
            "programs": plan["programs"],
            "environment": {
                "uid": 1000,
                "gid": 1000,
                "interfaces": [[1, "lo"]],
                "capabilities": 0,
                "tracer": 0,
                "noNewPrivileges": True,
                "flags": flags,
            },
        }
        root = self.temp / "log"
        write_once(root / "guest.json", canonical(guest))
        write_once(root / "release.stdout", b"")
        write_once(root / "release.stderr", b"inert")
        argv = dict(invoke.commands(plan))["release"]
        record = {
            "argv": argv,
            "startNs": 1,
            "endNs": 2,
            "exit": 3,
            "stdoutSha256": digest(b""),
            "stderrSha256": PIN,
        }
        log = root / "release.json"
        write_once(log, canonical(record))
        self.assertEqual(obs.command_log(self.temp, doc, PIN), {"release": None})
        for edit in (
            {"exit": 0},
            {"exit": 124},
            {"argv": [*argv, "extra"]},
            {"stdoutSha256": PIN},
        ):
            log.write_bytes(canonical({**record, **edit}))
            with self.assertRaises(ValueError):
                obs.command_log(self.temp, doc, PIN)

    def test_trial_replay_must_link_real_issuance(self):
        root = self.temp
        for key in self.rows:
            (root / key).mkdir()
        refs = {
            k: {
                "filesSha256": identity({}),
                "originalSha256": None,
                "issuanceSha256": PIN,
            }
            for k in self.rows
        }
        with self.assertRaises(ValueError):
            transport.assert_runs(self.rows, refs, root)


if __name__ == "__main__":
    os.umask(0o077)
    unittest.main()
