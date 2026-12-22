"""Offline data controls for a known failure plus synthetic parsing fixtures.

Run under controls.sh. No positive run, historical grant, or production verdict is implied.
"""

import copy
import io
import json
from pathlib import Path
import sys
import tarfile
import unittest

sys.path.insert(0, str(Path(__file__).absolute().parent))
import bound
import builder
import origin
import packets
import replay
from bound import decode, obj, raw, sha, wire

SOURCE = Path("/operator")
HELPER = Path("/helper")
ARCHIVE = Path("/records")
WORK = Path("/test")
CASE = {
    "format": "proven.cold-replay-input.v1", "run": 50947738219, "job": 157279300706,
    "revision": "9b1d573b31533c01e65c2e11461d0e7968464f0e", "attempt": 1,
    "sourcesSha256": "05c5270c5df72b31295c159a936e064029ae6ba755b26c6ff9aab9d5f7f5aae3",
    "inventorySha256": "25da156cc6a5967197bbafe0047efc077803e1acefb678e6d8789c24d66c6dd4",
    "runSha256": "3b03c9ac589df5de7765b45b4c56a8f33d7369c6c8c9643891d4da0fc4479980",
    "jobsSha256": "95b5754feed60ae996b55732e94e27d274bfc5224ad3c62e3326209f40a08834",
    "artifactsSha256": "d36a20143ed050d33b14424d3717edcd3f69845efc986981a342b9ba9ab702a7",
    "jobLogSha256": "f7ad65c577a831d51ccc409ab7b1cc8337fd5aed2ec69925740f1d9e53e169ef",
    "kit": {"id": 17501585754, "name": "worker-kit-1",
            "zipSha256": "bae6953866378e5e12482c777be859961bb5b182b1177ec9954a0b2a24c09bf2",
            "tarSha256": "e344a17107788a07cbd38e78c868344afbf3a92364f08e08bb74310f9edc46ee"},
    "commission": {"id": 17501966740, "name": "worker-commission-1",
                   "zipSha256": "3dd1b62bacf59f162b0ba4b56538e6942b7cfba556be5a330606ecbc84abc9e4",
                   "tarSha256": "77fb172926bae5f4d3795668e04a613a95342c4bdd43cc7d99fc8e0827c8c0e1"},
    # The job failed. This deterministic placeholder cannot satisfy the hosted gate.
    "cold": {"id": 1, "name": "worker-cold-1", "zipSha256": sha(b"absent"), "tarSha256": sha(b"missing")},
}


def changed(value, keys, replacement):
    new = target = copy.deepcopy(value)
    for k in keys[:-1]:
        target = target[k]
    target[keys[-1]] = replacement
    return new


def synthetic_metadata():
    # In-memory shape tests only. Never pass these to replay(), detach(), or an issuer.
    run = obj(ARCHIVE / "run.json", CASE["runSha256"])
    jobs = obj(ARCHIVE / "jobs.json", CASE["jobsSha256"])
    job = jobs["jobs"][0]
    for row in (run, job, *job["steps"]):
        row["conclusion"] = "success"
    data = obj(ARCHIVE / "artifacts.json", CASE["artifactsSha256"])
    extra = {**data["artifacts"][0], "name": CASE["cold"]["name"], "id": 1,
             "digest": "sha256:" + CASE["cold"]["zipSha256"], "size_in_bytes": 100}
    data["artifacts"].append(extra)
    data["total_count"] = 3
    lengths = {k: next(a["size_in_bytes"] for a in data["artifacts"] if a["name"] == CASE[k]["name"])
               for k in bound.ROLES}
    return run, jobs, data, lengths


class Current(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        origin.frozen(SOURCE, HELPER / "restore.py")
        cls.tracked = origin.measured(SOURCE, bound.SOURCES)
        _, cls.observer = replay.imports(SOURCE, HELPER, cls.tracked)
        replay.checked_imports(SOURCE, HELPER)

    def test_selected_revision(self):
        self.assertEqual(len(self.tracked), 4484)
        self.assertEqual(Path(self.observer.__file__), SOURCE / replay.REVIEW)
        self.assertEqual(raw(SOURCE / bound.ATTEMPT), b"commission-library-05\n")
        origin.profile(self.tracked)
        for key in (bound.WF, bound.RESOURCE, bound.ATTEMPT):
            self.assertRaises(ValueError, origin.profile, {**self.tracked, key: sha(b"changed")})
        # Deliberately incomplete input. Test only the independent source selector.
        path = Path("/tmp/shape.json")
        for revision in (CASE["revision"], "d9de71d114f8af11c0128d127b2857a9c814360f", bound.REVISION):
            for source in (CASE["sourcesSha256"], "0d5044407c9f579b67df24988b48a9423af5feb5416c5fab7892dd6d0ab0532c",
                           bound.SOURCES):
                p = {**CASE, "revision": revision, "sourcesSha256": source}
                data = wire(p)
                path.write_bytes(data)
                if revision == bound.REVISION and source == bound.SOURCES:
                    self.assertEqual(bound.pinned(path, sha(data)), p)
                else:
                    self.assertRaisesRegex(ValueError, "unreviewed cold", bound.pinned, path, sha(data))

    def test_retained_wrapper(self):
        evidence = Path("/tmp/test-data")
        (evidence / "builder").mkdir(parents=True)
        (evidence / "builder/proven.sha256").write_bytes(origin.manifest(self.tracked))
        selected = {k.relative_to(SOURCE).as_posix() for pattern in origin.INPUTS for k in SOURCE.glob(pattern)}
        roster = {"engineering/" + k: self.tracked[k] for k in selected}
        self.assertEqual(roster["engineering/" + bound.RESOURCE], bound.RESOURCE_SHA)
        origin.copies(SOURCE, self.tracked, evidence, roster)
        for key in (bound.RESOURCE, bound.ATTEMPT, bound.WF):
            path = "engineering/" + key
            for bad in ({k: v for k, v in roster.items() if k != path}, {**roster, path: sha(b"changed")}):
                self.assertRaises(ValueError, origin.copies, SOURCE, self.tracked, evidence, bad)
        print("Exact engineering roster", len(selected), sha(origin.manifest(roster)))

    def test_development_links(self):
        # Only the literal relative sibling or absolute guest target is allowed.
        folder = Path("/tmp/aliases")
        folder.mkdir()
        roots = self.observer.evidence.commission_aliases
        self.assertEqual(roots.LINKS, replay.LINKS)
        self.assertEqual(len(replay.LINKS), 7)
        products = {k: sha(k.encode()) for k in replay.LINKS.values()}
        links = {k: v.split("/")[-1] for k, v in replay.LINKS.items()}
        absolute = {k: replay.EXECROOT + v for k, v in replay.LINKS.items()}
        key = next(iter(links))
        target = replay.LINKS[key]
        body = {"format": roots.FORMAT, "releaseCredit": False, "links": links}

        def verify(record, mapping=products, suffix=b""):
            data = json.dumps(record, sort_keys=True, indent=2).encode() + b"\n" + suffix
            (folder / replay.ALIASES).write_bytes(data)
            replay.links(folder, {replay.ALIASES: sha(data)}, mapping)

        for sample in (links, absolute):
            verify({**body, "links": sample})
            roots.check(sample, roots.LINKS, products)
        for k, v in (("releaseCredit", 0), ("format", "other"), ("extra", True)):
            self.assertRaises(ValueError, verify, {**body, k: v})
        for dest in ("", "os.rto", "./" + links[key], "../" + links[key], key, target, absolute[key] + "/"):
            self.assertRaises(ValueError, verify, {**body, "links": {**links, key: dest}})
        for sample in ({k: v for k, v in links.items() if k != key}, {**links, "other": "access.rto"}):
            self.assertRaises(ValueError, verify, {**body, "links": sample})
        for sample in ({**products, key: products[target]}, {**products, target: sha(b"")},
                       {k: v for k, v in products.items() if k != target}):
            self.assertRaises(ValueError, verify, body, sample)
        self.assertRaises(ValueError, verify, body, products, b"\n")

    def test_directory_lifetimes(self):
        run = {"startNs": 1, "stopNs": 100}

        def row(n, a, b, c, dev=1, ino=3):
            return {"request": {"device": dev, "inode": ino, "sandbox": n},
                    "acceptedNs": a, "receivedNs": b, "closedNs": c, "primary": str(n)}

        # Deliberately reverse the journal order. Different devices can overlap.
        rows = {"2": row(2, 20, 30, 31), "1": row(1, 1, 18, 19), "3": row(3, 5, 100, 100, 2)}
        values = replay.lifetimes(run, rows)
        self.assertEqual([x["gapNs"] for x in values], [None, 1, None])
        self.assertEqual([x["sandbox"] for x in values], [1, 2, 3])
        observer = self.observer.audit

        def check(data):
            seen = set()
            for item in data.values():
                observer.lifetime(seen, item["request"], item, run)

        check(rows)
        for key, value in (("closedNs", 20), ("closedNs", 22), ("closedNs", 17), ("closedNs", 101),
                           ("closedNs", True), ("closedNs", 1 << 64), ("acceptedNs", 0), ("receivedNs", 1)):
            data = changed(rows, ["1", key], value)
            self.assertRaises(ValueError, replay.lifetimes, run, data)
            self.assertRaises(ValueError, check, data)
        for key, value in (("sandbox", 2), ("sandbox", 1 << 32), ("device", 0), ("inode", -1),
                           ("inode", False), ("device", 1 << 64)):
            data = changed(rows, ["1", "request", key], value)
            self.assertRaises(ValueError, replay.lifetimes, run, data)
        del rows["1"]["closedNs"]
        self.assertRaises(KeyError, replay.lifetimes, run, rows)
        self.assertRaises(KeyError, check, rows)

    def test_host_lock_stage_only(self):
        base = "guest/cache/proven/" + sha(b"SDK")
        path = base + "/host.lock"
        folders = {"actions", base}
        sample = replay.stages(folders, {}, base)
        self.assertEqual(sample[-1], {"path": path, "type": "file"})
        self.assertRaises(ValueError, replay.stages, folders, {path: sha(b"")}, base)
        self.assertRaises(ValueError, replay.stages, folders | {path}, {}, base)
        self.assertRaises(ValueError, replay.stages, folders, {"actions": sha(b"")}, base)

    def test_resource_transcript(self):
        # Synthetic counter lines. No script, privileged process or swap is invoked.
        step = {"started_at": "2026-01-03T02:05:07Z", "completed_at": "2026-01-03T02:05:20Z"}
        invoke = b"\x1b[36;1mbash toolchain/worker/companion/cold-resources.sh\x1b[0m"
        command = b"\x1b[36;1msha256sum out/iteration/cold/library.tar.zst\x1b[0m"
        header = b"Commission memory, SDK bytes=1073741825, temporary swap GiB=4"
        memory = b"MemTotal:8000000 MemAvailable:2900000 SwapTotal:12582904 SwapFree:2300000 Dirty:10 Shmem:20 KiB"
        pressure = b"memory pressure full avg10=0.01 avg60=2.00 avg300=0.01 total=120"
        df = b"  20000000000"
        sample = [memory, pressure, df]
        prefix = [b"##[group]Run set -euo pipefail", b"\x1b[36;1mset -euo pipefail\x1b[0m",
                  invoke, command, b"shell: /usr/bin/bash -e {0}", b"##[endgroup]", header]
        ending = CASE["cold"]["tarSha256"].encode() + b"  out/iteration/cold/library.tar.zst"

        def run(rows):
            log = b"".join(b"2026-01-03T02:05:10.0000000Z " + row + b"\n" for row in rows)
            return bound.measurements(CASE, log, step)

        self.assertEqual(run([*prefix, *sample * 3, ending]), (1073741825, 4, 3))
        self.assertEqual(run([*prefix, *sample * 4, ending]), (1073741825, 4, 4))
        for bad in ([], [memory], [memory, df, pressure], [*sample, header], [*sample, invoke],
                    [*sample, ending], [memory, pressure.replace(b"120", b"119"), df],
                    [memory.replace(b"12582904", b"12582903"), pressure, df],
                    [memory.replace(b"2300000", b"14300000"), pressure, df],
                    [memory.replace(b"8000000", b"9000000"), pressure, df],
                    [memory.replace(b"Dirty:10", b"Dirty:010"), pressure, df],
                    [memory, pressure.replace(b"0.01", b"100.01"), df], [memory, pressure, b"0"],
                    [memory, pressure, b"01234"]):
            self.assertRaises(ValueError, run, [*prefix, *sample * 2, *bad, ending])
        for before, after in ((b"1073741825", b"1073741824"), (b"GiB=4", b"GiB=5"),
                              (b"bash toolchain", b"sh toolchain"),
                              (b"pipefail", b"errexit"), (b"bash -e", b"bash -n")):
            test = [s.replace(before, after) for s in prefix]
            self.assertRaises(ValueError, run, [*test, *sample * 3, ending])
        step["completed_at"] = "2026-01-03T02:05:09Z"
        self.assertRaises(ValueError, run, [*prefix, *sample * 3, ending])


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        origin.frozen(SOURCE, HELPER / "restore.py", ARCHIVE)
        cls.tracked = origin.measured(SOURCE, CASE["sourcesSha256"])
        cls.restore, cls.observer = replay.imports(SOURCE, HELPER, cls.tracked)
        replay.checked_imports(SOURCE, HELPER)
        cls.e = WORK / "iteration/evidence"
        with packets.archive(ARCHIVE, "commission", CASE, cls.restore) as stream:
            cls.roster, cls.state, cls.checks = packets.audit(
                stream, WORK, CASE["inventorySha256"], cls.restore.storage)
        cls.build = obj(cls.e / "assembly.json")
        cls.steps = obj(ARCHIVE / "jobs.json", CASE["jobsSha256"])["jobs"][0]["steps"]

    def test_refused_run(self):
        run = obj(ARCHIVE / "run.json", CASE["runSha256"])
        self.assertEqual(run["conclusion"], "failure")
        self.assertEqual([(s["number"], s["conclusion"]) for s in self.steps if s["conclusion"] != "success"],
                         [(9, "failure"), (10, "skipped")])
        self.assertFalse((ARCHIVE / "worker-cold.zip").exists())
        self.assertRaisesRegex(ValueError, "unsuccessful run", bound.hosted, ARCHIVE, CASE)
        self.assertRaisesRegex(ValueError, "retained failure", builder.examine,
                               self.e, self.roster, self.tracked, CASE, self.steps, self.restore, self.build)
        self.assertRaises(ValueError, self.observer.review, self.e.parent)
        self.assertFalse((WORK / "drafts").exists())

    def test_pin_shape(self):
        bound.subject(CASE)
        for key, value in ((["attempt"], True), (["run"], 0), (["job"], CASE["run"]),
                           (["revision"], "0" * 40), (["sourcesSha256"], "0" * 64),
                           (["cold", "name"], "worker-restore-1"), (["kit", "id"], CASE["commission"]["id"]),
                           (["kit", "tarSha256"], CASE["cold"]["tarSha256"])):
            self.assertRaises(ValueError, bound.subject, changed(CASE, key, value))
        for value in (b'{"n":1,"n":1}', b'{"a":{"x":1,"x":1}}', b'{"bad":1e500}', b'[]'):
            self.assertRaises(ValueError, decode, value)
        self.assertRaises(ValueError, bound.obj, ARCHIVE / "jobs.json", CASE["runSha256"])

    def test_job_contract(self):
        run, jobs, artifacts, sizes = synthetic_metadata()
        bound.completed(CASE, run, jobs)
        bound.artifact_rows(CASE, artifacts, sizes)
        for key, value in ((["actor", "login"], "other"), (["run_attempt"], True), (["path"], "other"),
                           (["head_commit", "id"], "f" * 40), (["repository", "id"], 0)):
            self.assertRaises(ValueError, bound.completed, CASE, changed(run, key, value), jobs)
        for key, value in ((["run_id"], 7), (["id"], 7), (["head_sha"], "d" * 40), (["labels"], []),
                           (["steps", 8, "conclusion"], "skipped"), (["steps", 1, "name"], "checkout"),
                           (["steps", 2, "started_at"], run["created_at"]), (["steps", 9, "number"], True)):
            self.assertRaises(ValueError, bound.completed, CASE, run, changed(jobs, ["jobs", 0, *key], value))
        for key, value in ((["digest"], "sha256:" + sha(b"diff")), (["expired"], True), (["id"], 0),
                           (["size_in_bytes"], 1), (["workflow_run", "head_sha"], "0" * 40)):
            self.assertRaises(ValueError, bound.artifact_rows, CASE,
                              changed(artifacts, ["artifacts", 0, *key], value), sizes)

    def test_upload_log(self):
        _, _, _, lengths = synthetic_metadata()
        log = raw(ARCHIVE / f"{CASE['job']}.log", CASE["jobLogSha256"])
        self.assertRaises(ValueError, bound.transcript, CASE, log, lengths)
        prefix = b"2026-12-22T01:58:43.0000000Z "
        tail = (
            CASE["cold"]["tarSha256"] + "  out/iteration/cold/library.tar.zst",
            "SHA256 digest of uploaded artifact is " + CASE["cold"]["zipSha256"],
            "Artifact worker-cold-1 successfully finalized. Artifact ID 1",
            "Artifact worker-cold-1 has been successfully uploaded! Final size is 100 bytes. Artifact ID is 1",
            f"Artifact download URL: https://github.com/hculap/Proven/actions/runs/{CASE['run']}/artifacts/1",
        )
        lines = log.splitlines(keepends=True)
        index = next(i for i, line in enumerate(lines) if line.endswith(b"  iteration.tar.zst\n"))
        synthetic = b"".join(lines[:index] + [prefix + k.encode() + b"\n" for k in tail] + lines[index:])
        bound.transcript(CASE, synthetic, lengths)
        for candidate in (synthetic * 2, synthetic.replace(b"  iteration.tar.zst", b"  other.tar.zst"),
                          synthetic.replace(b"Artifact ID is 1", b"Artifact ID is 2")):
            self.assertRaises(ValueError, bound.transcript, CASE, candidate, lengths)

    def test_git_and_retention(self):
        origin.copies(SOURCE, self.tracked, self.e, self.roster)
        self.assertEqual((len(self.tracked), len(self.roster), len(self.state)), (4424, 211, 128))
        self.assertRaises(ValueError, origin.measured, SOURCE, CASE["kit"]["zipSha256"])
        for key in ("engineering/" + replay.REVIEW, "engineering/foreign.py"):
            self.assertRaises(ValueError, origin.copies, SOURCE, self.tracked, self.e,
                              {**self.roster, key: sha(b"different")})
        self.assertRaises(ValueError, origin.safe, "../upstream")
        self.assertRaises(ValueError, origin.safe, "toolchain/__pycache__/cached.pyc")

    def test_zip_and_inventory(self):
        for role in ("kit", "commission"):
            for key in ("zipSha256", "tarSha256"):
                p = changed(CASE, [role, key], sha(b"substituted"))
                with self.assertRaises(ValueError):
                    with packets.archive(ARCHIVE, role, p, self.restore):
                        self.fail("unexpected archive admission")
        with self.assertRaisesRegex(ValueError, "inventory"):
            with packets.archive(ARCHIVE, "commission", CASE, self.restore) as stream:
                packets.audit(stream, WORK / "bad-audit", sha(b"changed"), self.restore.storage)

    def test_builder(self):
        builder.identity(self.e, self.roster, CASE, self.build)
        builder.compilation(self.e, self.roster, self.tracked, self.build, self.steps[6])
        old = builder.original(self.e, self.roster, self.steps)
        entries = builder.projected(self.e, self.roster, self.tracked, self.build, old, self.restore)
        builder.installed(self.e, self.roster, self.build, entries)
        self.assertEqual((len(old["entries"]), len(entries)), (101084, 172889))
        old["entries"]["share/projects.json"] = entries["share/projects.json"]
        self.assertRaisesRegex(ValueError, "original registry", builder.projected,
                               self.e, self.roster, self.tracked, self.build, old, self.restore)
        for altered in ({**self.build, "mode": "restore"}, {**self.build, "restoreSha256": sha(b"other")},
                        {**self.build, "signed": 0}):
            self.assertRaises(ValueError, builder.identity, self.e, self.roster, CASE, altered)
        for key, value in ((["steps", 0, "exit"], True), (["steps", 1, "name"], "seal"),
                           (["operatorSha256"], sha(b"different"))):
            self.assertRaises(ValueError, builder.compilation, self.e, self.roster, self.tracked,
                              changed(self.build, key, value), self.steps[6])

    def test_kit(self):
        with packets.archive(ARCHIVE, "kit", CASE, self.restore) as stream:
            result = packets.kit(stream, self.roster, self.build)
        self.assertEqual(result["proven"], self.build["cliSha256"])
        with self.assertRaises(ValueError):
            with packets.archive(ARCHIVE, "kit", CASE, self.restore) as stream:
                packets.kit(stream, self.roster, {**self.build, "sdkLockSha256": sha(b"wrong seal")})


    def test_consumed_requests(self):
        # The failed run reached generation. Use a single state file rehashed against
        # its ZIP entry only as a stand-in for the missing generation copy.
        command = obj(self.e / "result/generate-baseline/stdout")
        key = command["runId"]
        prefix = "guest/my-api/out/" + key + "/"
        captured = {k.removeprefix(prefix): h for k, h in self.state.items() if k.startswith(prefix)}
        item = ARCHIVE / "worker-commission/iteration/state" / prefix / "state.json"
        root = WORK / "checks"
        for name, data in (
            ("generation/state.json", raw(item, captured["state.json"])),
            ("result/new/stdout", raw(self.e / "result/new/stdout")),
            ("result/generate-baseline/stdout", raw(self.e / "result/generate-baseline/stdout")),
        ):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        private = self.observer.core.private(self.build["sdkLockSha256"])
        report = {"controller": CASE["revision"], "cliSha256": self.build["cliSha256"],
                  "sdkLockSha256": self.build["sdkLockSha256"], "generation": private + "/records/" + key + ".json"}
        roster = {"generation/" + k: v for k, v in captured.items()}

        def check(data):
            replay.state_join(root, roster, self.state, data, report, self.observer)

        check(self.checks)
        self.assertRaises(ValueError, check, {**self.checks, "unexpected": b"bad"})
        for name in sorted(v for v in self.checks if v.endswith("/invocation.json")):
            data = self.checks.copy()
            final = name.removesuffix("invocation.json") + "final.json"
            changed_invocation = changed(decode(data[name]), ["proposal", "action", "command"], sha(b"other"))
            data[name] = wire(changed_invocation)
            data[final] = wire(changed(decode(data[final]), ["files", "invocation.json"], sha(data[name])))
            self.assertRaisesRegex(ValueError, "proposed preflight", check, data)

    def test_archive_shape(self):
        for name, kind in (("iteration/evidence/../foreign", tarfile.REGTYPE),
                           ("iteration/evidence/fake", tarfile.SYMTYPE),
                           ("iteration/evidence/fake", tarfile.LNKTYPE)):
            info = tarfile.TarInfo(name)
            info.type = kind
            data = io.BytesIO(info.tobuf(format=tarfile.GNU_FORMAT) + bytes(1024))
            self.assertRaises(ValueError, packets.audit, data, WORK / "bad-path",
                              CASE["inventorySha256"], self.restore.storage)

    def test_cache_format_only(self):
        rows = {}
        for i in range(57):
            key = sha(str(i).encode())
            rows[("ac" if i < 56 else "cas") + "/" + key[:2] + "/" + key] = str(i).encode()
        files = {k: sha(v) for k, v in rows.items()}
        paths = {"library-cache"}
        for k in files:
            group, shard, _ = k.split("/")
            paths.update({"library-cache/" + group, "library-cache/" + group + "/" + shard})
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode="w", format=tarfile.USTAR_FORMAT) as out:
            for d in sorted(paths):
                item = tarfile.TarInfo(d)
                item.type, item.mode = tarfile.DIRTYPE, 0o755
                out.addfile(item)
            for name, body in sorted(rows.items()):
                item = tarfile.TarInfo("library-cache/" + name)
                item.mode, item.size = 0o444, len(body)
                out.addfile(item, io.BytesIO(body))
        data = payload.getvalue()
        self.assertEqual(packets.cache(io.BytesIO(data), files, self.restore), sum(map(len, rows.values())))
        for sample in (data[:-1], data + bytes(512), data[:-1] + b"X"):
            self.assertRaises(ValueError, packets.cache, io.BytesIO(sample), files, self.restore)
        self.assertRaises(ValueError, packets.cache, io.BytesIO(data),
                          {**files, sorted(files)[0]: sha(b"other")}, self.restore)

    def test_in_memory_serialization_only(self):
        # No authorization path is created. Only the restore helper's parser sees these synthetic bytes.
        from unittest.mock import patch
        data = {"signed": False, "releaseCredit": False, "run": 1, "attempt": 1, "revision": "a" * 40,
                "mode": "restore-only", "repository": bound.REPO, "workflow": bound.WF,
                "inventorySha256": sha(b"synthetic inventory"), "coldReceiptSha256": sha(b"synthetic cold")}
        for i, role in enumerate(("commission", "cold"), 2):
            data[role] = {"id": i, "name": f"worker-{role}-1", "zipSha256": sha((role + ".zip").encode()),
                          "tarSha256": sha((role + ".tar.zst").encode())}
        data.update({k: sha(k.encode()) for k in self.restore.COLD_LINKS})
        isolated = {k: sha(k.encode()) for k in bound.PINS}
        record, candidate = replay.drafts(data, {**isolated, "inventorySha256": data["inventorySha256"],
                                          "kit": {}, "job": 4}, {"testOnly": True}, self.restore)
        self.assertEqual(wire(decode(record)), record)
        self.assertEqual(decode(candidate)["assessmentSha256"], sha(record))
        self.assertNotEqual(decode(candidate)["assessmentSha256"], sha(record.rstrip()))

        def parse(blob):
            with patch.object(self.restore.storage, "record", return_value=(blob, decode(blob))):
                return self.restore.authorization_record(None, sha(blob))

        self.assertEqual(parse(candidate), decode(candidate))
        self.assertRaises(ValueError, parse, candidate.rstrip())
        for fields in ({"mode": "commission"}, {"signed": True}, {"releaseCredit": 0}, {"extra": "foreign"}):
            self.assertRaises(ValueError, parse, wire({**decode(candidate), **fields}))
        self.assertFalse((WORK / "drafts").exists())


if __name__ == "__main__":
    unittest.main()
