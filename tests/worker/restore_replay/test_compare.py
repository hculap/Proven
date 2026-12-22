"""Synthetic parsing controls against an exact fresh operator. No grants, application or cache installation."""

import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).absolute().parent))
import campaign
import compare
import validation
from bound import obj, raw, sha, wire
import bound
import origin

SOURCE = Path("/operator")
HELPER = Path("/helper")
REVISION = "c014f16863732d1a0b626c92f6164624be145d16"
TREE = "c0f62857afb5821590781262a48cf410f7d7f4acba6b32f8b2b83c034d018c40"


def h(s):
    return sha(s.encode())


def changed(row, keys, value):
    out = current = copy.deepcopy(row)
    for k in keys[:-1]:
        current = current[k]
    current[keys[-1]] = value
    return out


def artifact(name, n):
    return {"name": name + "-1", "id": n, "zipSha256": h(name), "tarSha256": h(name + ".tar.zst")}


def subjects():
    # Parser-only inputs deliberately unrelated to any hosted or authenticated campaign.
    first = {"format": "proven.cold-replay-input.v1", "run": 11, "job": 12, "attempt": 1,
             "revision": "a" * 40, **{k: h("before." + k) for k in bound.PINS},
             **{k: artifact("worker-" + k, i) for i, k in enumerate(bound.ROLES, 13)}}
    p = {"format": "proven.restore-replay-input.v1", "run": 21, "job": 22, "attempt": 1, "workflowId": 463374870,
         "revision": "b" * 40, **{k: h("after." + k) for k in (*bound.PINS, *campaign.APPROVALS)},
         "kit": artifact("worker-restoration-kit", 24), "restore": artifact("worker-restore", 25)}
    return first, p


def prior(first, p):
    reader = sha(origin.manifest({k: sha(raw(campaign.COLD / k)) for k in campaign.cold.READER}))
    approval = {"format": "proven.worker-restore-authorization.v1", "mode": "restore-only",
                "signed": False, "releaseCredit": False, "repository": bound.REPO, "workflow": bound.WF,
                **{k: first[k] for k in ("run", "revision", "attempt", "commission", "cold", "inventorySha256")},
                **{k: h("cold." + k) for k in ("coldReceiptSha256", "workerSha256", "cacheManifestSha256",
                  "projectionSha256", "reviewSha256", "dispatchSha256", "commandSha256")}}
    data = {**first, **approval, "format": "proven.cold-replay.v1", "result": "MATCH",
            "checks": {"externalPinsSha256": p["coldPinsSha256"], "readerSha256": reader,
                       "librarySha256": h("library"), "upstreamProjectionSha256": h("steps")}}
    p["coldAssessmentSha256"] = approval["assessmentSha256"] = sha(wire(data))
    p["authorizationSha256"] = sha(wire(approval))
    return approval, data


def metadata(p):
    start, stop = "2026-01-01T00:00:01Z", "2026-01-01T00:01:00Z"
    shared = {"head_branch": bound.BRANCH, "head_sha": p["revision"], "run_attempt": 1,
              "status": "completed", "conclusion": "success"}
    actor = {"login": "hculap", "id": 2321124}
    project = {"id": bound.RID, "full_name": bound.REPO}
    run = {**shared, "id": p["run"], "name": campaign.NAME, "path": campaign.WORKFLOW,
           "event": "push", "workflow_id": p["workflowId"], "head_commit": {"id": p["revision"]},
           "actor": actor, "triggering_actor": actor, "repository": project, "head_repository": project,
           "created_at": start, "run_started_at": start, "updated_at": stop}
    steps = [{"number": i, "name": k, "status": "completed", "conclusion": "success", "started_at": start,
              "completed_at": start} for i, k in zip((*range(1, 12), 22, 23), campaign.STEPS, strict=True)]
    job = {**shared, "id": p["job"], "name": "restore", "run_id": p["run"], "workflow_name": campaign.NAME,
           "labels": ["ubuntu-24.04"], "runner_group_name": "GitHub Actions", "runner_id": 1,
           "runner_name": "GitHub Actions 1", "started_at": start, "completed_at": stop, "steps": steps}
    return run, {"total_count": 1, "jobs": [job]}


def uploads(p):
    relation = {"id": p["run"], "repository_id": bound.RID, "head_repository_id": bound.RID,
                "head_branch": bound.BRANCH, "head_sha": p["revision"]}
    records = {"total_count": 2, "artifacts": []}
    sizes = {"kit": 127, "restore": 206}
    lines = [p["revision"], "SHA256 digest of downloaded artifact is " + bound.ORIGINAL_ZIP]
    for k, member in (("kit", "kit.tar.zst"), ("restore", "iteration.tar.zst")):
        ref = p[k]
        records["artifacts"].append({"name": ref["name"], "id": ref["id"], "expired": False,
                                     "digest": "sha256:" + ref["zipSha256"], "size_in_bytes": sizes[k],
                                     "workflow_run": relation})
        lines.append(ref["tarSha256"] + "  " + member)
        if k == "restore":
            lines.append(p["inventorySha256"] + "  iteration.sha256")
        lines.extend((
            "SHA256 digest of uploaded artifact is " + ref["zipSha256"],
            f"Artifact {ref['name']} successfully finalized. Artifact ID {ref['id']}",
            f"Artifact {ref['name']} has been successfully uploaded! Final size is {sizes[k]} bytes. Artifact ID is {ref['id']}",
            f"Artifact download URL: https://github.com/hculap/Proven/actions/runs/{p['run']}/artifacts/{ref['id']}",
        ))
    return records, sizes, b"".join(b"2026-01-01T00:00:03.0000000Z " + row.encode() + b"\n" for row in lines)


def cache():
    rows, mapping, files = [], {}, {}
    for i in range(56):
        key = h("action " + str(i))
        label, mnemonic = "@@rattle+//test:" + str(i), "Mock"
        rows.append({"digest": {"hash": key, "hashFunctionName": "SHA256"}, "cacheHit": True,
                     "runner": "disk cache hit", "metrics": {}, "targetLabel": label,
                     "mnemonic": mnemonic, "status": "", "exitCode": 0})
        mapping[key] = {"target": label, "mnemonic": mnemonic}
        files["ac/" + key[:2] + "/" + key] = h("bytes " + str(i))
    return rows, mapping, files


def hypothetical(helper):
    # Keep the protected historical topology. Derive a visibly synthetic content change in memory.
    library = obj(SOURCE / "toolchain/library.lock.json")["library"]
    files = library["proof-products.json"]
    key = next(k for k, v in files.items() if v != sha(b""))
    files[key] = h("synthetic product")
    if key in library["theorems.json"]:
        library["theorems.json"][key] = files[key]
    for edge in library["proof-edges.json"]:
        if edge["producer"] == key:
            edge["value"] = files[key]
    actions, mapping, content = cache()
    for digest in helper.storage.library(library) | {helper.client.CLIENT}:
        content[f"cas/{digest[:2]}/{digest}"] = digest
    steps = {str(i): h("step" + str(i)) for i in range(len(actions))}
    ledger = {"format": "proven.commission-ledger.v1", "releaseCredit": False, "restored": False,
              "spawnsSha256": h("old log"), "compilerSha256": helper.client.CLIENT,
              "steps": steps, "products": files, "library": library, "sourcesSha256": h("inputs"),
              "actionsSha256": h("commands"), "productsSha256": sha(wire(files)[:-1]),
              "upstreamProjectionSha256": sha(wire(steps)[:-1]), "librarySha256": sha(wire(library)[:-1])}
    return ledger, mapping, content


class Controls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        origin.frozen(SOURCE, HELPER / "restore.py")
        cls.tracked = origin.measured(SOURCE, TREE)
        cls.restore, cls.observer = compare.imports(SOURCE, HELPER, cls.tracked)
        compare.closure(SOURCE, HELPER)

    def test_control_sources(self):
        self.assertEqual(self.tracked[campaign.WORKFLOW], campaign.WORKFLOW_SHA)
        self.assertEqual(self.tracked[campaign.COMPANION + "restore.py"], campaign.cold.HELPER)
        self.assertEqual(len(self.tracked), 4494)
        self.assertEqual(raw(SOURCE / campaign.MARKER), b"commission-restore-02\n")
        for path, digest in campaign.RESTORE_INPUTS.items():
            self.assertEqual(self.tracked[path], digest)
        selected = raw(SOURCE / campaign.COMPANION / "restore-trial.txt")
        self.assertEqual(selected, b"5da9dd0a578b1af13e21447ebaf629179d8bcf8e52dd0478250a3372e2204111\n")

    def test_pins(self):
        first, p = subjects()
        campaign.distinct(p, first)
        target = Path("/tmp/control-pins.json")
        target.write_bytes(wire(p))
        self.assertEqual(campaign.pins(target, sha(wire(p))), p)
        self.assertRaises(ValueError, campaign.pins, target, h("changed"))
        for key, value in ((["attempt"], True), (["job"], 0), (["revision"], "0" * 40),
                           (["workflowId"], 463235009),
                           (["restore", "id"], p["kit"]["id"]), (["restore", "name"], "worker-cold-1"),
                           (["authorizationSha256"], p["coldAssessmentSha256"])):
            data = wire(changed(p, key, value))
            target.write_bytes(data)
            self.assertRaises(ValueError, campaign.pins, target, sha(data))
        for key in ("run", "job", "revision", "sourcesSha256", "inventorySha256"):
            self.assertRaises(ValueError, campaign.distinct, {**p, key: first[key]}, first)

    def test_jobs(self):
        _, p = subjects()
        run, jobs = metadata(p)
        campaign.completed(p, run, jobs)
        for key, value in ((["workflow_id"], 0), (["actor", "login"], "other"),
                           (["conclusion"], "cancelled"), (["run_attempt"], 2), (["path"], bound.WF)):
            self.assertRaises(ValueError, campaign.completed, p, changed(run, key, value), jobs)
        for key, value in ((["steps", 8, "conclusion"], "skipped"), (["steps", 9, "number"], True),
                           (["steps", 3, "name"], "different"), (["name"], "commission")):
            self.assertRaises(ValueError, campaign.completed, p, run, changed(jobs, ["jobs", 0, *key], value))

    def test_capacity_records(self):
        step = {"started_at": "2026-01-01T10:10:01Z", "completed_at": "2026-01-01T10:10:03Z"}
        command = [
            b"##[group]Run set -euo pipefail", b"\x1b[36;1mset -euo pipefail\x1b[0m",
            b"\x1b[36;1mbash toolchain/worker/companion/program-resources.sh --restore\x1b[0m",
            b"\x1b[36;1mjq -e '.releaseCredit == false and .executed == 0 and .restored == 56' "
            b"out/iteration/evidence/restoration.json\x1b[0m", b"shell: /usr/bin/bash -e {0}", b"##[endgroup]",
            b"Program capacity, library bytes=7230000000, temporary swap GiB=8",
        ]
        sample = [
            b"MemTotal:16000000 MemAvailable:6400000 SwapTotal:16777208 SwapFree:16777208 Dirty:4 Shmem:0 KiB",
            b"memory pressure full avg10=0.01 avg60=4.02 avg300=0.03 total=446", b"39123456780",
        ]
        body = command + sample + [b"guest starting"] + sample + [b"##[group]Run set -euo pipefail"]
        log = b"".join(b"2026-01-01T10:10:02.0000000Z " + row + b"\n" for row in body)
        self.assertEqual(campaign.measurements(log, step, 7227000000), (7230000000, 8, 2))
        for a, b in ((b"--restore", b"--program"), (b".restored == 56", b".restored > 0"),
                     (b"10:10:02.", b"10:10:04."), (b"swap GiB=8", b"swap GiB=9"),
                     (b"7230000000", b"7220000000"), (b"SwapTotal:16777208", b"SwapTotal:16777207"),
                     (b"SwapFree:16777208", b"SwapFree:16777209"), (b"Dirty:4", b"Dirty:20000000"),
                     (b"avg10=0.01", b"avg10=110.01"), (b"total=446", b"total=447"),
                     (b"39123456780", b"0"), (b"MemTotal:", b"Unknown:")):
            with self.subTest(field=a):
                self.assertIn(a, log)
                self.assertRaises((ValueError, StopIteration), campaign.measurements, log.replace(a, b, 1),
                                  step, 7227000000)

    def test_commission_order(self):
        before, after = "2026-01-01T04:53:06Z", "2026-01-01T04:53:07Z"
        check = campaign.consecutive
        check({"updated_at": before}, {"created_at": after})
        check({"updated_at": before}, {"created_at": before})
        self.assertRaises(ValueError, check, {"updated_at": after}, {"created_at": before})
        self.assertRaises(ValueError, check, {"updated_at": "2026-02-31T04:53:07Z"}, {"created_at": before})
        self.assertRaises(ValueError, check, {"updated_at": before}, {"created_at": None})

    def test_artifacts(self):
        _, p = subjects()
        records, sizes, log = uploads(p)
        campaign.downloads(p, records, sizes, log)
        for candidate in (log * 2, log.replace(b"  iteration.tar.zst", b"  kit.tar.zst"),
                          log.replace(b"Artifact ID is 2", b"Artifact ID is 5")):
            self.assertRaises(ValueError, campaign.downloads, p, records, sizes, candidate)
        for key, value in ((["expired"], True), (["size_in_bytes"], 110), (["id"], 10),
                           (["workflow_run", "head_sha"], "b" * 39 + "a")):
            self.assertRaises(ValueError, campaign.downloads, p,
                              changed(records, ["artifacts", 0, *key], value), sizes, log)


    def test_selected_handoff(self):
        first, p = subjects()
        auth, approved = prior(first, p)
        # Keep test selectors exclusively in memory.
        docs = {campaign.MARKER: b"commission-restore-02\n",
                campaign.COMPANION + "restore-profile.txt": b"commission-restore-01\n",
                campaign.COMPANION + "restore-trial.txt": (p["authorizationSha256"] + "\n").encode(),
                campaign.HANDOFF + p["authorizationSha256"] + ".json": wire(auth),
                campaign.HANDOFF + p["coldAssessmentSha256"] + ".json": wire(approved)}
        tracked = {**self.tracked, **{k: sha(v) for k, v in docs.items()}}

        def mock_read(path, pin=None):
            if path.is_relative_to(SOURCE):
                data = docs[path.relative_to(SOURCE).as_posix()]
                if pin is not None and sha(data) != pin:
                    raise ValueError("different selected bytes")
                return data
            return raw(path, pin)

        with patch.object(campaign, "raw", side_effect=mock_read):
            self.assertEqual(campaign.handoff(SOURCE, tracked, p, first), (auth, approved))
            for k in docs:
                old = docs[k]
                docs[k] += b"\n"
                self.assertRaises(ValueError, campaign.handoff, SOURCE, tracked, p, first)
                docs[k] = old
            self.assertRaises(ValueError, campaign.handoff, SOURCE, tracked, {**p, "coldPinsSha256": h("foreign")}, first)
            wrong = {**tracked, campaign.COMPANION + "restore.py": h("wrong")}
            self.assertRaises(ValueError, campaign.handoff, SOURCE, wrong, p, first)
            for path in campaign.RESTORE_INPUTS:
                self.assertRaises(ValueError, campaign.handoff, SOURCE, {**tracked, path: h(path)}, p, first)

    def test_cache_paths(self):
        _, _, files = cache()
        key = self.restore.client.CLIENT
        files[f"cas/{key[:2]}/{key}"] = key
        view = validation.region(files, h("cache"), h("restored"), self.restore)
        self.assertEqual(view[validation.CACHE], {"kind": "directory"})
        self.assertFalse(any("worker-library.json" in k for k in view))
        for name in ("../escape", "ac/ff/" + key, "extra", "cas/gg/" + key):
            self.assertRaises(ValueError, validation.region, {**files, name: key},
                              h("cache"), h("restored"), self.restore)
        self.assertRaises(ValueError, validation.region, {**files, f"cas/{key[:2]}/{key}": h("mutated")},
                          h("cache"), h("restored"), self.restore)

    def test_unique_actions(self):
        rows, mapping, files = cache()
        check = compare.action_map
        self.assertEqual(check(rows, mapping, mapping, files), sha(wire(mapping)[:-1]))
        left, right = list(mapping)[:2]
        swapped = {**mapping, left: mapping[right], right: mapping[left]}
        self.assertRaises(ValueError, check, rows, swapped, mapping, files)
        self.assertRaises(ValueError, check, rows, mapping, swapped, files)
        for key, value in ((["cacheHit"], 1), (["exitCode"], False), (["runner"], "processwrapper-sandbox"),
                           (["metrics"], {"executionWallTime": {}}), (["status"], "FAILED"),
                           (["digest", "hash"], rows[1]["digest"]["hash"])):
            self.assertRaises(ValueError, check, changed(rows, [0, *key], value), mapping, mapping, files)
        self.assertRaises(ValueError, check, rows[:-1], mapping, mapping, files)
        self.assertRaises(ValueError, check, rows + rows[:1], mapping, mapping, files)

    def test_cache_custody(self):
        _, _, files = cache()
        inventory = {"files": len(files), "cacheSha256": sha(wire(files)[:-1]), "objectsSha256": h("identity")}
        report = {"inventory": inventory, "cli": {"startNs": 30, "stopNs": 40}}
        docs = {"ready.json": {"atNs": 10}, "seeded.json": {"observer": {"atNs": 20}, "inventory": inventory},
                "observed.json": {"observerDoneNs": 50, "inventory": inventory}, "drain.json": {"atNs": 60},
                "cache-final.json": {"atNs": 70, "inventory": inventory}, "commission-cache.json": files}

        def check(data):
            with patch.object(compare, "obj", side_effect=lambda path: data[path.name]):
                return compare.boundaries(Path("/test"), files, report)

        self.assertEqual(check(docs), inventory["objectsSha256"])
        for key, value in ((["cache-final.json", "inventory", "objectsSha256"], h("replaced")),
                           (["seeded.json", "observer", "atNs"], 31), (["cache-final.json", "atNs"], 59),
                           (["observed.json", "inventory", "files"], 10), (["commission-cache.json"], {})):
            self.assertRaises(ValueError, check, changed(docs, key, value))

    def test_transitive_proof_join(self):
        before, _, files = hypothetical(self.restore)
        after = {**before, "restored": True, "spawnsSha256": h("new log")}
        self.observer.ledger.topology(before["library"])
        compare.prior_equal(before, after, files, self.restore)
        for keys, value in ((["library", "proof-edges.json", 0, "consumer"], "foreign"),
                            (["spawnsSha256"], before["spawnsSha256"]), (["restored"], 1),
                            (["sourcesSha256"], h("source")), (["productsSha256"], h("another"))):
            self.assertRaises(ValueError, compare.prior_equal, before, changed(after, keys, value), files, self.restore)
        self.assertRaises(ValueError, compare.prior_equal, before, after, {}, self.restore)

    def test_restore_input_roles(self):
        first, p = subjects()
        auth, _ = prior(first, p)
        ledger, _, files = hypothetical(self.restore)
        descriptor = {"archiveSha256": first["cold"]["tarSha256"], "files": files}
        auth["cacheManifestSha256"] = sha(wire(descriptor))
        p["authorizationSha256"] = sha(wire(auth))
        source, info = validation.restore_input(p, auth, descriptor, ledger, self.restore)
        self.assertEqual(info["restoreSha256"], sha(wire(source)))
        parsed, members = self.observer.profile.source(
            wire(source), wire(descriptor), auth["workerSha256"], p["authorizationSha256"], "gh-21-1")
        self.assertEqual(parsed, source)
        self.assertEqual(members, files)
        self.assertRaises(ValueError, validation.restore_input, p, auth,
                          {**descriptor, "archiveSha256": h("different")}, ledger, self.restore)
        for key, value in (("restored", True), ("mode", "restoration"), ("files", False),
                           ("workerCacheSha256", h("other"))):
            self.assertRaises(ValueError, self.observer.profile.source, wire({**source, key: value}),
                              wire(descriptor), auth["workerSha256"], p["authorizationSha256"], "gh-21-1")

    def test_native_lock_without_dispatch(self):
        e = Path("/tmp/restore-observation")
        result = e / "result"
        (result / "generate-baseline").mkdir(parents=True)
        (result / "generate-baseline/command.json").write_bytes(wire({"elapsedNs": 1000000000}))
        (result / "generation.log").write_bytes(b"generate-baseline 0 1.0\n")
        report = {"sdkLockSha256": h("sdk"), "receipts": [["graph", h("query")], ["upstream", h("build")]]}
        base = self.observer.common.core.private(report["sdkLockSha256"])
        directories = {"broker", "broker/requests", "broker/shutdown", "broker/requests/graph",
                       "broker/requests/upstream", "cache", "guest", "guest/cache", "guest/cache/proven",
                       base, base + "/checker", base + "/records", "guest/home", "guest/my-api", "guest/tmp",
                       "module", "tmp"}
        names = {"host.json", "admission.json", "drain.json", "peer.stderr", "generation.log",
                 "inputs.json", "ready.json", "seeded.json", "cache-final.json", "generate-baseline/files.json",
                 "commission/observed.json", "commission/transport.json"}
        for k in ("new", "commission", "generate-baseline"):
            names.update(k + "/" + f for f in ("command.json", "stdout", "stderr"))
            if k != "generate-baseline":
                names.update((k + "/invocation.json", k + "/launch.json"))
        roster = {"result/" + k: h(k) for k in names}
        lock = base + "/host.lock"

        def verify(folders, files):
            stages = [{"path": k, "type": "file" if k == lock else "directory"} for k in sorted(folders)]
            (e / "native-inventory.json").write_bytes(wire({"signed": False, "releaseCredit": False,
                                                          "files": files, "unexpected": [], "stages": stages}))
            compare.native(e, {**roster, **{"native/" + k: v for k, v in files.items()}}, report, self.observer)

        self.assertIn(campaign.cold.ALIASES, compare.REQUIRED)
        verify(directories | {lock}, {})
        self.assertRaises(ValueError, verify, directories, {})
        self.assertRaises(ValueError, verify, directories | {lock, "actions"}, {})
        self.assertRaises(ValueError, verify, directories | {lock}, {lock: sha(b"")})

    def test_broker_order(self):
        ids = ("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
        prior_report = {"receipts": [["other", h("old")]]}
        report = {"receipts": [], "planSha256": h("plan")}
        commands, roster = {}, {}
        previous = None
        for seq, key in enumerate(ids, 1):
            graph = seq == 1
            base = compare.REQUESTS + key + "/"
            folder = "/work/broker/requests/" + key
            product = "program.json" if graph else "spawns.json"
            files = {k: h(base + k) for k in (product, "events.jsonl", "stdout", "stderr")}
            roster.update({base + k: v for k, v in files.items()})
            row = {"sequence": seq, "role": "graph" if graph else "upstream", "invocation": key,
                   "code": 0, "name": "hello", "previousSha256": previous, "planSha256": report["planSha256"],
                   "inputsSha256": self.restore.INPUTS, "cwd": "/work/module", "directory": folder,
                   "output": folder + "/" + product, "files": files,
                   "argv": self.restore.arguments(graph, key, folder)}
            commands[key] = row
            previous = roster[base + "command.json"] = sha(wire(row))
            report["receipts"].append([key, previous])
            report["graphSha256" if graph else "spawnsSha256"] = files[product]

        def run(rows, files, old):
            with patch.object(compare, "obj", side_effect=lambda path, _: rows[path.parent.name]):
                return compare.commands(Path("/test"), files, report, old, self.restore)

        self.assertEqual(run(commands, roster, prior_report).name, "spawns.json")
        self.assertRaises(ValueError, run, commands, roster, report)
        self.assertRaises(ValueError, run, commands,
                          {**roster, compare.REQUESTS + ids[1] + "/dispatch.json": h("dispatch")}, prior_report)
        for key, value in (("role", "program"), ("sequence", 1), ("previousSha256", None),
                           ("code", True), ("argv", ["other"])):
            self.assertRaises(ValueError, run, changed(commands, [ids[1], key], value), roster, prior_report)

    def test_assessment_schema(self):
        first, p = subjects()
        auth, accepted = prior(first, p)
        ledger, _, files = hypothetical(self.restore)
        paths = ["assembly.json", "sdk.lock.json", "controls/plan.json", "guest/invocation.json",
                 "result/commission/command.json", "native/broker/shutdown/command.json",
                 "result/seeded.json", "result/commission/observed.json", "result/cache-final.json",
                 "before.json", "native-inventory.json", "restoration.json", "restore-review.json",
                 "worker-restore.json", "restored/projection.json",
                 *(compare.REQUESTS + k + "/events.jsonl" for k in ("graph", "upstream"))]
        roster = {k: h(k) for k in paths}
        kit = {k: h(k) for k in compare.packets.KIT}
        report = {"inventory": {"files": len(files)}, "proofEdges": 179, "theorems": 14, "diskHits": 56,
                  "receipts": [["graph", h("graph")], ["upstream", h("build")]], "graphSha256": h("program"),
                  "spawnsSha256": h("spawns")}
        document = compare.assessment(p, h("pins"), self.tracked, roster, {}, auth, accepted, kit, report,
                                      ledger, h("objects"), h("actions"), self.restore)
        self.assertEqual(set(document), set(p) | set((
            "format result signed releaseCredit repository workflow coldRun coldRevision rawColdReceiptSha256 "
            "restoreComparisonSha256 reviewSha256 restoreInputSha256 workerSha256 compilerSha256 engineSha256 "
            "cacheSha256 cacheManifestSha256 upstreamProjectionSha256 librarySha256 coldProjectionSha256 "
            "projectionSha256 graphSha256 commandSha256 spawnsSha256 restored executed checks").split()))
        self.assertEqual(set(document["checks"]), set((
            "externalPinsSha256 readerSha256 coldReaderSha256 workflowSha256 restoreReviewSourceSha256 "
            "trackedFiles evidenceFiles stateFiles cacheFiles proofEdges theorems assemblySha256 sdkLockSha256 "
            "cliSha256 operatorSha256 planSha256 guestCommandSha256 cliCommandSha256 graphCommandSha256 "
            "graphEventsSha256 upstreamEventsSha256 shutdownSha256 kitMembers cacheActionsSha256 productsSha256 "
            "objectsSha256 seededSha256 observedSha256 cacheFinalSha256 sdkInventorySha256 nativeInventorySha256").split()))
        self.assertEqual(document["rawColdReceiptSha256"], auth["coldReceiptSha256"])
        self.assertEqual(document["coldAssessmentSha256"], sha(wire(accepted)))
        self.assertEqual(self.restore.storage.encode(document) + b"\n", wire(document))

    def test_final_receipt_roles(self):
        ledger, _, files = hypothetical(self.restore)
        first, p = subjects()
        auth, reviewed = prior(first, p)
        reviewed["checks"].update({k: ledger[k] for k in ("librarySha256", "upstreamProjectionSha256")})
        auth["assessmentSha256"] = sha(wire(reviewed))
        plan = obj(SOURCE / campaign.COMPANION / "proposal.json")
        descriptor = {"archiveSha256": first["cold"]["tarSha256"], "files": files}
        result = {"format": "proven.restore-replay.v1", "result": "MATCH", "releaseCredit": False, "signed": False,
                  "restored": 56, "executed": 0, "coldRun": first["run"], "coldRevision": first["revision"],
                  "coldAssessmentSha256": sha(wire(reviewed)), "authorizationSha256": sha(wire(auth)),
                  "rawColdReceiptSha256": auth["coldReceiptSha256"], "workerSha256": auth["workerSha256"],
                  "cacheSha256": descriptor["archiveSha256"], "cacheManifestSha256": auth["cacheManifestSha256"],
                  "coldProjectionSha256": auth["projectionSha256"], "restoreComparisonSha256": h("comparison"),
                  "compilerSha256": plan["clientSha256"], "engineSha256": plan["engineSha256"],
                  "upstreamProjectionSha256": ledger["upstreamProjectionSha256"], "librarySha256": ledger["librarySha256"]}

        def check(item):
            return compare.library_check(item, reviewed, auth, ledger, descriptor, plan, self.restore)

        self.assertIsNone(check(result))
        for field, value in (("coldAssessmentSha256", auth["coldReceiptSha256"]),
                             ("rawColdReceiptSha256", sha(wire(reviewed))),
                             ("restoreComparisonSha256", auth["coldReceiptSha256"]),
                             ("executed", False), ("executed", 1), ("restored", 55), ("signed", True),
                             ("releaseCredit", True), ("compilerSha256", plan["engineSha256"]),
                             ("librarySha256", sha(wire(ledger["library"])))):
            self.assertRaises(ValueError, check, {**result, field: value})


if __name__ == "__main__":
    unittest.main()
