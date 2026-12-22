"""Compare an authenticated cold library against a separate restoration. No cache is installed."""

import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import campaign
from campaign import COLD, HANDOFF, READER, REVIEW, WORKFLOW, cold
from bound import REPO, both, fields, need, obj, raw, sha, wire
import bound
import origin
import packets
import validation

REQUESTS = "native/broker/requests/"
REQUIRED = (cold.REQUIRED - {"commission-cold.json", "commission-projection", "commission-review.json"}) | {
    "cold-commission-source.json", "cold-cold-source.json", "expected-projection.json", "restore-review.json",
    "restoration.json", "restored", "worker-restore.json",
}


def imports(operator, helper, tracked):
    raw(operator / REVIEW, tracked[REVIEW])
    restore, common = cold.imports(operator, helper, tracked)
    from toolchain.iteration.loopback import restore_review
    need(Path(restore_review.__file__) == operator / REVIEW and restore_review.common is common,
         "unexpected restoration module")
    return restore, restore_review


def closure(operator, helper):
    for module in list(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name and not name.startswith("<"):
            path = Path(name).resolve(strict=True)
            need(any(path.is_relative_to(base) for base in (HERE, COLD, operator, Path("/usr/lib")))
                 or path == helper / "restore.py", "unexpected Python module")


def aliases(records, archives, p):
    # Reuse the same inert TAR parsers in a separate read-only mount with fixed names.
    for role, alias in (("kit", "kit"), ("restore", "commission")):
        path = records / (campaign.ROLES[role] + ".zip")
        target = archives / f"worker-{alias}.zip"
        need(os.path.samefile(path, target) and path.stat().st_nlink == 1, "archive alias changed")
    return {"kit": p["kit"], "commission": p["restore"]}


def native(e, roster, report, observer):
    expected = {"host.json", "admission.json", "drain.json", "peer.stderr", "generation.log",
                "inputs.json", "ready.json", "seeded.json", "cache-final.json", "generate-baseline/files.json",
                "commission/observed.json", "commission/transport.json"}
    for phase in ("new", "generate-baseline", "commission"):
        expected.update(phase + "/" + key for key in ("command.json", "stdout", "stderr"))
        if phase != "generate-baseline":
            expected.update(phase + "/" + key for key in ("invocation.json", "launch.json"))
    need({k[7:] for k in roster if k.startswith("result/")} == expected, "different CLI evidence set")
    elapsed = obj(e / "result/generate-baseline/command.json")["elapsedNs"]
    need(raw(e / "result/generation.log") == f"generate-baseline 0 {elapsed / 1e9}\n".encode(),
         "generation command and log mismatch")
    files = {k[7:]: v for k, v in roster.items() if k.startswith("native/")}
    base = observer.common.core.private(report["sdkLockSha256"])
    folders = {"broker", "broker/requests", "broker/shutdown", "cache", "guest",
               "guest/cache", "guest/cache/proven", base, base + "/checker", base + "/records",
               "guest/home", "guest/my-api", "guest/tmp", "module", "tmp"}
    folders.update("broker/requests/" + k for k, _ in report["receipts"])
    both(obj(e / "native-inventory.json"), {"releaseCredit": False, "signed": False, "files": files,
                                          "unexpected": [], "stages": cold.stages(folders, files, base)},
         "different final native inventory or live operator socket")


def commands(e, roster, report, prior, helper):
    receipts = report["receipts"]
    need(type(receipts) is list and len(receipts) == 2, "wrong command count")
    ids = {k for k, _ in prior["receipts"]}
    previous = None
    expected = {}
    for sequence, (role, pair) in enumerate(zip(("graph", "upstream"), receipts, strict=True), 1):
        key, value = pair
        need(helper.UUID.fullmatch(key) and key not in ids, "reused graph or build identity")
        ids.add(key)
        prefix = REQUESTS + key + "/"
        folder = "/work/broker/requests/" + key
        graph = role == "graph"
        product = "program.json" if graph else "spawns.json"
        files = {k: roster[prefix + k] for k in (product, "events.jsonl", "stdout", "stderr")}
        fields(obj(e / prefix / "command.json", value), {
            "sequence": sequence, "role": role, "invocation": key, "code": 0, "name": "hello",
            "previousSha256": previous, "planSha256": report["planSha256"], "inputsSha256": helper.INPUTS,
            "cwd": "/work/module", "directory": folder, "output": folder + "/" + product,
            "files": files, "argv": helper.arguments(graph, key, folder),
        }, "changed restore schedule or command")
        need(files[product] == report["graphSha256" if graph else "spawnsSha256"],
             "different graph or restore spawns")
        expected.update({prefix + k: v for k, v in files.items()})
        expected[prefix + "command.json"] = previous = value
    both({k: v for k, v in roster.items() if k.startswith(REQUESTS)}, expected, "dispatch or extra restore command")
    return e / prefix / "spawns.json"


def action_map(rows, prior, restored, files):
    observed = {}
    for row in rows:
        key = row["digest"]
        fields(row, {"runner": "disk cache hit", "cacheHit": True, "exitCode": 0, "status": ""},
               "live or failed restore action")
        digest = bound.digest(key["hash"])
        need(key["hashFunctionName"] == "SHA256" and digest not in observed and len(observed) < 56
             and "executionWallTime" not in row["metrics"], "wrong action identity or live time")
        observed[digest] = {"target": row["targetLabel"], "mnemonic": row["mnemonic"]}
    need(len(observed) == 56 and set(observed) == {k.rsplit("/", 1)[1] for k in files if k.startswith("ac/")},
         "missing or foreign action keys")
    both(observed, prior, "swapped cold action mapping")
    both(observed, restored, "swapped restored action mapping")
    return sha(wire(observed)[:-1])


def boundaries(e, files, report):
    result = e / "result"
    seeded, live, final = (obj(result / k) for k in ("seeded.json", "commission/observed.json", "cache-final.json"))
    measured = seeded["inventory"]
    expected = {"files": len(files), "cacheSha256": sha(wire(files)[:-1]),
                "objectsSha256": bound.digest(measured["objectsSha256"])}
    for sample in (seeded, live, final):
        both(sample["inventory"], expected, "changed cache at restore boundary")
    fields(report["inventory"], expected, "different aggregate cache observation")
    both(obj(e / "commission-cache.json"), files, "cache changed after shutdown")
    need(obj(result / "ready.json")["atNs"] < seeded["observer"]["atNs"] < report["cli"]["startNs"]
         < report["cli"]["stopNs"] <= live["observerDoneNs"] <= obj(result / "drain.json")["atNs"]
         <= final["atNs"], "wrong seed or terminal observation order")
    return measured["objectsSha256"]


def prior_equal(previous, current, files, helper):
    equal = ("steps", "products", "library", "upstreamProjectionSha256", "sourcesSha256",
             "actionsSha256", "productsSha256", "librarySha256", "compilerSha256", "format", "releaseCredit")
    both({k: current[k] for k in equal}, {k: previous[k] for k in equal},
         "different proof projection or library products")
    need(current["restored"] is True and previous["restored"] is False
         and current["spawnsSha256"] != previous["spawnsSha256"] and len(current["steps"]) == 56,
         "reused spawns or incomplete restore")
    for key, pin in (("steps", "upstreamProjectionSha256"), ("products", "productsSha256"), ("library", "librarySha256")):
        need(sha(wire(current[key])[:-1]) == current[pin], "different canonical projection")
    required = helper.storage.library(current["library"]) | {helper.client.CLIENT}
    cas = {v for k, v in files.items() if k.startswith("cas/")}
    need(required <= cas and set(current["products"].values()) - {sha(b"")} <= cas,
         "missing verified products")


def review(work, p, auth, roster, state, checks, prior, previous, files, helper, observer):
    e = work / "iteration/evidence"
    need({k.split("/")[0] for k in roster} == REQUIRED, "incomplete or unexpected restore audit")
    report = observer.review(work / "iteration", p["authorizationSha256"])
    fields(report, {"format": "proven.worker-restoration-review.v1", "status": "OBSERVED", "restored": True,
                    "releaseCredit": False, "signed": False, "controller": p["revision"], "session": f"gh-{p['run']}-1",
                    "coldRun": auth["run"], "projectionSha256": auth["projectionSha256"],
                    "cacheManifestSha256": auth["cacheManifestSha256"], "proofEdges": 179, "diskHits": 56},
           "incomplete restoration review")
    checked = json.dumps(report, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=False).encode() + b"\n"
    need(checked == raw(e / "restore-review.json", roster["restore-review.json"]), "different restore review bytes")
    native(e, roster, report, observer)
    cold.state_join(e, roster, state, checks, report, observer.common)
    objects = boundaries(e, files, report)
    spawns = commands(e, roster, report, prior, helper)
    actions = action_map(helper.actions.spawns(spawns), prior["cacheActions"], report["cacheActions"], files)
    fresh = helper.projection.reconstruct(spawns, work / "projection", helper.client.CLIENT, restored=True, cold=previous)
    prior_equal(previous, fresh, files, helper)
    need(raw(work / "projection/projection.json") == raw(e / "restored/projection.json")
         and {k for k in roster if k.startswith("restored/")} == {"restored/projection.json"},
         "different restored projection file")
    fields(report, {k: fresh[k] for k in ("upstreamProjectionSha256", "steps", "librarySha256", "spawnsSha256")},
           "different restore ledger result")
    both(obj(e / "commission-products.json"), fresh["products"], "different physical library files")
    cold.links(e, roster, fresh["products"])
    comparison = {"format": "proven.restore-comparison.v1", "releaseCredit": False, "signed": False,
                  "authorizationSha256": p["authorizationSha256"], "controller": p["revision"],
                  "session": f"gh-{p['run']}-1", "priorSha256": auth["projectionSha256"],
                  "currentSha256": roster["restored/projection.json"], "reviewSha256": sha(checked),
                  "restored": len(fresh["steps"]), "executed": 0}
    both(obj(e / "restoration.json"), comparison, "unrelated or failed restore comparison")
    with (work / "replayed-review.json").open("xb") as target:
        target.write(checked)
    return report, fresh, objects, actions


def assessment(p, expected, tracked, roster, state, auth, first, kit, report, ledger, objects, actions, helper):
    [(graph, graph_command), (upstream, command)] = report["receipts"]
    checks = {
        "externalPinsSha256": expected,
        "readerSha256": sha(origin.manifest({k: sha(raw(HERE / k)) for k in READER})),
        "coldReaderSha256": first["checks"]["readerSha256"], "workflowSha256": tracked[WORKFLOW],
        "restoreReviewSourceSha256": tracked[REVIEW], "trackedFiles": len(tracked),
        "evidenceFiles": len(roster), "stateFiles": len(state), "cacheFiles": report["inventory"]["files"],
        "proofEdges": report["proofEdges"], "theorems": report["theorems"],
        "assemblySha256": roster["assembly.json"], "sdkLockSha256": roster["sdk.lock.json"],
        "cliSha256": kit["proven"], "operatorSha256": kit["proven-prepare"], "kitMembers": kit,
        "planSha256": roster["controls/plan.json"], "guestCommandSha256": roster["guest/invocation.json"],
        "cliCommandSha256": roster["result/commission/command.json"], "graphCommandSha256": graph_command,
        "graphEventsSha256": roster[REQUESTS + graph + "/events.jsonl"],
        "upstreamEventsSha256": roster[REQUESTS + upstream + "/events.jsonl"],
        "shutdownSha256": roster["native/broker/shutdown/command.json"],
        "cacheActionsSha256": actions, "productsSha256": ledger["productsSha256"], "objectsSha256": objects,
        "seededSha256": roster["result/seeded.json"], "observedSha256": roster["result/commission/observed.json"],
        "cacheFinalSha256": roster["result/cache-final.json"], "sdkInventorySha256": roster["before.json"],
        "nativeInventorySha256": roster["native-inventory.json"],
    }
    return {
        **p, "format": "proven.restore-replay.v1", "result": "MATCH", "signed": False, "releaseCredit": False,
        "repository": REPO, "workflow": WORKFLOW, "coldRun": auth["run"], "coldRevision": auth["revision"],
        "rawColdReceiptSha256": auth["coldReceiptSha256"], "restoreComparisonSha256": roster["restoration.json"],
        "reviewSha256": roster["restore-review.json"], "restoreInputSha256": roster["worker-restore.json"],
        "workerSha256": auth["workerSha256"], "compilerSha256": helper.client.CLIENT, "engineSha256": helper.ENGINE,
        "cacheSha256": auth["cold"]["tarSha256"], "cacheManifestSha256": auth["cacheManifestSha256"],
        "upstreamProjectionSha256": ledger["upstreamProjectionSha256"], "librarySha256": ledger["librarySha256"],
        "coldProjectionSha256": auth["projectionSha256"], "projectionSha256": roster["restored/projection.json"],
        "graphSha256": report["graphSha256"], "commandSha256": command, "spawnsSha256": report["spawnsSha256"],
        "restored": report["diskHits"], "executed": 0, "checks": checks,
    }


def library_check(subject, first, auth, ledger, descriptor, plan, helper):
    """Check the final consumer's exact schema in memory. Never publish or stage a lock."""
    cold_pin, restoration_pin = sha(wire(first)), sha(wire(subject))
    fields(subject, {
        "format": "proven.restore-replay.v1", "result": "MATCH", "signed": False, "releaseCredit": False,
        "restored": 56, "executed": 0, "coldRun": first["run"], "coldRevision": first["revision"],
        "coldAssessmentSha256": cold_pin, "authorizationSha256": sha(wire(auth)),
        "rawColdReceiptSha256": first["coldReceiptSha256"], "workerSha256": first["workerSha256"],
        "cacheSha256": first["cold"]["tarSha256"], "cacheManifestSha256": first["cacheManifestSha256"],
        "coldProjectionSha256": first["projectionSha256"],
        "upstreamProjectionSha256": first["checks"]["upstreamProjectionSha256"],
        "librarySha256": first["checks"]["librarySha256"],
        "compilerSha256": plan["clientSha256"], "engineSha256": plan["engineSha256"],
    }, "different final library identities")
    need(auth["assessmentSha256"] == cold_pin and len({cold_pin, restoration_pin,
         subject["rawColdReceiptSha256"], subject["restoreComparisonSha256"]}) == 4,
         "raw receipts cannot replace independent reviews")
    lock = {
        "format": "proven.worker-library.v1", "releaseCredit": False,
        **{k: subject[k] for k in ("workerSha256", "compilerSha256", "engineSha256", "cacheSha256",
                                   "cacheManifestSha256", "upstreamProjectionSha256", "librarySha256")},
        "coldReceiptSha256": cold_pin, "restoreReceiptSha256": restoration_pin, "library": ledger["library"],
    }
    need(sha(wire(lock["library"])[:-1]) == lock["librarySha256"] == ledger["librarySha256"]
         and lock["upstreamProjectionSha256"] == ledger["upstreamProjectionSha256"], "different library digest")
    both(helper.storage.approved_cache(lock, plan, descriptor), descriptor["files"], "cache predicate mismatch")


def compare(pins, expected, records, archives, cold_pins, cold_records, prior_root, operator, helper, work):
    origin.frozen(HERE, COLD, pins, records, archives / "worker-kit.zip", archives / "worker-commission.zip",
                  cold_pins, cold_records, prior_root, operator, helper / "restore.py", helper / "proposal.json")
    need(work.resolve(strict=True) == work and not any(work.iterdir()), "unclean replay destination")
    p = campaign.pins(pins, expected)
    first = bound.pinned(cold_pins, p["coldPinsSha256"])
    steps = campaign.hosted(records, p)
    campaign.consecutive(obj(cold_records / "run.json", first["runSha256"]), obj(records / "run.json", p["runSha256"]))
    tracked = origin.measured(operator, p["sourcesSha256"])
    auth, accepted = campaign.handoff(operator, tracked, p, first)
    campaign.measurements(raw(records / f"{p['job']}.log", p["jobLogSha256"], 16 * bound.MIB),
                          steps[8], accepted["checks"]["cacheBytes"])
    storage, observer = imports(operator, helper, tracked)
    closure(operator, helper)
    selected = operator / HANDOFF / (p["authorizationSha256"] + ".json")
    both(storage.authorization_record(selected, p["authorizationSha256"]), auth, "wrong restore scope")
    refs = aliases(records, archives, p)
    with packets.archive(archives, "commission", refs, storage) as stream:
        roster, state, checks = packets.audit(stream, work, p["inventorySha256"], storage.storage)
    e = work / "iteration/evidence"
    campaign.copies(operator, tracked, e, roster)
    descriptor, previous, prior_report = validation.originals(
        e, prior_root, p, first, cold_records, auth, accepted)
    build = obj(e / "assembly.json")
    with packets.archive(archives, "kit", refs, storage) as stream:
        kit = packets.kit(stream, roster, build)
    validation.examine(e, prior_root / "iteration/evidence", roster, tracked, steps, p, auth,
                       descriptor, previous, prior_report, storage, build)
    print("Matched both campaign records, handoff, new kit and complete SDK inventory", flush=True)
    observed = review(work, p, auth, roster, state, checks, prior_report, previous, descriptor["files"],
                      storage, observer)
    report, ledger, objects, actions = observed
    closure(operator, helper)
    both(origin.measured(operator, p["sourcesSha256"]), tracked, "changed restore controller")
    both(campaign.hosted(records, campaign.pins(pins, expected)), steps, "changed restore provenance")
    actual = {f.relative_to(e).as_posix(): sha(raw(f, limit=256 << 20))
              for f in e.rglob("*") if not f.is_dir()}
    both(actual, {k: v for k, v in roster.items() if not k.startswith("engineering/")}, "changed evidence")
    result = assessment(p, expected, tracked, roster, state, auth, accepted, kit, report,
                        ledger, objects, actions, storage)
    plan = obj(e / "worker-components.json", auth["workerSha256"])["plan"]
    library_check(result, accepted, auth, ledger, descriptor, plan, storage)
    payload = wire(result)
    folder = work / "pending"
    folder.mkdir(mode=0o700)
    path = folder / (sha(payload) + ".json")
    with storage.storage.output(path, 0o400) as output:
        output.write(payload)
    need(raw(path) == payload and payload == storage.storage.encode(result) + b"\n", "changed private comparison")
    folder.rename(work / "draft")
    print("Independent restore assessment candidate", sha(payload))


if __name__ == "__main__":
    try:
        compare(Path("/pins.json"), sys.argv[1], Path("/records"), Path("/archives"),
                Path("/cold.json"), Path("/cold-records"), Path("/prior"), Path("/operator"),
                Path("/helper"), Path("/replay"))
    except Exception as error:
        sys.exit("REFUSED " + campaign.failure(error))
