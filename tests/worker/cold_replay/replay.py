"""Independent offline replay. The only possible outputs are two detached private drafts."""

import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import builder
from bound import PINS, REPO, WF, both, decode, digest, fields, hosted, need, obj, pinned, raw, sha, wire
import origin
import packets

READER = ("bound.py", "origin.py", "builder.py", "packets.py", "replay.py", "verify.sh")
HELPER = "0613c0ab16465a1e2a88bb1df81220135b3ff2be5cf02d55b6691540164e1857"
PROPOSAL = "4a60658ed1d538bec8b206d508a3174ca138ec7e0506d4e9baa18482df2115be"
REVIEW = "toolchain/iteration/loopback/commission_review.py"
REQUIRED = {
    "after.json", "artifact.json", "assembly-input.json", "assembly.json", "before.json", "builder",
    "commission-aliases.json", "commission-cache.json", "commission-cold.json", "commission-products.json",
    "commission-projection",
    "commission-review.json", "controls", "controls.json", "engineering", "generation", "guest",
    "lease-review.json", "native", "native-inventory.json", "original", "result", "sdk.lock.json",
    "worker-cache.json", "worker-components.json", "worker.json", "workspace",
}


# Collection uses readlink without following guest paths. Recheck the raw
# records independently of commission_aliases.verify() and the action graph.
ALIASES = "commission-aliases.json"
EXECROOT = "/work/guest/home/.cache/bazel/_bazel_tester/ec754d40a506e7809bd8b5ea8888a4f2/execroot/_main/"
LIBRARY = "bazel-out/k8-fastbuild/bin/external/rattle+/library/"
LINKS = {f"{LIBRARY}{k}/{k}.rts": f"{LIBRARY}{k}/{k}.rto"
         for k in ("access", "alloc", "core", "global", "heap", "os", "std")}


def links(e, roster, products):
    data = raw(e / ALIASES, roster[ALIASES], limit=16 << 10)
    record = decode(data)
    literal = record["links"]
    need(type(literal) is dict and literal.keys() == LINKS.keys() and not literal.keys() & products.keys(),
         "missing, extraneous or executed development link")
    expected = {"format": "proven.bazel-library-aliases.v1", "releaseCredit": False, "links": literal}
    need(data == json.dumps(expected, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=False).encode()
         + b"\n", "different alias record")
    for name, target in LINKS.items():
        need(literal[name] in (target.rsplit("/", 1)[1], EXECROOT + target)
             and target in products and digest(products[target]), "unrelated development link target")


def lifetimes(run, commands):
    """Sort by opening time, independently of the observer's primary-key order."""
    seen, groups = set(), {}

    def bounded(value, bits=64):
        need(type(value) is int and 0 < value < 2**bits, "bad directory identity or time")
        return value

    start, stop = bounded(run["startNs"]), bounded(run["stopNs"])
    for key, row in commands.items():
        request = row["request"]
        folder = (bounded(request["device"]), bounded(request["inode"]))
        sandbox = bounded(request["sandbox"], 32)
        a, b, c = (bounded(row[k]) for k in ("acceptedNs", "receivedNs", "closedNs"))
        need(start <= a < b <= c <= stop and sandbox not in seen and row["primary"] == key,
             "invalid custody or reused sandbox")
        seen.add(sandbox)
        groups.setdefault(folder, []).append((a, b, c, sandbox, key))

    result = []
    for (device, inode), values in sorted(groups.items()):
        prior = None
        for a, b, c, sandbox, key in sorted(values):
            need(prior is None or prior < a, "touching or overlapping directory lifetime")
            result.append({"device": device, "inode": inode, "sandbox": sandbox, "primary": key,
                           "acceptedNs": a, "receivedNs": b, "closedNs": c,
                           "gapNs": a - prior if prior is not None else None})
            prior = c
    return result


def chronology(work, e, roster, report):
    prefix = "native/broker/requests/" + report["receipts"][1][0] + "/"
    run = obj(e / prefix / "command.json", roster[prefix + "command.json"])
    journal = obj(e / prefix / "dispatch.json", roster[prefix + "dispatch.json"], limit=16 << 20)
    rows = journal["commands"]
    need(len(rows) == 51 and rows.keys() == report["commands"].keys(), "different dispatch set")
    record = {"releaseCredit": False, "signed": False, "dispatchSha256": roster[prefix + "dispatch.json"],
              "intervals": lifetimes(run, rows)}
    with (work / "checked-lifetimes.json").open("xb") as target:
        target.write(wire(record))


def stages(folders, files, base):
    # The host flock is listed by stage only. Its contents are never a
    # native receipt or a reason to admit another unmeasured file.
    lock = base + "/host.lock"
    need(lock not in files and lock not in folders and not folders & files.keys(), "wrong host lock or stage")
    return [{"path": k, "type": "directory" if k in folders else "file"}
            for k in sorted(folders | files.keys() | {lock})]


def imports(operator, helper, tracked):
    raw(helper / "restore.py", HELPER)
    raw(helper / "proposal.json", PROPOSAL)
    raw(operator / REVIEW, tracked[REVIEW])
    sys.path[:0] = [str(helper), str(operator), str(operator / "toolchain/install-checks")]
    import restore
    from toolchain.iteration.loopback import commission_review as review
    need(Path(restore.__file__) == helper / "restore.py" and Path(review.__file__) == operator / REVIEW
         and review.prepare.REPO == operator, "unexpected controller import")
    return restore, review


def checked_imports(operator, helper):
    for module in list(sys.modules.values()):
        name = getattr(module, "__file__", None)
        if name and not name.startswith("<"):
            path = Path(name).resolve(strict=True)
            need(any(path.is_relative_to(base) for base in (HERE, operator, Path("/usr/lib")))
                 or path == helper / "restore.py", "unexpected Python module")


def requests(e, prefix, checks, report, observer, source):
    """Match copy-starter and both OpenAPI authorizations, with no proving transaction."""
    new = obj(e / "result/new/stdout")
    generated = obj(e / "result/generate-baseline/stdout")
    run = generated["runId"]
    receipts = [v.split("/")[1] for v in obj(e / "generation/state.json")["checkerReceipts"]]
    jobs = [new["data"]["request"], *receipts]
    need(len(jobs) == len(set(jobs)) == 3, "missing or reused checker request")
    filenames = {"identities.json", "invocation.json", "process.json", "session.json", "stdin", "stdout", "stderr"}
    expected = {prefix + k + "/" + name for k in jobs for name in filenames | {"final.json"}}
    need(checks.keys() == expected, "unexpected direct checker evidence")
    rights = [{"target": "service", "access": "execute"}, {"target": "authority", "access": "read"},
              *({"target": key, "access": "read"} for key in sorted(source)),
              {"target": "evidence", "access": "execute"}, {"target": "artifacts", "access": "execute"}]
    nonces = set()
    checker = None
    for request, step in zip(jobs, ("copy-starter", "generate", "openapi-output"), strict=True):
        group = prefix + request + "/"
        row = {k: checks[group + k] for k in filenames}
        final = decode(checks[group + "final.json"])
        challenge = final["challenge"]
        nonce, owner = challenge["nonce"], challenge["request"]
        need(type(owner) is int and 0 < owner < 2**64 and str(owner) == request and type(nonce) is int
             and 0 < nonce < 2**64 and nonce not in nonces, "invalid or repeated challenge")
        nonces.add(nonce)
        both(final, {"status": "consumed", "failure": None,
                     "challenge": {"nonce": nonce, "request": owner},
                     "files": {k: sha(v) for k, v in row.items()}}, "changed checker transaction")
        session = decode(row["session.json"])
        checker = checker or session["checker"]
        fields(session, {"challenge": challenge, "checker": checker, "stage": "authorize", "version": 1},
               "mixed checker identity")
        need(checker["compiler"] == observer.policy.PRISTINE and row["stdout"] == f"1 1 {nonce} {owner} 0\n".encode()
             and not row["stderr"], "wrong checker or challenge response")
        fields(decode(row["process.json"]), {"exit": 0, "signal": None, "failure": None,
                                             "sent": len(row["stdin"])}, "failed checker")
        starter = step == "copy-starter"
        invocation = (new if starter else generated)["invocationId"]
        transaction = invocation if starter else run
        cmd = ["new", 'New { name: "my-api" }'] if starter else ["openapi", "Openapi { check: true }"]
        # Match host/gate.rs and the installed host_plan authority at this revision.
        action = {"primary": "service",
                  "caller": sha(wire(["local-cli", report["cliSha256"], invocation])[:-1]),
                  "command": sha(wire([*cmd, "authorize", step, "/work/guest/my-api",
                                       transaction, report["sdkLockSha256"]])[:-1])}
        data = decode(row["invocation.json"])
        fields(data, {"trusted": {"shape": "preflight"}, "observed": {"shape": "preflight"}},
               "wrong authorization shape")
        scope = data["proposal"]["scope"]
        both(scope, {"project": "hello", "profile": "general-v1", "run": transaction,
                     "revision": report["controller"], "inputs": digest(scope["inputs"])}, "wrong request scope")
        fields(data["proposal"], {"action": action, "stage": "authorize", "effects": rights},
               "wrong proposed preflight")
        fields(data["authority"], {"action": action, "stage": "authorize", "active": True, "isolated": True,
                                   "rights": rights, "live": scope, "reviewed": scope}, "wrong checker authority")
    return jobs[0]


def state_join(e, roster, state, checks, report, observer):
    """The visible app and the independently copied generation must agree byte for byte."""
    run = obj(e / "generation/state.json")["runId"]
    need(report["generation"] == observer.core.private(report["sdkLockSha256"]) + "/records/" + run + ".json",
         "different generation receipt")
    generation = {k[11:]: v for k, v in roster.items() if k.startswith("generation/")}
    live = {"guest/my-api/out/" + run + "/" + k: v for k, v in generation.items()}
    live.update({"guest/my-api/" + k[7:]: v for k, v in generation.items() if k.startswith("source/")})
    prefix = observer.core.private(report["sdkLockSha256"]) + "/checker/requests/"
    starter = requests(e, prefix, checks, report, observer, [k for k in generation if k.startswith("source/")])
    live.update({k: sha(v) for k, v in checks.items() if k.startswith(prefix + starter + "/")})
    for key, value in generation.items():
        if key.startswith("acceptance/") and not key.endswith("/receipt.json"):
            live[prefix + key.removeprefix("acceptance/")] = value
    both(state, live, "different final project, checker copies or unexpected state")


def application_files(e, roster, report, observer):
    expected = {"host.json", "admission.json", "drain.json", "peer.stderr", "generation.log",
                "inputs.json", "ready.json", "generate-baseline/files.json",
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
    base = observer.core.private(report["sdkLockSha256"])
    folders = {"actions", "broker", "broker/requests", "broker/shutdown", "cache", "guest",
               "guest/cache", "guest/cache/proven", base, base + "/checker", base + "/records",
               "guest/home", "guest/my-api", "guest/tmp", "module", "tmp"}
    folders.update("broker/requests/" + k for k, _ in report["receipts"])
    both(obj(e / "native-inventory.json"), {"releaseCredit": False, "signed": False, "files": files,
                                          "unexpected": [], "stages": stages(folders, files, base)},
         "different final native inventory or live operator socket")


def verify_review(work, roster, state, checks, p, observer):
    need({k.split("/")[0] for k in roster} == REQUIRED, "incomplete or unexpected audit evidence")
    e = work / "iteration/evidence"
    report = observer.review(work / "iteration")
    fields(report, {"format": "proven.worker-commission-review.v1", "status": "OBSERVED",
                    "controller": p["revision"], "session": f"gh-{p['run']}-1", "signed": False,
                    "releaseCredit": False, "unobservedImages": [], "observedImages": 51},
           "incomplete independent review")
    # Match the raw bytes that the cold operator's common.write would produce.
    reconstructed = json.dumps(report, sort_keys=True, indent=2, allow_nan=False,
                               ensure_ascii=False).encode() + b"\n"
    need(reconstructed == raw(e / "commission-review.json", roster["commission-review.json"]),
         "different review serialization")
    with (work / "replayed-review.json").open("xb") as target:
        target.write(reconstructed)
    chronology(work, e, roster, report)
    application_files(e, roster, report, observer)
    state_join(e, roster, state, checks, report, observer)
    return report


def subject(p, roster, report):
    [(graph, prev), (upstream, last)] = report["receipts"]
    prefix = "native/broker/requests/"
    need(graph != upstream and prev == roster[prefix + graph + "/command.json"]
         and last == roster[prefix + upstream + "/command.json"]
         and report["dispatchSha256"] == roster[prefix + upstream + "/dispatch.json"],
         "different upstream receipt or command order")
    return {
        "signed": False, "releaseCredit": False, "mode": "restore-only", "repository": REPO, "workflow": WF,
        **{k: p[k] for k in ("run", "revision", "attempt", "commission", "cold", "inventorySha256")},
        "coldReceiptSha256": roster["commission-cold.json"], "workerSha256": roster["worker-components.json"],
        "cacheManifestSha256": roster["worker-cache.json"], "reviewSha256": roster["commission-review.json"],
        "projectionSha256": roster["commission-projection/projection.json"],
        "dispatchSha256": report["dispatchSha256"], "commandSha256": last,
    }


def projection(work, common, roster, restore):
    files, descriptor, ledger = restore.verify_cold(common, work, roster)
    expected = {k.split("/", 1)[1]: v for k, v in roster.items() if k.startswith("commission-projection/")}
    fresh = {f.name: sha(raw(f)) for f in (work / "projection").iterdir()}
    both(fresh, expected, "different projection membership")
    need(sha(descriptor) == common["cacheManifestSha256"] and ledger["restored"] is False,
         "different cold manifest")
    links(work / "iteration/evidence", roster, ledger["products"])
    return files, ledger


def drafts(common, p, assessment, restore):
    review = {**common, "format": "proven.cold-replay.v1", "result": "MATCH", "job": p["job"],
              "kit": p["kit"], **{k: p[k] for k in PINS}, "checks": assessment}
    blob = wire(review)
    proposal = {**common, "format": restore.AUTH, "assessmentSha256": sha(blob)}
    return blob, wire(proposal)


def detach(work, review, proposal, restore):
    """No selector, grant installation or cache import. The pair appears only after both checks."""
    folder, ready = work / "staging", work / "drafts"
    need(not os.path.lexists(ready), "draft destination occupied")
    folder.mkdir(mode=0o700)
    for payload in (review, proposal):
        path = folder / (sha(payload) + ".json")
        with restore.storage.output(path, 0o400) as stream:
            stream.write(payload)
        need(raw(path) == payload, "changed draft")
    record = restore.authorization_record(path, sha(proposal))
    companion = obj(folder / (record["assessmentSha256"] + ".json"), sha(review))
    fields(companion, {"format": "proven.cold-replay.v1", "result": "MATCH",
                       **{k: v for k, v in record.items() if k not in ("format", "assessmentSha256")}},
           "draft pair mismatch")
    folder.rename(ready)


def replay(records, operator, helper, work, pins, expected):
    origin.frozen(HERE, pins, records, operator, helper / "restore.py", helper / "proposal.json")
    need(not any(work.iterdir()) and work.resolve(strict=True) == work, "expected fresh scratch")
    p = pinned(pins, expected)
    steps = hosted(records, p)
    tracked = origin.measured(operator, p["sourcesSha256"])
    restore, observer = imports(operator, helper, tracked)
    checked_imports(operator, helper)
    with packets.archive(records, "commission", p, restore) as stream:
        roster, state, checker = packets.audit(stream, work, p["inventorySha256"], restore.storage)
    e = work / "iteration/evidence"
    origin.copies(operator, tracked, e, roster)
    build = obj(e / "assembly.json")
    with packets.archive(records, "kit", p, restore) as stream:
        kit = packets.kit(stream, roster, build)
    builder.examine(e, roster, tracked, p, steps, restore, build)
    print("Matched tracked sources, assembly steps, kit and launcher", flush=True)
    report = verify_review(work, roster, state, checker, p, observer)
    common = subject(p, roster, report)
    files, ledger = projection(work, common, roster, restore)
    print("Matched independent replay, dispatch, observed images, actions and proof projection", flush=True)
    with packets.archive(records, "cold", p, restore) as stream:
        payload = packets.cache(stream, files, restore)
    checked_imports(operator, helper)
    both(origin.measured(operator, p["sourcesSha256"]), tracked, "changed controller")
    both(hosted(records, pinned(pins, expected)), steps, "changed external anchors")
    actual = {f.relative_to(e).as_posix(): sha(raw(f, limit=256 << 20))
              for f in e.rglob("*") if not f.is_dir()}
    both(actual, {k: v for k, v in roster.items() if not k.startswith("engineering/")}, "changed evidence")
    checks = {
        "externalPinsSha256": expected, "readerSha256": sha(origin.manifest({k: sha(raw(HERE / k)) for k in READER})),
        "restoreHelperSha256": HELPER, "workflowSha256": tracked[WF], "commissionReviewSourceSha256": tracked[REVIEW],
        "trackedFiles": len(tracked), "evidenceFiles": len(roster), "stateFiles": len(state),
        "assemblySha256": roster["assembly.json"], "kitMembers": kit, "sdkLockSha256": roster["sdk.lock.json"],
        "planSha256": roster["controls/plan.json"], "observedImages": report["observedImages"],
        "graphSha256": report["graphSha256"], "spawnsSha256": report["spawnsSha256"],
        "librarySha256": ledger["librarySha256"], "upstreamProjectionSha256": ledger["upstreamProjectionSha256"],
        "cacheFiles": len(files), "cacheBytes": payload, "inventory": report["inventory"],
    }
    assessment, proposal = drafts(common, p, checks, restore)
    detach(work, assessment, proposal, restore)
    print("Private assessment candidate", sha(assessment))
    print("Private restoration candidate", sha(proposal))


if __name__ == "__main__":
    try:
        replay(Path("/records"), Path("/operator"), Path("/helper"), Path("/replay"),
               Path("/pins.json"), sys.argv[1])
    except Exception as error:
        sys.exit("REFUSED " + origin.failure(error))
