"""Read-only, external replay of the four-view unsigned Hello worker exercise.

The caller supplies the separately approved library lock hash and an
authenticated archive. No program, tool or script from the archive runs.
"""

import re
from pathlib import Path

from common import checksum, digest, direct, local, parse, read, require, sha, tree, write
from toolchain.iteration.loopback import commission_audit as a
from toolchain.iteration.loopback import commission_evidence as evidence
from toolchain.iteration.loopback import commission_profile as policy
from toolchain.iteration.loopback import commission_review as common
from toolchain.iteration.loopback import reload_review as q
from toolchain.iteration.loopback import restore_ledger as ledger
from toolchain.iteration.loopback import restore_profile as restore
from toolchain.iteration.loopback import rust_review as core
from toolchain.iteration.loopback import worker_observer as w

h = q.h
REPORT = "worker-program-review.json"
MAX_BYTES = 512 << 20
MAX_FILES = 8192
EMPTY = digest(b"")


def settings(out, sdk, build, manifest, approved):
    library = read(out / "worker-library.json", w.pin(approved))
    grant = w.settings(library, approved)
    for logical, name, pin in (
        ("worker", "worker-components", w.COMPONENTS),
        ("worker-cache", "worker-cache", grant["cacheManifestSha256"]),
        ("worker-library", "worker-library", approved),
    ):
        require(sha(out / (name + ".json")) == sha(sdk / "share/locks" / (logical + ".json")) == pin,
                "different installed worker policy")
    require(build["signed"] is build["releaseCredit"] is manifest["signed"] is manifest["releaseCredit"] is False
            and build["mode"] == "program" and build["cliSha256"] == manifest["cliSha256"]
            and build["operatorSha256"] == manifest["operatorSha256"]
            and sha(out / "sdk.lock.json") == build["sdkLockSha256"] == manifest["sdkLockSha256"],
            "unrelated or signed package")
    return grant


def lineage(out, plan, library, files):
    def prior(pin):
        value = read(out / (w.pin(pin) + ".json"), pin)
        require(digest(w.encode(value) + b"\n") == pin, "noncanonical handoff")
        return value

    cold = prior(library["coldReceiptSha256"])
    assessment = prior(library["restoreReceiptSha256"])
    authority = prior(assessment["authorizationSha256"])
    restore.authorization(authority, assessment["authorizationSha256"], plan["session"])
    expected = {k: v for k, v in authority.items() if k not in ("format", "assessmentSha256")}
    q.fields(cold, {**expected, "format": "proven.cold-replay.v1", "result": "MATCH"},
             "different independent cold replay")
    q.fields(assessment, {
        "format": "proven.restore-replay.v1", "result": "MATCH", "signed": False, "releaseCredit": False,
        "attempt": 1, "repository": "hculap/Proven", "workflow": ".github/workflows/worker-restore.yml",
        "coldRun": cold["run"], "coldRevision": cold["revision"], "rawColdReceiptSha256": cold["coldReceiptSha256"],
        "coldProjectionSha256": cold["projectionSha256"], "coldAssessmentSha256": library["coldReceiptSha256"],
        "restored": 56, "executed": 0, **{k: library[k] for k in (
            "workerSha256", "compilerSha256", "engineSha256", "cacheSha256",
            "cacheManifestSha256", "upstreamProjectionSha256", "librarySha256")},
    }, "wrong restore or library lineage")
    q.fields(cold["checks"], {"cacheFiles": len(files), "observedImages": 51,
              "graphSha256": checksum(assessment["graphSha256"]), "librarySha256": library["librarySha256"],
              "upstreamProjectionSha256": library["upstreamProjectionSha256"]}, "wrong prior cold library")
    q.fields(assessment["checks"], {"cacheFiles": len(files),
              "proofEdges": len(library["library"]["proof-edges.json"]),
              "theorems": len(library["library"]["theorems.json"])}, "different restore coverage")
    require(authority["assessmentSha256"] == library["coldReceiptSha256"]
            and cold["cold"]["tarSha256"] == library["cacheSha256"]
            and cold["workerSha256"] == library["workerSha256"]
            and cold["cacheManifestSha256"] == library["cacheManifestSha256"]
            and len({cold["run"], q.positive(assessment["run"]), int(plan["session"].split("-")[1])}) == 3
            and re.fullmatch("[0-9a-f]{40}", assessment["revision"])
            and len({cold["revision"], assessment["revision"], plan["revision"]}) == 3
            and cold["checks"]["spawnsSha256"] != checksum(assessment["spawnsSha256"])
            and cold["commandSha256"] != checksum(assessment["commandSha256"])
            and cold["projectionSha256"] != checksum(assessment["projectionSha256"]),
            "reused campaign or different handoff")
    return cold, assessment


def preflight(out, plan, marker, approved):
    library = read(out / "worker-library.json", w.pin(approved))
    w.profile(plan, marker, library, approved)
    grant = plan["workerProgram"]
    require(library["cacheSha256"] != restore.ARCHIVE
            and grant["upstreamProjectionSha256"] != restore.PRISTINE_LEDGER,
            "unrelated or pristine cache")
    ledger.topology(library["library"])
    lock = read(out / "sdk.lock.json", plan["sdkLockSha256"])
    component = read(out / "worker-components.json", w.COMPONENTS)
    policy.components_scope(lock, component, w.COMPONENTS)
    assembly = read(out / "assembly.json")
    q.fields(assembly, {
        "mode": "program", "signed": False, "releaseCredit": False, "componentsSha256": w.COMPONENTS,
        "cacheManifestSha256": grant["cacheManifestSha256"], "libraryLockSha256": approved,
        "cliSha256": plan["cliSha256"], "sdkLockSha256": plan["sdkLockSha256"],
    }, "wrong unsigned Program assembly")
    q.exact(read(out / "assembly-input.json"), {
        "format": "proven.commission-assembly.v1", "signed": False, "releaseCredit": False,
        "source": {"revision": plan["revision"]}, "cliSha256": plan["cliSha256"],
        "sdkLockSha256": plan["sdkLockSha256"], "operatorSha256": w.pin(assembly["operatorSha256"]),
    }, "wrong unsigned Program descriptor")
    require(lock["origin"]["sourceRevision"] == plan["revision"]
            and plan["inputs"].keys() == {*policy.CONFIG, "edit.json", "experiment.txt"}
            and all(checksum(v) for v in plan["inputs"].values()), "different launch authority")
    manifest = read(out / "worker-cache.json", grant["cacheManifestSha256"])
    files = manifest["files"]
    q.exact(manifest, {"archiveSha256": library["cacheSha256"], "files": files},
            "different cache archive")
    prefix = restore.CACHE + "/"
    roots = {"lib/worker", "lib/worker/upstream", restore.CACHE}
    expected = {name: {"kind": "directory"} for name in roots | {prefix + d for d in restore.paths(files)}}
    for path, pin in [("share/locks/worker-cache.json", grant["cacheManifestSha256"]),
                      ("share/locks/worker-library.json", approved),
                      *((prefix + name, value) for name, value in files.items())]:
        expected[path] = {"kind": "file", "executable": False, "sha256": pin}
    q.exact({k: v for k, v in lock["entries"].items()
             if k in expected or k.startswith(prefix)}, expected, "different approved cache scope")
    lineage(out, plan, library, files)


def closed_runs(source, records):
    """Bound and check the files already collected by iteration/seal.sh."""
    direct(source, True)
    require(len(records) == len(core.VIEWS) and all(re.fullmatch(core.RUN, k) for k in records)
            and {p.name for p in source.iterdir()} == records.keys(), "different CLI run roots")
    total = 0
    manifest = {}
    for key, anchor in records.items():
        path = direct(source / key, True)
        files = anchor["files"]
        require(anchor["runId"] == key and type(files) is dict and files
                and len(files) + len(manifest) <= MAX_FILES, "wrong or excessive CLI file count")
        for name, pin in files.items():
            info = direct(local(path, name)).stat()
            total += info.st_size
            require(info.st_nlink == 1 and not info.st_mode & 0o6000 and checksum(pin)
                    and total <= MAX_BYTES, "unsafe or excessive CLI evidence")
            manifest[key + "/" + name] = pin
        q.exact(tree(path), files, "different source records")
    return {"format": "proven.worker-runs.v1", "releaseCredit": False, "signed": False,
            "root": "iteration/state/guest/my-api/out", "files": manifest, "bytes": total}


def manifest(root):
    out = root / "evidence"
    plan = read(out / "controls/plan.json")
    base = out / "native" / core.private(checksum(plan["sdkLockSha256"])) / "records"
    records = {}
    for view in core.VIEWS:
        key = read(out / "result" / view / "stdout")["runId"]
        require(re.fullmatch(core.RUN, key) and key not in records, "foreign or repeated CLI run")
        records[key] = read(base / (key + ".json"))
    return closed_runs(root / "state/guest/my-api/out", records)


def node(row, epoch, kind, *, sdk=False, size=None):
    owner = {name: epoch[name] for name in ("uid", "gid")}
    device = epoch["sdkDevice" if sdk else "workDevice"]
    require(list(row) == "device inode uid gid mode links bytes modified changed".split()
            and row["device"] == device and all(row[k] == owner[k] for k in owner)
            and all(type(row[k]) is int and 0 <= row[k] < 1 << 64 for k in (
                "device", "inode", "uid", "gid", "mode", "links", "bytes"))
            and row["inode"] and row["links"], "wrong node, owner or device")
    for field in ("modified", "changed"):
        sec, ns = row[field]
        require(a.bounded(sec) and type(ns) is int and 0 <= ns < 10**9, "bad file stamp")
    mode = row["mode"]
    if kind == "parent":
        require(mode & ~0o055 == 0o40700, "unsafe parent directory")
    elif kind == "link":
        require(mode == 0o120777 and row["links"] == 1, "wrong sandbox link")
    else:
        require(kind == "file" and mode & ~0o355 == 0o100400 and (not sdk or mode == 0o100444)
                and row["links"] == 1 and 0 < row["bytes"] <= 1 << 30, "wrong library file")
    require(size is None or size == row["bytes"], "changed file size")
    return device, row["inode"]


def enrollment(epoch, run, upstream, measurement, device, cas, products):
    peer = run["peer"]
    sdk_mount = int(measurement["sdkMount"].split()[0])
    work_mount = a.bounded(epoch["workMount"])
    members = epoch["members"]
    expected = {
        "planSha256": run["planSha256"], "upstreamSha256": upstream, "engineSha256": w.WORKER,
        "casSha256": q.typed(cas), "productsSha256": q.typed(products), "project": "hello",
        "peerPid": peer["pid"], "peerStart": peer["start"], "uid": peer["uid"], "gid": peer["gid"],
        "sdkDevice": measurement["sdkDevice"], "sdkMount": sdk_mount,
        "workDevice": device, "workMount": work_mount, "members": members,
    }
    require(a.wire(epoch) == a.wire(expected) and list(members) == w.NAMES
            and a.bounded(sdk_mount) != work_mount and a.bounded(device) != epoch["sdkDevice"]
            and a.bounded(peer["uid"]) and a.bounded(peer["gid"]), "different immutable epoch")
    identities, fixed = set(), {str(w.ACTIONS)}
    for member, value in members.items():
        pin = w.pin(products[member])
        original, target = w.location(member, pin)
        require(list(value) == ["sha256", "producer", "installed"]
                and value["sha256"] == cas[str(target.relative_to(w.CACHE))] == pin,
                "uncommitted epoch member")
        fixed.update((str(original), str(target)))
        a.fresh(identities, node(value["producer"], epoch, "file"))
        a.fresh(identities, node(value["installed"], epoch, "file", sdk=True, size=value["producer"]["bytes"]))
    require(len(fixed) == 1 + len(w.NAMES) * 2, "shared library target")
    return fixed


def bindings(row, rule, epoch):
    selected = sorted(set(w.NAMES) & rule["inputs"].keys())
    kind = rule["mnemonic"]
    suffix = {"RattleContracts": "contracts", "RattleTyping": "contracts",
              "RattleTheorem": "contracts", "RattleVerdict": "theorem"}.get(kind)
    actual = row.get("bindings", [])
    require(selected == [k for k in w.NAMES if suffix and k.endswith("." + suffix)]
            and bool(selected) == ("bindings" in row)
            and type(actual) is list and [b["member"] for b in actual] == selected,
            "wrong immutable action inputs")
    links = set()
    for binding in actual:
        name = binding["member"]
        value = epoch["members"][name]
        original, target = (str(p) for p in w.location(name, value["sha256"]))
        before, active = binding["before"], binding["active"]
        expected = {"epochSha256": a.stamp(epoch), "requestSha256": a.stamp(row["request"]),
                    "actionSha256": rule["actionSha256"], "member": name, "sha256": value["sha256"],
                    "original": original, "target": target, "before": before, "active": active, "after": active}
        require(a.wire(binding) == a.wire(expected), "unbound or changed immutable input")
        for view, path, source in ((before, original, "producer"), (active, target, "installed")):
            require(list(view) == ["parent", "link", "file"]
                    and a.wire(view["file"]) == a.wire(value[source]), "substituted file")
            a.fresh(links, node(view["link"], epoch, "link", size=len(path)))
        parent = a.fresh(links, node(before["parent"], epoch, "parent"))
        require(parent == node(active["parent"], epoch, "parent")
                and parent[1] != row["request"]["inode"]
                and before["parent"]["links"] == active["parent"]["links"]
                and before["parent"]["mode"] == active["parent"]["mode"], "substituted parent")
    return len(actual)


def timeline(*stamps):
    wall = elapsed = 0
    for stamp in stamps:
        require(list(stamp) == ["wallNs", "elapsedNs"] and a.bounded(stamp["wallNs"]) >= wall
                and a.bounded(stamp["elapsedNs"]) > elapsed, "nonmonotone worker event")
        wall, elapsed = stamp.values()


def stop(row, call, code, message):
    require(type(row) is dict, "missing retirement record")
    offer = call["offer"]
    expected = {"identity": call["entered"]["identity"], "offer": offer, "exit": code,
                "requests": offer["ticket"], "stderrBytes": len(message),
                "stderrSha256": digest(message), "stoppedAt": row["stoppedAt"]}
    require(a.wire(row) == a.wire(expected), "unrelated worker retirement")
    return row["stoppedAt"]


class Tickets:
    """Derive every active role and generation from the full transcript."""

    def __init__(self, seen):
        self.seen, self.sessions, self.pipes = seen, set(), set()
        self.latest = {}
        self.image = None

    def trace(self, row, request, run, role, code, empty, stderr):
        step = row["trace"]
        prior = self.latest.get(role)
        active = prior is not None and prior["stopped"] is None
        identity = step["entered"]["identity"]
        peer = run["peer"]
        w.claim(identity, set(), set(), peer["pid"], role)
        image = (identity["device"], a.bounded(identity["inode"]))
        require(image[0] == peer["device"] and (self.image is None or self.image == image)
                and a.bounded(identity["start"]) >= peer["start"]
                and re.fullmatch(core.UUID, identity["session"]), "wrong engine or worker session")
        self.image = image
        argv = [w.ENGINE, "--proven-session-v2", *request["argv"][1:]]
        previous = a.stamp(prior) if prior else None
        if active:
            generation = prior["offer"]["generation"]
            ticket = prior["offer"]["ticket"] + 1
            require(a.wire(identity) == a.wire(prior["entered"]["identity"])
                    and a.wire(step["born"]) == a.wire(prior["born"])
                    and argv == prior["argv"], "worker replaced without retirement")
            timeline(prior["finished"], step["activated"])
        else:
            generation = 1 + (prior["offer"]["generation"] if prior else 0)
            ticket = 1
            a.fresh(self.sessions, identity["session"])
            for name in ("pid", "thread"):
                a.pid(self.seen, identity[name])
            for pipe in identity["pipes"]:
                a.fresh(self.pipes, pipe)
            if prior:
                timeline(prior["finished"], step["born"])
            require(step["born"]["wallNs"] >= row["acceptedNs"]
                    and identity["start"] >= request["start"], "worker born before request")
        offer = {"role": role, "session": identity["session"], "generation": generation, "ticket": ticket,
                 "driverArgvSha256": a.stamp(request["argv"]), "argvSha256": a.stamp(argv)}
        require(ticket <= 7 and identity["argvSha256"] == offer["argvSha256"],
                "ineligible worker vector or request count")
        times = {key: step[key] for key in ("born", "activated", "enteredAt", "released", "returnedAt", "finished")}
        timeline(*times.values())
        start, end = times["released"], times["returnedAt"]
        process = {"pid": identity["pid"], "start": identity["start"], "observedImage": True,
                   "startNs": start["wallNs"], "stopNs": end["wallNs"],
                   "elapsedNs": end["elapsedNs"] - start["elapsedNs"],
                   "compiler": w.ENGINE, "compilerSha256": w.WORKER}
        accept, issue, release, received = (a.bounded(row[k]) for k in (
            "acceptedNs", "issuedNs", "startedNs", "receivedNs"))
        require(run["startNs"] <= accept <= times["activated"]["wallNs"]
                <= times["enteredAt"]["wallNs"] <= issue <= release <= process["startNs"]
                <= process["stopNs"] <= received <= times["finished"]["wallNs"]
                <= a.bounded(row["closedNs"]) <= run["stopNs"]
                and process["elapsedNs"] <= run["elapsedNs"], "ticket outside Program or grant")
        nonce = request["nonce"]
        suffix = f"02{ticket:02x}{nonce}"
        entered = {"identity": identity, "answer": "5041" + suffix}
        message = step["returned"]["stderrHex"]
        require(type(message) is str and len(message) <= 1 << 20, "oversize diagnostic")
        raw = bytes.fromhex(message)
        require(not code or raw and raw in stderr and b"app/proofs/Lib.antt:9:41" in raw,
                "worker rejection missing from Program transcript")
        returned = {"process": process, "answer": ("5046" if code else "5056") + suffix,
                    "exit": code, "stderrHex": raw.hex()}
        retired = None
        if code or empty or ticket == 7:
            retired = step["stopped"]
            at = stop(retired, step, code, raw if code else b"")
            if code:
                timeline(start, at, end)
            else:
                timeline(end, at, times["finished"])
        expected = {"offer": offer, "nonce": nonce, "sandbox": request["sandbox"],
                    "device": request["device"], "inode": request["inode"], "driverArgv": request["argv"],
                    "argv": argv, "previousSha256": previous, **times,
                    "token": f"{ticket:02x}{request['sandbox']:08x}{nonce}",
                    "entered": entered, "go": "5047" + suffix, "returned": returned,
                    "stopped": retired, "emptyTest": empty}
        require(a.wire(expected) == a.wire(step), "unrelated worker ticket, frame or ancestry")
        self.latest[role] = expected
        return expected

    def idle(self):
        return {key: {"identity": row["entered"]["identity"], "generation": row["offer"]["generation"],
                      "number": row["offer"]["ticket"], "lastSha256": a.stamp(row)}
                for key, row in sorted(self.latest.items()) if row["stopped"] is None}

    def shutdown(self, data, lower, upper):
        rows = parse(data)
        idle = self.idle()
        require(type(rows) is list and a.wire(rows) + b"\n" == data
                and idle.keys() == w.ROLES and len(rows) == len(idle), "missing retirement")
        previous = None
        for role, row in zip(idle, rows, strict=True):
            current = self.latest[role]
            at = stop(row, current, 0, b"")
            timeline(current["finished"], at)
            if previous:
                timeline(previous, at)
            require(lower <= at["wallNs"] <= upper, "wrong final retirement time")
            previous = at
        return {"sha256": digest(data), "pids": [r["identity"]["pid"] for r in rows]}


def ticket(row, rule, run, pin, result, tickets, ids, dirs, nonces, stderr):
    request, issued = a.opening(row, rule, run, pin, result, tickets.seen, ids, dirs, nonces)
    key = rule["primary"]
    role = Path(key).name
    argv = request["argv"]
    require(role in w.ROLES and key == h.BIN + "app/" + role and argv[0] == w.DRIVER
            and argv[1] == ("verdict" if role == "hello.verdict" else "theorem")
            and argv.count("--tests") == int(role == "hello.tests.theorem")
            and ledger.option(argv, "--output") == key and ledger.option(argv, "--crate-name") == "hello",
            "foreign ticket")
    code = result["exit"]
    empty = role.endswith(".tests.theorem") and result["primary"] == EMPTY
    trace = tickets.trace(row, request, run, role, code, empty, stderr)
    issued.update(generation=trace["offer"], entered=trace["entered"])
    ready = {"grantSha256": a.stamp(issued), "requestSha256": a.stamp(request), "challenge": issued["challenge"]}
    frame = {"readySha256": a.stamp(ready), "returned": trace["returned"]}
    process = trace["returned"]["process"]
    done = {"grantSha256": a.stamp(issued), "readySha256": a.stamp(ready), "resultSha256": a.stamp(frame),
            "process": process, "exit": code}
    expected = {"request": request, "grant": issued, "ready": ready, "result": frame, "completion": done,
                "acknowledged": {"completionSha256": a.stamp(done), "nonce": request["nonce"]},
                "primary": key, "family": row["family"], **{k: row[k] for k in (
                    "acceptedNs", "issuedNs", "startedNs", "receivedNs", "closedNs")},
                "inputsSha256": result["inputsSha256"], "outputsSha256": result["outputsSha256"], "trace": trace}
    require(a.wire(expected) == a.wire(row), "different ticket grant, completion or acknowledgment")
    return {**result, "owner": rule["owner"], "mnemonic": rule["mnemonic"], "sandbox": request["sandbox"],
            "pid": request["pid"], "process": process, "actionSha256": rule["actionSha256"],
            "spawnSha256": rule["spawnSha256"], "grantSha256": a.stamp(issued),
            "completionSha256": a.stamp(done), "traceSha256": a.stamp(trace),
            "offer": trace["offer"], "retired": trace["stopped"] is not None, "refusal": None}


def upstream(link, library, files):
    log = link / "upstream/spawns.json"
    receipt = read(link / "upstream/receipt.json")
    query = q.raw(link / "graph/program.json")
    identifier = read(link / "upstream/command.json")["invocation"]
    _, rules, actions, _ = a.approval(query, identifier)
    observed = ledger.Projection()
    _, products, keys = a._upstream(h.spawns(log), rules, actions, restoration=observed)
    actual = observed.finish(products)
    q.exact(actual["library"], library["library"], "different restored proof library")
    pin = library["upstreamProjectionSha256"]
    require(pin == actual["upstreamProjectionSha256"]
            and actual["librarySha256"] == library["librarySha256"], "different restored graph")
    steps = {}
    for row in h.spawns(log):
        key = min(row["listedOutputs"])
        steps[key] = {"target": row["targetLabel"], "mnemonic": row["mnemonic"],
                      "runner": "disk cache hit", "cacheHit": True, "startTime": row["metrics"]["startTime"],
                      "inputs": len(row["inputs"]), "outputs": len(row["actualOutputs"]),
                      "sha256": actual["steps"][key]}
    q.fields(receipt, {"projectionSha256": pin, "actions": steps}, "different upstream receipt")
    require(receipt.keys() == {"invocation", "libraryLockSha256", "compilerSha256", "cacheArchiveSha256",
                              "projectionSha256", "executed", "reused", "actions", "logs"},
            "unexpected upstream authority")
    return products, {**observed.sources, **products}, {
        "cacheActionsSha256": q.typed(keys), "graphSha256": digest(query),
        "upstreamProjectionSha256": pin, "spawnsSha256": sha(log), "steps": len(steps),
        "sourcesSha256": actual["sourcesSha256"], "librarySha256": actual["librarySha256"],
        **evidence.cache(files, products, keys),
    }


def authorization(graph, original, program, cold):
    # The locked cold graph supplies the typed action IDs. The independently
    # matched current protobuf is committed byte for byte on every warm call.
    nodes, _ = h.plan(graph)
    [config] = {node["configurationId"] for node in parse(graph)["actions"]
                if node["mnemonic"].startswith("Rattle")}
    rules, publication = {}, None
    for key in sorted(h.PROGRAM | (h.LIBRARY if cold else set())):
        row = nodes[key]
        owner, kind, args = row["label"], row["mnemonic"], row["args"]
        inputs, outputs = dict(sorted(row["inputs"].items())), dict(sorted(row["outputs"].items()))
        action = {"owner": owner, "mnemonic": kind, "key": checksum(row["key"]),
                  "configuration": config, "arguments": args, "inputs": inputs,
                  "outputs": outputs, "primary": key}
        if key == h.APP:
            require(kind == "RattlePublish", "unexpected publication")
            publication = a.stamp(action)
            continue
        require(args[0] == w.DRIVER and inputs[w.DRIVER] is False and outputs[key] is False
                and "--unproved" not in args and "--proven-session-v2" not in args
                and ledger.option(args, "--output") == key, "unrelated compiler rule")
        rules[key] = {"owner": owner, "spawnSha256": a.stamp(args), "primary": key,
                      "mnemonic": kind, "argv": args, "inputs": inputs,
                      "outputs": outputs, "actionSha256": a.stamp(action)}
    approved = {"invocation": program["invocation"], "project": "hello", "graphSha256": h.CONFIG,
                "querySha256": digest(original), "inputsSha256": program["inputsSha256"], "cold": cold,
                "publicationSha256": checksum(publication), "rules": rules}
    return a.stamp(approved), rules, nodes


def executions(path, view, nodes, source, prior):
    current, runtime, _ = w.application(h, path, nodes, view)
    planned = {**runtime, **current}
    consumed, produced, results, keys = {}, {}, {}, set()
    for row in h.spawns(path):
        [key] = planned.keys() & set(row["listedOutputs"])
        rule = nodes[key]
        cache_key = a.fresh(keys, a.action_key(row))
        files = a.artifacts(row["inputs"], True, program=True)
        outputs = a.artifacts(row["actualOutputs"], program=True)
        a.layout(files, rule["inputs"], key)
        a.layout(outputs, {k: v for k, v in rule["outputs"].items() if not row["exitCode"] or k != key}, key)
        require(key not in consumed and not outputs.keys() & (produced.keys() | prior.keys()),
                "duplicate Program producer")
        consumed[key] = files
        produced.update(outputs)
        results[key] = {
            "inputsSha256": q.typed(files), "outputsSha256": q.typed(outputs), "outputs": len(outputs),
            "primary": outputs.get(key), "exit": row["exitCode"], "actionCacheKey": cache_key,
            "spawnWindowMs": h.window(row),
        }
    generated = {p + "/" + k: v for p, files in source.items() for k, v in files.items()}
    require(not generated.keys() & (prior.keys() | produced.keys()) and consumed.keys() == planned.keys(),
            "overlapping or incomplete source scope")
    known = {**prior, **generated, **produced}
    for key, observed in consumed.items():
        expected = {}
        for name, tree_input in nodes[key]["inputs"].items():
            if tree_input:
                members = {k: v for k, v in known.items() if k.startswith(name + "/")}
                require(members, "missing dependency tree")
                expected.update(members)
            else:
                expected[name] = known[name]
        q.exact(observed, expected, "different producer or missing tree member at " + key)
    fresh_runtime = {k: v for k, v in produced.items() if k.startswith(h.RUNTIME)}
    return results, fresh_runtime


class Program:
    def __init__(self, library, files, broker):
        self.library, self.files, self.broker = library, files, broker
        self.tickets = Tickets(broker.seen)
        self.nonces, self.sandboxes, self.challenges = set(), set(), set()
        self.directories = set()
        self.graph = self.epoch = self.prior = self.fixed = self.boundary = self.restored = None
        self.paths = set()

    def check(self, view, run, source):
        cold = view == "baseline"
        require(cold == (self.epoch is None), "repeated or missing cold Program")
        link = run / "build/link"
        require(read(run / "build/request.json")["cache"] == self.library["cacheSha256"],
                "different Program cache")
        folder = link / "program"
        command = read(folder / "command.json")
        query = q.raw(link / "graph" / ("program.json" if cold else "program.pb"))
        if cold:
            self.graph = self.broker.reader.current(query)
            restored, self.prior, self.restored = upstream(link, self.library, self.files)
        else:
            self.broker.reader.current(self.graph, query)
        # Compare actual spawns with the same typed actions, including the
        # publication, even on a view in which the verifier must reject.
        pin, rules, nodes = authorization(self.graph, query, command, cold)
        results, fresh_runtime = executions(folder / "spawns.json", view, nodes, source, self.prior)
        if cold:
            self.prior.update(fresh_runtime)
        else:
            require(not fresh_runtime, "second runtime authority")
        log = direct(folder / "dispatch.json")
        require(0 < log.stat().st_size <= 16 << 20, "oversize dispatch")
        raw = q.raw(log)
        journal = parse(raw)
        if cold:
            self.epoch = journal["enrollment"]
            self.paths = enrollment(self.epoch, command, self.broker.library, self.broker.measurement,
                                    self.broker.admission["peer"]["control"]["device"], self.files, restored)
        proof = self.replay(raw, journal, command, pin, rules, results, q.raw(folder / "stderr"))
        require(proof["dispatchSha256"] == command["files"]["dispatch.json"], "changed dispatch")
        return proof

    def replay(self, raw, journal, run, pin, rules, results, stderr):
        rows = journal["commands"]
        expected = set(rules)
        failed = run["code"] == 1
        if failed:
            expected.remove(h.APP + ".verdict")
        require(type(rows) is dict and list(rows) == sorted(expected)
                and results.keys() == (expected if failed else expected | {h.APP}),
                "missing or surplus Program command")
        checked, dirs, missing = {}, self.directories, []
        for key, row in rows.items():
            rule, result = rules[key], results[key]
            require(row["request"]["device"] == self.epoch["workDevice"]
                    and ("bindings" not in row or list(row)[-1] == "bindings"),
                    "different sandbox device or binding order")
            linked = bindings(row, rule, self.epoch)
            original = {k: v for k, v in row.items() if k != "bindings"}
            if Path(key).name in w.ROLES:
                proof = ticket(original, rule, run, pin, result, self.tickets, self.sandboxes,
                               dirs, self.nonces, stderr)
            else:
                require(result["exit"] == 0, "unexpected batch failure")
                proof = a.action(original, rule, run, pin, result, self.tickets.seen,
                                 self.sandboxes, dirs, self.nonces)
            if proof["refusal"]:
                missing.append(key)
            spawn_interval(run, row, result["spawnWindowMs"])
            checked[key] = {**proof, "bindings": linked, "receiptSha256": a.stamp(row)}
        idle = self.tickets.idle()
        require(raw == a.wire({
            "format": "proven.compiler-actions.v1", "approvalSha256": pin, "invocation": run["invocation"],
            "commands": rows, "idle": idle, "enrollment": self.epoch,
        }), "different grant, enrollment, idle state or journal")
        return {"commands": checked, "idle": idle, "unobservedImages": missing,
                "approvalSha256": pin, "epochSha256": a.stamp(self.epoch), "dispatchSha256": digest(raw),
                "publication": results.get(h.APP)}

    def census(self, item, idle):
        peer = self.broker.admission["peer"]["ids"][0]
        fixed = item["fixed"]
        require(fixed.keys() == self.paths and (self.fixed is None or self.fixed == fixed),
                "changed descriptor scope")
        used, pipes = set(), set()
        for number in fixed.values():
            require(8 <= a.bounded(number, 32) < 1 << 20, "wrong library descriptor")
            a.fresh(used, number)
        self.fixed = fixed
        for role, worker in idle.items():
            w.claim(worker["identity"], used, pipes, peer, role)
        q.exact(item, {"idle": idle, "fixed": fixed, "descriptors": sorted(used)},
                "unexpected idle descriptors")

    def tip(self, root, low, high, *, boundary=None, terminal=False):
        data = q.raw(root / "worker-tip.raw")
        event = read(root / "worker-tip.json")
        nonce = a.fresh(self.challenges, event["nonce"])
        previous, idle = self.broker.requests, self.tickets.idle()
        w.response(data, nonce, previous, idle)
        sent, received, checked = (q.positive(event[k]) for k in ("sentNs", "receivedNs", "checkedNs"))
        require(low <= sent <= received <= checked <= high, "unsynchronized authority check")
        state = event["state"]
        if previous:
            self.census(state, idle)
            q.exact(state, self.boundary if terminal else boundary, "unrelated idle snapshot")
            self.boundary = state
        else:
            require(state is boundary is None and not terminal, "authority before first Program")
        q.exact(event, {"nonce": nonce, "count": len(previous), "replySha256": digest(data), "state": state,
                        "sentNs": sent, "receivedNs": received, "checkedNs": checked, "releaseCredit": False},
                "stale or foreign challenge")
        return digest(data)


def spawn_interval(run, row, window):
    """Correlate a single wrapper's timestamps with its own dispatch.

    The Bazel log quantizes start time and elapsed time independently to
    milliseconds. Their sum can precede the real end by less than 2 ms.
    Preserve the stricter nanosecond order checks on the broker records.
    """
    low, high = window
    require(run["startNs"] // 10**6 <= low <= high <= run["stopNs"] // 10**6 + 1,
            "stale execution timestamp")
    # Each integer truncation can discard at most 999,999 ns.
    require(low * 10**6 <= row["acceptedNs"] < row["closedNs"] <= high * 10**6 + 2 * 999_999,
            "dispatch outside its own spawn")


def setup(raw, plan, bundle, starter, baseline, admission):
    host = read(raw / "host.json")
    q.fields(host, {"interfaces": [[1, "lo"]], "networkNamespace": admission["observer"]["network"],
                    "clock": "CLOCK_MONOTONIC", "tracerPid": 0}, "unexpected observer context")
    require(host["machine"][0] == "Linux" and host["machine"][-1] == "x86_64"
            and "avx2" in host["flags"].split(), "wrong execution host")
    q.members(raw, {"host.json", "peer.stderr", "findings.json", "admission.json", "drain.json",
                    "new", *core.VIEWS, *(view + ".inputs.json" for view in core.VIEWS),
                    "worker-tip.json", "worker-tip.raw"})
    files = {"invocation.json", "launch.json", "command.json", "stdout", "stderr",
             "worker-tip.json", "worker-tip.raw"}
    for view in ("new", *core.VIEWS):
        q.members(raw / view, files if view == "new" else files | {"observed.json", "transport.json"})
        q.lines(raw / view / "stdout", 1)
        require(not q.raw(raw / view / "stderr"), "unexpected CLI diagnostic")
    edit = read(raw.parent / "controls/edit.json")["broken"]
    require(edit.keys() == {q.PROOF} and baseline[q.PROOF] == edit[q.PROOF]["before"],
            "unrelated proof edit")
    broken = {**baseline, q.PROOF: digest(edit[q.PROOF]["text"].encode())}
    sources = {"baseline": baseline, "edited": starter, "broken": broken, "repair": baseline}
    snapshots = {view: q.typed(["hello", "general-v1", values, bundle, plan["revision"], plan["cliSha256"]])
                 for view, values in sources.items()}
    new, created = core.launch(raw, "new", 0)
    q.timebox(new)
    q.fields(created, {**q.NO_CLAIM, "result": "CREATED", "snapshot": snapshots["edited"],
                       "runId": None, "diagnostics": [], "artifacts": [], "complete": None},
             "unexpected starter or verdict")
    require(created["data"]["projectPath"] == core.APP and new["startNs"] > admission["atNs"],
            "unrelated new command")
    return new, sources, snapshots


def inspect(root, approved):
    out = root / "evidence"
    raw, native, runs = out / "result", out / "native", root / "state/guest/my-api/out"
    log = [line[:-1] for line in q.lines(out / "guest/stdout", 4)]
    pin, plan, bundle, starter, baseline = common.sources(out, parse(log[0]), program=w.pin(approved))
    library = read(out / "worker-library.json", approved)
    files = read(out / "worker-cache.json", library["cacheManifestSha256"])["files"]
    cold, assessment = lineage(out, plan, library, files)
    admission, drain, measurement = q.admitted(out, log, plan, pin)
    roster = manifest(root)
    q.exact(read(out / "worker-runs.json"), roster, "different CLI evidence manifest")
    summary = core.review(out, pin, plan, read(out / "native-inventory.json"), log, program=True)
    initial, sources, snapshots = setup(raw, plan, bundle, starter, baseline, admission)
    base = native / core.private(plan["sdkLockSha256"])
    seen = {1, admission["peer"]["ids"][0], q.task(initial["task"], admission["observer"])}
    require(len(seen) == 3, "repeated launcher")
    broker = q.Broker(native, plan, admission, measurement, seen)
    replay, audit = q.Replay(), Program(library, files, broker)
    checks, details, missing = set(), {}, {}
    first = read(raw / "baseline/observed.json")["savedNs"]
    new_tip = audit.tip(raw / "new", initial["stopNs"], first)
    for view in core.VIEWS:
        interval, reply = core.launch(raw, view, 4 if view == "broken" else 0)
        _, end = q.timebox(interval)
        interval["receivedNs"] = end
        a.fresh(seen, q.task(interval["task"], admission["observer"]))
        observed = read(raw / view / "observed.json")
        transport = read(raw / view / "transport.json")
        boundary = transport.pop("workerBoundary")
        server = q.transport(transport, admission, observed, [], interval)
        if view == "baseline":
            a.fresh(seen, server["pid"])
        require(reply["sha256"] == w.ELF[view] and reply["snapshot"] == snapshots[view],
                "different publication or source")
        run = runs / reply["runId"]
        anchor = read(base / "records" / (run.name + ".json"))
        state, logs = q.run_state(run, anchor, plan, bundle, sources[view], reply, interval, checks, command="prove")
        inputs = read(raw / (view + ".inputs.json"))
        invocation = broker.capture(view, interval, server, observed, inputs, logs)
        replay.check(view, run, observed, inputs, state, logs, broker, invocation)
        proof = audit.check(view, run, inputs)
        challenge = audit.tip(raw / view, end, transport["atNs"], boundary=boundary)
        if proof["unobservedImages"]:
            missing[view] = proof["unobservedImages"]
        details[view] = {
            "runId": run.name, "invocationId": reply["invocationId"], "snapshot": snapshots[view],
            "outcome": reply["result"], "binarySha256": reply["sha256"], "tipSha256": challenge,
            "stateSha256": sha(run / "state.json"), "filesSha256": q.typed(anchor["files"]),
            "observed": observed, **proof,
        }
    q.exact(tree(runs.parent), {**baseline, **{"out/" + k: v for k, v in roster["files"].items()}},
            "different final project or retained CLI outputs")
    q.exact(replay.journal, tree(native / "chronicle"), "extra or missing chronicle")
    q.fields(audit.restored, {"graphSha256": assessment["graphSha256"],
              "productsSha256": assessment["checks"]["productsSha256"],
              "cacheActionsSha256": assessment["checks"]["cacheActionsSha256"]},
             "different prior restoration, key mapping or products")
    require(audit.restored["spawnsSha256"] not in (assessment["spawnsSha256"], cold["checks"]["spawnsSha256"])
            and broker.library not in (assessment["commandSha256"], cold["commandSha256"]),
            "prior restoration presented as current")
    terminal = audit.tip(raw, details["repair"]["observed"]["observerDoneNs"],
                         drain["drained"]["javaExitObservedNs"], terminal=True)
    broker.close(interval, drain, interval["stopNs"])
    shutdown = native / "broker/shutdown"
    retirement = audit.tickets.shutdown(q.raw(shutdown / "retire.json"), interval["wallStopNs"],
                                        read(shutdown / "command.json")["startNs"])
    q.exact(summary["requests"], broker.requests, "different native chain")
    return {
        "format": "proven.worker-program-review.v1", **summary, "session": plan["session"],
        "sdkLockSha256": plan["sdkLockSha256"], "cliSha256": plan["cliSha256"],
        "controller": plan["revision"], "workerProgram": plan["workerProgram"],
        "runsManifestSha256": sha(out / "worker-runs.json"),
        "initialTipSha256": new_tip, "terminalTipSha256": terminal,
        "upstream": audit.restored, "proofs": details, "workerRetirement": retirement,
        "shutdown": drain, "unobservedImages": missing, "status": "REFUSED" if missing else "OBSERVED",
    }


def accepted(report):
    require(not report["unobservedImages"] and report["status"] == "OBSERVED",
            "missing worker image observations, see " + REPORT)
    return report


def review(root, approved):
    report = inspect(root, approved)
    q.exact(read(root / "evidence" / REPORT), report, "different Program observer report")
    return accepted(report)


def finish(root, approved):
    write(root / "evidence/worker-runs.json", manifest(root))
    report = inspect(root, approved)
    write(root / "evidence" / REPORT, report)
    accepted(report)
    print("Unsigned worker Program observation", report["elapsedNs"], "ns", flush=True)
