"""Reconstruct the Rust library roster independently from a fresh JSON aquery.

The dispatch journal is a claim. Its opening profile, action arguments, input
and output digests must match separate physical evidence and the Bazel log.
"""

import json

from common import checksum, digest, parse, require, sha
from toolchain.iteration.loopback import commission_profile as policy
from toolchain.iteration.loopback.reload_review import exact, fields, h, positive, raw, typed

# Run 50930557463, native broker request 2. Only the bootstrap executable is
# replaced. All other external file bytes and five helper commands are pinned.
EXTERNAL = "8e83a2f426d03b41240f17ab16cf1239ffed2f5798433527430635560a4d07b7"
HELPERS = "e1c0c45681e9d1454d410fd3d37b5fa2e1936646819b53ce4b4e544a8ffcf0e8"
PREFIX = h.BIN + "external/rattle+/"
DRIVER = PREFIX + "rattle"
SOURCE = "external/rattle+/build/rattle"
OUTPUT = "/work/guest/home/.cache/bazel/_bazel_tester/"
BASE = OUTPUT + "ec754d40a506e7809bd8b5ea8888a4f2/"
EXEC = BASE + "execroot/_main/"
SANDBOX = BASE + "sandbox/processwrapper-sandbox/"
WRAPPER = OUTPUT + "install/1fa1a41c88a552221379e9a42f282033/process-wrapper"
WRAPPER_SHA = "d617093642d9b3647c5623e2f9cef6e6836eaf409b598be908b960297a346482"
LOGIC = PREFIX + "bazel/checked_logic"
LINUX = PREFIX + "bazel/checked_linux_logic"
SCHEDULE = {"rti": "Interface", "rtb": "Bodies", "rto": "Object", "contracts": "Contracts",
            "theorem": "Theorem", "tests.theorem": "Theorem", "typing": "Typing"}


def wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def stamp(value):
    return digest(wire(value))


def roster():
    result = {
        LOGIC: ("RattleLogic", "@@rattle+//bazel:checked_logic"),
        LINUX: ("RattleLogic", "@@rattle+//bazel:checked_linux_logic"),
    }
    for name in ("core", "os", "access", "global", "heap", "alloc", "std"):
        for suffix, kind in SCHEDULE.items():
            label = f"@@rattle+//library/{name}:{name}" + (".tests" if suffix.startswith("tests.") else "")
            result[f"{PREFIX}library/{name}/{name}.{suffix}"] = ("Rattle" + kind, label)
    return result


def direct_args(key, words):
    # Both RattleLogic cases run a pinned shell prelude before exec. The
    # actual spawn hashes the whole vector. The driver receives only argv.
    if key in (LOGIC, LINUX):
        copy = f"cp -RL {LOGIC}/. {LINUX}\nchmod -R u+w {LINUX}\n" if key == LINUX else ""
        shell = f'set -e\n{copy}exec {DRIVER} "$@"'
        require(words[:5] == ["/bin/bash", "-c", shell, "", "logic"], "different logic prelude")
        return [DRIVER, *words[4:]]
    require(words[0] == DRIVER and "--proven-session-v2" not in words, "wrong upstream driver")
    return words


def approval(query, invocation):
    actions, info = h.plan(query)
    graph = parse(query)
    configurations = {node["configurationId"] for node in graph["actions"]
                      if node["mnemonic"].startswith("Rattle")}
    [config] = configurations
    [settings] = [c for c in graph["configuration"] if c["id"] == config]
    fields(settings, {"id": positive(config), "mnemonic": "k8-fastbuild", "platformName": "k8",
                      "checksum": h.CONFIG}, "unregistered compiler configuration")
    rules = {}
    for key, (kind, owner) in sorted(roster().items()):
        row = actions[key]
        require((row["mnemonic"], row["label"]) == (kind, owner)
                and row["outputs"][key] is (kind == "RattleLogic")
                and row["inputs"][DRIVER] is False and row["platform"] == "@@platforms//host:host",
                "wrong configured upstream action")
        inputs = dict(sorted(row["inputs"].items()))
        outputs = dict(sorted(row["outputs"].items()))
        words = row["args"]
        action = {"owner": owner, "mnemonic": kind, "key": checksum(row["key"]),
                  "configuration": config, "arguments": words, "inputs": inputs,
                  "outputs": outputs, "primary": key}
        rules[key] = {"owner": owner, "spawnSha256": stamp(words), "primary": key,
                      "mnemonic": kind, "argv": direct_args(key, words), "inputs": inputs,
                      "outputs": outputs, "actionSha256": stamp(action)}
    approved = {"invocation": invocation, "project": "hello", "graphSha256": h.CONFIG,
                "querySha256": digest(query), "inputsSha256": policy.INPUTS, "cold": True,
                "publicationSha256": None, "rules": rules}
    require(len(rules) == 51 and len(wire(approved)) <= 16 << 20, "invalid library roster")
    return stamp(approved), rules, actions, info


def artifacts(entries, tools=False, *, program=False):
    roots = ("external/", PREFIX)
    if program:
        roots += ("app/", "runtime/", h.BIN + "app/", h.BIN + "runtime/")
    require(type(entries) is list and 0 < len(entries) <= 40000, "missing or excessive artifact list")
    result = {}
    for entry in entries:
        name, item = entry["path"], entry["digest"]
        size = item["sizeBytes"]
        require(type(name) is str and name not in result and name.isascii() and len(name) <= 1024
                and all(part not in ("", ".", "..") for part in name.split("/"))
                and name.startswith(roots) and name.isprintable()
                and " " not in name and "\\" not in name and len(name.split("/")) <= 48
                and entry.keys() == {"path", "isTool", "digest", "symlinkTargetPath"}
                and entry["symlinkTargetPath"] == "" and entry["isTool"] is (tools and name == DRIVER)
                and item.keys() == {"hash", "hashFunctionName", "sizeBytes"}
                and item["hashFunctionName"] == "SHA-256"
                and type(size) is str and size.isdecimal() and size == str(int(size))
                and 0 <= int(size) <= 1 << 30,
                "ambiguous library artifact")
        result[name] = checksum(item["hash"])
    return result


def layout(files, declared, primary):
    leaves = {path for path, tree in declared.items() if not tree}
    trees = {path for path, tree in declared.items() if tree}
    require(leaves <= files.keys(), "missing regular file")
    used = set()
    for path in files.keys() - leaves:
        parents = [name for name in trees if path.startswith(name + "/")]
        require(len(parents) == 1, "artifact outside declared tree")
        used.add(parents[0])
    # The seven upstream empty tests produce no cache members on this pilot.
    missing = trees - used
    require(not missing or (primary.endswith(".tests.theorem") and missing == {primary + ".cache"}),
            "empty undeclared tree")


def helper(row, inputs, outputs):
    if row["mnemonic"] == "Genrule":
        require(inputs[SOURCE] == outputs[DRIVER] == policy.CLIENT, "changed bootstrap executable")
        inputs = {**inputs, SOURCE: "client"}
        outputs = {**outputs, DRIVER: "client"}
    return [row["mnemonic"], row["commandArgs"], row["environmentVariables"],
            sorted(row["listedOutputs"]), inputs, outputs]


def action_key(row):
    require(row.keys() == {"actualOutputs", "cacheHit", "cacheable", "commandArgs", "digest",
                           "environmentVariables", "exitCode", "inputs", "listedOutputs", "metrics",
                           "mnemonic", "remotable", "remoteCacheable", "runner", "status",
                           "targetLabel", "timeoutMillis"}
            and row["cacheable"] is row["remotable"] is row["remoteCacheable"] is True
            and row["timeoutMillis"] == "0", "different spawn or cache policy")
    item = row["digest"]
    size = item["sizeBytes"]
    require(item.keys() == {"hash", "hashFunctionName", "sizeBytes"}
            and item["hashFunctionName"] == "SHA256"
            and type(size) is str and size.isdecimal() and size == str(int(size))
            and 0 < int(size) < 1 << 20, "invalid Bazel action key")
    return checksum(item["hash"])


def executions(stream, rules, actions):
    return _upstream(stream, rules, actions, restoration=None)


def _upstream(stream, rules, actions, *, restoration):
    restoring = restoration is not None
    runner = "disk cache hit" if restoring else "processwrapper-sandbox"
    pending, helpers, results, products, external, consumed = {}, {}, {}, {}, {}, {}
    labels = {(rule["mnemonic"], rule["owner"]): key for key, rule in rules.items()}
    keys = {}
    for n, row in enumerate(stream, 1):
        require(n <= 56 and row["runner"] == runner and row["cacheHit"] is restoring
                and type(row["exitCode"]) is int and row["exitCode"] == 0 and row["status"] == ""
                and row["targetLabel"].startswith("@@rattle+//"),
                "unregistered or reused execution")
        cache = action_key(row)
        require(cache not in keys, "duplicate Bazel action key")
        keys[cache] = {"target": row["targetLabel"], "mnemonic": row["mnemonic"]}
        inputs = artifacts(row["inputs"], True)
        outputs = artifacts(row["actualOutputs"])
        require(not products.keys() & outputs.keys() and all(k.startswith(PREFIX) for k in outputs),
                "multiple or unrelated producers")
        if restoring:
            restoration.add(row, inputs, outputs)
        products.update(outputs)
        for k, v in inputs.items():
            items = external if k.startswith("external/") else consumed
            require(items.setdefault(k, v) == v, "different versions of a consumed file")
        kind, owner = row["mnemonic"], row["targetLabel"]
        if kind in ("Action", "Genrule"):
            require(owner not in helpers, "repeated helper")
            helpers[owner] = helper(row, inputs, outputs)
            continue
        key = labels.pop((kind, owner))
        rule = rules[key]
        require(inputs[DRIVER] == policy.CLIENT and stamp(row["commandArgs"]) == rule["spawnSha256"]
                and direct_args(key, row["commandArgs"]) == rule["argv"]
                and sorted(row["listedOutputs"]) == sorted(rule["outputs"])
                and row["environmentVariables"] == [
                    {"name": e["key"], "value": e.get("value", "")} for e in actions[key]["env"]
                ], "graph and actual execution disagree")
        layout(inputs, rule["inputs"], key)
        layout(outputs, rule["outputs"], key)
        window = None if restoring else h.window(row)
        pending[key] = {k: v for k, v in inputs.items() if not k.startswith("external/")}
        results[key] = {"inputsSha256": typed(inputs), "outputsSha256": typed(outputs),
                        "spawnWindowMs": window, "outputs": len(outputs), "actionCacheKey": cache}
    require(not labels and len(results) == 51 and len(helpers) == 5 and typed(helpers) == HELPERS
            and external.pop(SOURCE) == policy.CLIENT and typed(external) == EXTERNAL
            and all(products.get(k) == v for k, v in consumed.items()),
            "unexpected support actions, external bytes or disconnected dependency")
    # Require every consuming action to see each complete produced tree.
    for key, files in pending.items():
        for path, is_tree in rules[key]["inputs"].items():
            if is_tree and path.startswith(PREFIX):
                prefix = path + "/"
                produced = {k: v for k, v in products.items() if k.startswith(prefix)}
                require(produced and produced == {k: v for k, v in files.items() if k.startswith(prefix)},
                        "missing or partial compiler dependency")
    require(any(k.startswith(LOGIC + "/") for k in pending[LINUX]), "no checked logic dependency")
    return results, products, keys


def bounded(n, bits=64):
    require(positive(n) < 1 << bits, "overflowing process or time identity")
    return n


def fresh(seen, value):
    require(value not in seen, "repeated compiler identity")
    seen.add(value)
    return value


def pid(seen, value):
    require(bounded(value, 32) > 1, "invalid compiler process")
    return fresh(seen, value)


def family(item, request, run, seen):
    driver, wrapper = item["driver"], item["wrapper"]
    server = run["server"]
    parent = pid(seen, wrapper["pid"])
    require(request["start"] >= bounded(wrapper["start"]) >= server["start"],
            "inverted process ancestry")

    def image(d, process, start, ppid, path, authority):
        return {**run["peer"], "pid": process, "parent": ppid, "start": start, "exe": path,
                "exeSha256": authority, "device": bounded(d["device"]), "inode": bounded(d["inode"])}

    exact(item, {
        "driver": image(driver, request["pid"], request["start"], parent, EXEC + DRIVER, policy.CLIENT),
        "wrapper": image(wrapper, parent, wrapper["start"], server["pid"], WRAPPER, WRAPPER_SHA),
        "daemon": server,
    }, "wrong action ancestry or namespace")


def lifetime(dirs, req, row, run):
    # Bazel can move a directory between unique numbered sandboxes.
    # Include the final peer shutdown, not just receipt of the process exit.
    identity = (bounded(req["device"]), bounded(req["inode"]))
    start, received, closed = (bounded(row[k]) for k in ("acceptedNs", "receivedNs", "closedNs"))
    require(run["startNs"] <= start < received <= closed <= run["stopNs"]
            and all(key != identity or a > closed or b < start for key, a, b in dirs),
            "repeated compiler identity or open directory interval")
    dirs.add((identity, start, closed))


def opening(row, rule, run, approval_sha, result, seen, ids, dirs, nonces):
    req, grant = row["request"], row["grant"]
    peer = run["peer"]
    number = fresh(ids, bounded(req["sandbox"], 32))
    lifetime(dirs, req, row, run)
    nonce = fresh(nonces, checksum(req["nonce"]))
    challenge = fresh(nonces, checksum(grant["challenge"]))
    require(req["executable"] in (DRIVER, f"{SANDBOX}{number}/execroot/_main/{DRIVER}"),
            "wrong sandbox executable")
    request = {
        "protocol": 1, "nonce": nonce, "pid": pid(seen, req["pid"]), "start": bounded(req["start"]),
        "sandbox": number, "device": req["device"], "inode": req["inode"],
        "executable": req["executable"], "driverSha256": policy.CLIENT,
        "peerPid": peer["pid"], "peerStart": peer["start"], "argv": rule["argv"],
    }
    family(row["family"], request, run, seen)
    issued = {
        "requestSha256": stamp(request), "challenge": challenge, "project": "hello",
        "planSha256": run["planSha256"], "graphSha256": h.CONFIG,
        "commandSha256": approval_sha, "actionSha256": rule["actionSha256"],
        "inputsSha256": result["inputsSha256"], "invocation": run["invocation"],
        "compilerSha256": policy.ENGINE, "generation": None, "entered": None,
    }
    return request, issued


def action(row, rule, run, approval_sha, result, seen, ids, dirs, nonces):
    request, issued = opening(row, rule, run, approval_sha, result, seen, ids, dirs, nonces)
    key, number = rule["primary"], request["sandbox"]
    challenge, nonce = issued["challenge"], request["nonce"]
    ready = {"grantSha256": stamp(issued), "requestSha256": stamp(request), "challenge": challenge}
    child = row["completion"]["process"]
    process = {
        "pid": pid(seen, child["pid"]), "start": bounded(child["start"]),
        "observedImage": child["observedImage"], "startNs": bounded(child["startNs"]),
        "stopNs": bounded(child["stopNs"]), "elapsedNs": bounded(child["elapsedNs"]),
        "compiler": policy.WORKER, "compilerSha256": policy.ENGINE,
    }
    accept, issue, release, received = (
        bounded(row[k]) for k in ("acceptedNs", "issuedNs", "startedNs", "receivedNs")
    )
    require(type(process["observedImage"]) is bool and process["start"] >= request["start"]
            and run["startNs"] <= accept <= issue == release <= process["startNs"]
            <= process["stopNs"] <= received <= run["stopNs"]
            and process["elapsedNs"] <= run["elapsedNs"], "different batch process interval")
    completion = {"grantSha256": stamp(issued), "readySha256": stamp(ready), "resultSha256": None,
                  "process": process, "exit": 0}
    expected = {
        "request": request, "grant": issued, "ready": ready, "result": None,
        "completion": completion, "acknowledged": {"completionSha256": stamp(completion), "nonce": nonce},
        "primary": key, "family": row["family"], "acceptedNs": accept, "issuedNs": issue,
        "startedNs": release, "receivedNs": received, "closedNs": row["closedNs"],
        "inputsSha256": result["inputsSha256"],
        "outputsSha256": result["outputsSha256"], "trace": None,
    }
    require(wire(row) == wire(expected), f"broken compiler receipt at {key}")
    return {
        **result, "owner": rule["owner"], "mnemonic": rule["mnemonic"], "sandbox": number,
        "pid": request["pid"], "process": process, "actionSha256": rule["actionSha256"],
        "spawnSha256": rule["spawnSha256"], "grantSha256": stamp(issued),
        "completionSha256": stamp(completion), "receiptSha256": stamp(row),
        "refusal": None if process["observedImage"] else "worker image not observed",
    }


def journal(data, run, approval_sha, rules, results, seen):
    value = parse(data)
    rows = value["commands"]
    require(type(rows) is dict and list(rows) == sorted(rules) and rows.keys() == results.keys()
            and len(rows) == 51 and data == wire({
                "format": "proven.compiler-actions.v1", "approvalSha256": approval_sha,
                "invocation": run["invocation"], "commands": rows, "idle": {},
            }), "different compiler journal, role or membership")
    ids, dirs, nonces = set(), set(), set()
    # Observe all rows, even when a short-lived child's image was not sampled.
    # Only the enclosing reviewer can finish and write the refusal report.
    checked = {
        k: action(rows[k], rules[k], run, approval_sha, results[k], seen, ids, dirs, nonces)
        for k in rows
    }
    missing = [k for k in checked if checked[k]["refusal"]]
    return {"commands": checked, "unobservedImages": missing, "observedImages": len(checked) - len(missing),
            "approvalSha256": approval_sha, "dispatchSha256": digest(data)}


def replay(query, upstream, run, seen):
    log = upstream / "spawns.json"
    trail = upstream / "dispatch.json"
    require(0 < query.stat().st_size <= 64 << 20 and 0 < log.stat().st_size <= 256 << 20
            and 0 < trail.stat().st_size <= 16 << 20, "excessive commissioning record")
    authorized, rules, actions, info = approval(raw(query), run["invocation"])
    results, products, keys = executions(h.spawns(log), rules, actions)
    status = journal(raw(trail), run, authorized, rules, results, seen)
    require(sha(log) == run["files"]["spawns.json"]
            and status["dispatchSha256"] == run["files"]["dispatch.json"], "changed execution evidence")
    return {**status, "graph": info, "graphSha256": sha(query), "spawnsSha256": sha(log),
            "externalSha256": EXTERNAL, "helpersSha256": HELPERS, "cacheActions": keys}, products
