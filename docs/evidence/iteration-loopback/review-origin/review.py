"""Read-only, independent data projection for the two iteration-cost probes.
The only subprocess is the local zstd decoder. No payload executes or unpacks.
"""

import hashlib
import json
import re
import stat
import subprocess
import sys
import tarfile
import zipfile
from collections import Counter
from functools import cache
from pathlib import Path

RUNS = [
    (
        50869296119,
        157011614837,
        "ac63a22be7bdb05ce792017c37b93f9ee51362e0",
        "cost",
        "iteration-cost",
        [
            (
                "cost",
                "iteration",
                "receipt",
                "iteration-cost-1",
                17468591472,
                "71e2e336088c115ad780282116bb9a99dd19db5da43e616debf1c4a375e6a329",
                "9d7ac15178ff088cfc93146d7ea6bcf2b3a762076da27d948b4b5782e1055a85",
            )
        ],
    ),
    (
        50910203295,
        157152653978,
        "91a2d707cb76dd04bed77e617a59c4a4a1868fd3",
        "cost",
        "iteration-cost",
        [
            (
                "iteration-cost",
                "iteration",
                "iteration-cost",
                "iteration-cost-1",
                17483994910,
                "fb2ede79afd4e8967ddfc780704716a8eff8160598900b0f6ab069ea8239769d",
                "f929c07253276b48a9c0c04a1e75f9877cbc982c221fe6d6d52eb70fb06ca72e",
            )
        ],
    ),
    (
        50908240245,
        157145920815,
        "215f214aaef7036cbd1443308ec26e43ef2bd4fb",
        "engine",
        "ticket-build",
        [
            (
                "ticket-rebuild",
                "evidence",
                "ticket-rebuild",
                "ticket-rebuild-1",
                17482359864,
                "dd06383d54fd837ccd433d9261dcd474d27940152cbb2b860c7eca8f9b06231c",
                "13cf0777c7633623ee6ab96ef6825857e2a1de3d28fb58f9e5425c6746ad5514",
            ),
            (
                "ticket-engine",
                "worker",
                "ticket-engine",
                "ticket-engine-1",
                17484516095,
                "aab606d2f38544529f6866bea312a0ed0dba2abb33b952b85762c66d3087d1e2",
                "0e8112558503199b1ecd872c23da1dbdbd4019c012f187bbed90d1c61ac0963e",
            ),
        ],
    ),
]
O, N, G = RUNS
PRISTINE = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
ENGINE = "19cf540ab0bdd142737f5bb611b5e2c4ad41b36becc0bf9ee588d8a744fecc7f"
RELAY = [
    "715fe9e59994a479520c1e680e929ff2950c0e77b20d58396e09fc6db3eb70c9",
    "f86d4161005bc11582ac89e5c98e0206e29aaf72f35970cdaf85b8d1af701a16",
]
ROSTERS = [
    "9f07e1d82b1fdfce53d35194db7f548aaf8e9d2211cf3205237ae57de287d469",
    "6be12f728fa529459d7e59f607baf52994521265b594dbad2dac104a441291a6",
]
GRAPH = "d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16"
PHASES = ("cold", "changed", "broken", "repair", "control")
BIN = "bazel-out/k8-fastbuild/bin/"
APP = BIN + "app/"
RELAY_PATH = BIN + "trusted/compiler"
ROLES = {"hello.theorem", "hello.tests.theorem", "hello.verdict"}
SRC = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
LIMIT = 128 << 20


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def dig(raw):
    return hashlib.sha256(raw).hexdigest()


def fd(fp):
    return hashlib.file_digest(fp, "sha256").hexdigest()


def file(p):
    m = p.lstat()
    check(
        p.is_absolute()
        and p.resolve(strict=True) == p
        and stat.S_ISREG(m.st_mode)
        and m.st_nlink == 1
        and m.st_size <= LIMIT,
        p.name,
    )
    with p.open("rb") as f:
        return fd(f)


def unique(items):
    result = {}
    for k, v in items:
        check(k not in result, ("duplicate", k))
        result[k] = v
    return result


def err(x):
    raise ValueError("nonfinite JSON value")


DEC = json.JSONDecoder(object_pairs_hook=unique, parse_constant=err)


def j(path):
    return DEC.decode(path.read_text())


def enc(v):
    return json.dumps(
        v, allow_nan=False, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode()


def h(v):
    return dig(enc(v))


def name(path):
    check(
        re.fullmatch(r"[a-zA-Z0-9._+'/\-]{1,512}", path)
        and all(x not in (".", "..", "") for x in path.split("/")),
        ("path", path),
    )
    return path


def tar_members(archive, root):
    expected = set()
    for p in root.rglob("*"):
        if p.is_dir():
            check(not p.is_symlink(), "symlink dir")
            continue
        expected.add(str(p.relative_to(root)))
    total = 0
    count = 0
    with subprocess.Popen(
        ["/usr/bin/zstd", "-M512MB", "-qdc", str(archive)], stdout=subprocess.PIPE
    ) as pipe:
        with tarfile.open(fileobj=pipe.stdout, mode="r|") as tar:
            for entry in tar:
                if entry.isdir():
                    continue
                path = entry.name.removeprefix("./")
                check(
                    path in expected and entry.isreg() and 0 <= entry.size <= LIMIT,
                    ("archive path", path),
                )
                total += entry.size
                count += 1
                check(count < 4096 and total < 512 << 20, "archive bounds")
                local = root / path
                check(
                    entry.size == local.stat().st_size
                    and file(local) == fd(tar.extractfile(entry)),
                    ("content", path),
                )
                expected.remove(path)
        # Compressed bytes are pinned. Consume the tar padding as well.
        while pipe.stdout.read(4096):
            pass
        check(pipe.wait() == 0 and not expected, ("missing", len(expected)))
    return dict(members=count, bytes=total)


def identity(root, profile):
    run, job, source, kind, workflow, archives = profile
    paths = [root / (key + ".json") for key in ("run", "jobs", "artifacts")]
    r, b, bundle = map(j, paths)
    [worker] = b["jobs"]
    check(
        b["total_count"] == 1
        and worker["run_id"] == run
        and worker["id"] == job
        and worker["name"] == kind,
        "job",
    )
    check(
        r["actor"]["login"] == "hculap"
        and r["repository"]["full_name"] == "hculap/Proven"
        and r["event"] == "push"
        and r["id"] == run
        and r["path"] == f".github/workflows/{workflow}.yml",
        "run",
    )
    for item in (r, worker):
        check(
            (
                item["head_sha"],
                item["run_attempt"],
                item["head_branch"],
                item["status"],
                item["conclusion"],
            )
            == (source, 1, "feat/proven-native", "completed", "success"),
            "source",
        )
    check(
        len(worker["steps"]) == (9 if kind == "cost" else 10)
        and all(
            e["status"] == "completed" and e["conclusion"] == "success" for e in worker["steps"]
        ),
        "steps",
    )
    items = unique((x["name"], x) for x in bundle["artifacts"])
    check(bundle["total_count"] == len(items) == len(archives), "artifact inventory")
    evidence = {}
    for stem, inner, folder, asset, aid, zsha, tsha in archives:
        a = items[asset]
        z = root / (stem + ".zip")
        t = root / ((stem if stem != "cost" else inner) + ".tar.zst")
        check(
            a["digest"] == "sha256:" + zsha
            and not a["expired"]
            and a["id"] == aid
            and a["size_in_bytes"] == z.stat().st_size,
            "asset",
        )
        check(
            a["workflow_run"]["head_sha"] == source and a["workflow_run"]["id"] == run, "workflow"
        )
        check(file(z) == zsha and file(t) == tsha, "checksums")
        with zipfile.ZipFile(z) as container:
            [info] = container.infolist()
            check(
                info.filename == inner + ".tar.zst" and info.file_size == t.stat().st_size,
                "zip member",
            )
            with container.open(info) as stream:
                check(fd(stream) == tsha, "inner digest")
        evidence[asset] = {"id": aid, "zip": zsha, "tar": tsha, **tar_members(t, root / folder)}
    return {
        "source": source,
        "run": run,
        "job": job,
        "captures": evidence,
        "snapshots": {p.name: file(p) for p in paths},
    }


def shell_and_sdk(old, new, t):
    result = {}
    for i, base in enumerate((old, new)):
        run, _, controller, *_ = RUNS[i]
        req = j(base / "request.json")
        source = j(base / "source.json")
        check(
            req == source["assignment"]
            and source["sdk"] == req["sdk"] == j(old / "request.json")["sdk"],
            "assignment",
        )
        check(
            req["controller"] == controller
            and req["experiment"] == ("09", "origin-01")[i]
            and req["run"] == f"gh-{run}-1"
            and req["releaseCredit"] is False,
            "experiment",
        )
        check(
            dig(enc(req["sdk"]) + b"\n")
            == "6e29c29bfef2e01393d884c4ed19f14bb592d4f814e10ee66b4d7bb4df645ed3",
            "R9 descriptor",
        )
        sdk = j(base / "before.json")
        check(
            sdk == j(base / "after.json") == j(old / "before.json")
            and sdk["sourceRevision"] == SRC
            and sdk["compilerSha256"] == PRISTINE
            and sdk["sdkLockSha256"] == file(base / "sdk.lock.json"),
            "installed package",
        )
        ctl = base / "control"
        pins = j(ctl / "plan.json")
        check(
            pins["request"] == dig(enc(req) + b"\n")
            and pins["inputs"] == {p.name: file(p) for p in ctl.iterdir() if p.name != "plan.json"},
            "control hashes",
        )
        check(
            file(ctl / "relay.sh") == RELAY[i]
            and (ctl / "experiment.txt").read_text() == req["experiment"] + "\n",
            "adapter and marker",
        )
        raw = base / "guest"
        inv = j(raw / "invocation.json")
        child = j(raw / "process.json")
        check(
            inv["argv"][-1] == file(ctl / "plan.json")
            and child["exit"] == 0
            and child["elapsedNs"] == child["endNs"] - child["startNs"]
            and all(file(raw / k) == child[k + "Sha256"] for k in ("stderr", "stdout")),
            "process",
        )
        result[req["run"]] = {
            "lock": sdk["sdkLockSha256"],
            "cli": sdk["cliSha256"],
            "signedCompiler": PRISTINE,
            "relay": RELAY[i],
            "request": pins["request"],
            "assignment": file(ctl / "plan.json"),
            "guestExit": child["exit"],
        }
    previous = (old / "control/relay.sh").read_bytes()
    check(
        previous.replace(
            b"compiler=/sdk/lib/upstream/rattle/build/rattle\n",
            b"compiler=/operator/controls/worker\n",
        )
        == (new / "control/relay.sh").read_bytes(),
        "wrapper delta",
    )
    build = j(new / "ticket-build.json")
    ev = t / "ticket-rebuild/evidence"
    check(
        file(new / "control/worker")
        == file(t / "ticket-engine/worker")
        == build["worker"]
        == ENGINE,
        "actual worker",
    )
    check(
        build["sourceId"] == (ev / "projected-source.txt").read_text().strip()
        and build["projection"]
        == file(ev / "claims.sources")
        == file(new / "engineering/toolchain/worker/ticket/projected.sha256")
        and sorted(tuple(q.split()) for q in (ev / "claims.sources").read_text().splitlines())
        == sorted(tuple(q.split()) for q in (ev / "projection.sha256").read_text().splitlines()),
        "projected hashes",
    )
    check(
        (ev / "identity.sha256").read_text() == ENGINE + "  worker\n"
        and (ev / "worker.sha256").read_text() == G[-1][1][-1] + "  worker.tar.zst\n",
        "worker record",
    )
    check(
        file(new / "ticket-evidence.tar.zst") == file(t / "ticket-rebuild.tar.zst")
        and build["releaseCredit"] is False
        and (build["run"]["run"], build["run"]["attempt"], build["run"]["commit"])
        == (G[0], 1, G[2]),
        "ticket delivery",
    )
    for slot, label, record in [("record", "evidence", G[-1][0]), ("engine", "worker", G[-1][1])]:
        check(
            build["archives"][label] == record[-1]
            and build[slot]["id"] == record[4]
            and build[slot]["digest"] == "sha256:" + record[5],
            "handoff",
        )
    return result


def records(path):
    raw = path.read_text()
    n = 0
    while n < len(raw):
        if raw[n].isspace():
            n += 1
            continue
        row, n = DEC.raw_decode(raw, n)
        yield row


def definitions(graph):
    fr = unique((d["id"], d) for d in graph["pathFragments"])

    @cache
    def full(index):
        d = fr[index]
        return (full(d["parentId"]) + "/" if "parentId" in d else "") + d["label"]

    paths = unique(
        (a["id"], (full(a["pathFragmentId"]), a.get("isTreeArtifact", False)))
        for a in graph["artifacts"]
    )
    targets = unique((r["id"], r["label"]) for r in graph["targets"])
    deps = unique((k["id"], k) for k in graph["depSetOfFiles"])

    @cache
    def entries(n):
        node = deps[n]
        return frozenset(node.get("directArtifactIds", [])).union(
            *(entries(i) for i in node.get("transitiveDepSetIds", []))
        )

    def direct(row, scope):
        argv = row["commandArgs"]
        [a] = [r for r in graph["actions"] if r.get("arguments") == argv]
        check(
            a["mnemonic"] == row["mnemonic"] and targets[a["targetId"]] == row["targetLabel"],
            "declared mnemonic",
        )
        check(
            a.get("environmentVariables", [])
            == [{"key": x["name"], "value": x["value"]} for x in row["environmentVariables"]],
            "action environment",
        )
        ids = set().union(*(entries(x) for x in a.get("inputDepSetIds", [])))
        allout = unique(paths[x] for x in a["outputIds"])
        check(sorted(allout) == scope["listed"], "declared outputs")
        if scope["action"]:
            check(paths[a["primaryOutputId"]][0] == scope["action"]["primary"], "primary product")
        for actual, declared in [
            (scope["inputs"], unique(paths[x] for x in ids)),
            (scope["outputs"], allout),
        ]:
            simple = {p for p, d in declared.items() if not d}
            trees = set(declared) - simple
            missing = simple - set(actual)
            check(
                not missing or scope["exit"] and missing == {scope["action"]["primary"]},
                ("unaccounted file", scope["label"], sorted(missing)[:3]),
            )
            for path in set(actual) - simple:
                check(
                    sum(path.startswith(tree + "/") for tree in trees) == 1,
                    ("undeclared file", path),
                )
        return a["actionKey"]

    return direct


def products(entries, driver, inputs):
    result = {}
    for e in entries:
        d = e["digest"]
        p = name(e["path"])
        check(p not in result, ("duplicate spawn path", p))
        m = d["hash"]
        n = int(d["sizeBytes"])
        check(
            0 <= n < 1 << 30
            and re.fullmatch("[0-9a-f]{64}", m)
            and d == {"hash": m, "sizeBytes": str(n), "hashFunctionName": "SHA-256"},
            p,
        )
        check(
            e
            == {
                "path": p,
                "digest": d,
                "isTool": inputs and p == RELAY_PATH,
                "symlinkTargetPath": "",
            },
            "tool role",
        )
        if p in ("trusted/observed", RELAY_PATH):
            check([m, n] == driver, "actual relay mismatch")
            m, n = "driver", 0
        result[p] = [m, n]
    return result


def classification(row):
    args = row["commandArgs"]
    command = row["mnemonic"]
    if command not in ("Action", "Genrule", "RattlePublish", "RattleLogic"):
        words = args
    else:
        check(args[:2] == ["/bin/bash", "-c"], "shell command")
        if command != "RattleLogic":
            if command == "RattlePublish":
                check(
                    args[2:] == ['cp "$1" "$2"', "", APP + "hello.verdict", APP + "hello"],
                    "publish command",
                )
            return None
        check(args[3] == "" and args[2].endswith("exec " + RELAY_PATH + ' "$@"'), "logic command")
        words = [RELAY_PATH, *args[4:]]
    check(
        words[0] == RELAY_PATH and words.count("--output") == words.count("--crate-name") == 1,
        "native arguments",
    )
    product = name(words[words.index("--output") + 1])
    check(product in row["listedOutputs"] and product.startswith(BIN), "typed product")
    role = ""
    if row["targetLabel"].startswith("//app:") or product.startswith(APP):
        p = product.removeprefix(APP)
        check(
            words[words.index("--crate-name") + 1] == "hello"
            and ("--tests" in words) == (p == "hello.tests.theorem"),
            "app command",
        )
        check(p in ROLES | {"hello.rtb"}, "role")
        if p in ROLES:
            role = p
            check(sorted(row["listedOutputs"]) == [product, product + ".cache"], "cache output")
    return dict(argvSha256=h(words), primary=product, role=role)


def action(raw, relay):
    check(raw["cacheHit"] is False and raw["runner"] == "processwrapper-sandbox", "execution")
    code = raw["exitCode"]
    check(
        type(code) == int
        and code in (0, 1)
        and raw["status"] == ("" if not code else "NON_ZERO_EXIT"),
        "spawn outcome",
    )
    data = dict(
        command=h(raw["commandArgs"]),
        action=classification(raw),
        mnemonic=raw["mnemonic"],
        label=raw["targetLabel"],
        environment=raw["environmentVariables"],
        exit=code,
        listed=sorted(raw["listedOutputs"]),
        inputs=products(raw["inputs"], relay, True),
        outputs=products(raw["actualOutputs"], relay, False),
    )
    check((RELAY_PATH in data["inputs"]) == (data["action"] is not None), "tool binding")
    return data


def events(folder, phase, failed, query, seen):
    cmd = j(folder / "command.json")
    opts = cmd["argv"]
    invocation = opts[11].removeprefix("--invocation_id=")
    check(invocation not in seen and re.fullmatch("[0-9a-f-]{36}", invocation), "invocation id")
    seen.add(invocation)
    location = "/result/" + folder.name + "/"
    want = [
        "/sdk/bin/bazel",
        "--nosystem_rc",
        "--nohome_rc",
        "aquery" if query else "build",
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--disk_cache=",
        "--spawn_strategy=sandboxed",
        "--@rattle//bazel:rattle=//trusted:driver",
        "--invocation_id=" + invocation,
        "--build_event_json_file=" + location + "events.jsonl",
    ]
    want += (
        [
            "--include_commandline",
            "--include_param_files",
            "--output=jsonproto",
            "--output_file=" + location + "program.json",
            "deps(//app:hello)",
        ]
        if query
        else [
            "--noexecution_log_sort",
            "--execution_log_json_file=" + location + "spawns.json",
            "//app:hello",
        ]
    )
    check(
        opts == want
        and cmd["elapsedNs"] == cmd["stopNs"] - cmd["startNs"] > 0
        and cmd["exit"] == int(failed),
        "command",
    )
    all_events = [DEC.decode(line) for line in (folder / "events.jsonl").read_text().splitlines()]
    [start] = [e["started"] for e in all_events if "started" in e]
    [end] = [e["finished"] for e in all_events if "finished" in e]
    check(
        start["uuid"] == invocation
        and start["buildToolVersion"] == "9.3.1"
        and end["exitCode"].get("code", 0) == int(failed)
        and end.get("overallSuccess", False) == (not failed),
        "BEP outcome",
    )
    if failed:
        actions = [e["action"] for e in all_events if "action" in e]
        check(
            sorted(a["label"] for a in actions if a["exitCode"] == 1)
            == ["//app:hello", "//app:hello.tests"],
            "BEP attribution",
        )
    return dict(id=invocation, exit=cmd["exit"], elapsedNs=cmd["elapsedNs"], events=len(all_events))


def bep_result(folder, leaves):
    events = [DEC.decode(v) for v in (folder / "events.jsonl").read_text().splitlines()]
    [finished] = [v for v in events if "completed" in v]
    check(finished["id"]["targetCompleted"]["label"] == "//app:hello", "examined target")
    ok = "hello" in leaves
    check(finished["completed"].get("success", False) == ok, "target outcome")
    sets = unique(
        (v["id"]["namedSet"]["id"], v["namedSetOfFiles"]) for v in events if "namedSetOfFiles" in v
    )
    if ok:
        [output] = finished["completed"]["outputGroup"]
        [item] = output["fileSets"]
        [product] = sets[item["id"]]["files"]
        check(
            output["name"] == "default"
            and product["name"] == "app/hello"
            and product["pathPrefix"] == ["bazel-out", "k8-fastbuild", "bin"]
            and [product["digest"], int(product["length"])] == leaves["hello"],
            "BEP publication",
        )
    else:
        check(not sets, "publication despite failure")


def verify_one(root, roster, i, seen):
    base = root / "result"
    relay = [RELAY[i], (root / "control/relay.sh").stat().st_size]
    check(
        roster["format"] == ("proven.rattle-action.v1", "proven.rattle-ticket.v2")[i]
        and roster["graph"] == GRAPH
        and roster["compiler"] == (PRISTINE, ENGINE)[i],
        "roster format",
    )
    summary = j(base / "findings.json")
    check(summary["failed"] == [] and summary["releaseCredit"] is False, "synthetic disposition")
    checked = {}
    jobs = {}
    inherited = {}
    references = {}
    pinbook = {}
    delta_files = {}
    results = {}
    seen_inputs = set()
    seen_cmds = set()
    fresh_ids = {}
    prev_stop = 0
    for ph in PHASES:
        broken = ph == "broken"
        graph = base / (ph + "-graph/program.json")
        check(file(graph) == GRAPH, "action query")
        details = definitions(j(graph))
        measurements = {}
        for query in (True, False):
            suffix = "-graph" if query else ""
            obs = events(base / (ph + suffix), ph, broken and not query, query, seen)
            cmd = j(base / (ph + suffix) / "command.json")
            check(prev_stop <= cmd["startNs"], "command clock order")
            prev_stop = cmd["stopNs"]
            check(obs["elapsedNs"] == summary["samples"][ph][suffix], "clock")
            measurements["query" if query else "build"] = obs
        snapshots = [ph + "/spawns.json", ph + "-graph/program.json", ph + "-files.json"]
        if ph in ("cold", "changed"):
            snapshots.append(ph + "-transit.json")
        references.update((s, file(base / s)) for s in snapshots)
        rawview = roster["views"][ph]
        manifest = j(base / (ph + "-files.json"))
        check(rawview["app"] == manifest and len(manifest) == 9, "app set")
        delta_files[ph] = manifest
        expected = unique((a["command"], a) for a in rawview["actions"])
        check(list(expected) == sorted(expected), "view command order")
        engine = {}
        panel = {}
        issued = {}
        foreign = {}
        app_inputs = set()
        appout = {}
        full = {}
        chronology = []
        graph_keys = set()
        for row in records(base / ph / "spawns.json"):
            x = action(row, relay)
            key = x["command"]
            ref = dict(expected.pop(key))
            seen_cmds.add(key)
            check(roster["commands"][key] == row["commandArgs"], "argv equality")
            check(
                all(type(n) == int and 0 <= n < len(roster["files"]) for n in ref["inputs"]),
                "input id",
            )
            seen_inputs.update(ref["inputs"])
            ref["inputs"] = unique(roster["files"][n] for n in ref["inputs"])
            check(ref == x, ("raw spawn differs from roster", ph, x["mnemonic"], x["label"]))
            expected_inputs = []
            for n, pair in sorted(x["inputs"].items()):
                ix = fresh_ids.setdefault((n, *pair), len(fresh_ids))
                expected_inputs.append(ix)
            check(
                expected_inputs
                == next(a["inputs"] for a in rawview["actions"] if a["command"] == key),
                "input dictionary order",
            )
            identity = details(row, x)
            check(identity not in graph_keys, "duplicate graph action")
            graph_keys.add(identity)
            chronology.append((key, identity))
            actual = x["action"]
            if actual:
                scope = {
                    **actual,
                    **{
                        k: x[k]
                        for k in ("inputs", "outputs", "listed", "exit", "mnemonic", "label")
                    },
                }
                command = actual["argvSha256"]
                check(command not in issued, "duplicate compiler invocation")
                prefix = actual["primary"] + ".cache/"
                cache = {
                    k.removeprefix(prefix): v
                    for k, v in x["outputs"].items()
                    if actual["role"] and k.startswith(prefix)
                }
                issued[command] = [h(scope), h(cache)]
            for path, pair in x["inputs"].items():
                if path.startswith(BIN):
                    check(
                        pair == full.get(path, inherited.get(path)),
                        ("input before exact producer", ph, path, x["label"]),
                    )
                elif path.startswith("app/"):
                    check(pair[0] == manifest[path[4:]], "app input drift")
                    app_inputs.add(path[4:])
                else:
                    check(foreign.setdefault(path, pair) == pair, "external source ambiguity")
            for path, pair in x["outputs"].items():
                check(
                    path.startswith(BIN) and path not in inherited and path not in full,
                    "output reassignment",
                )
                full[path] = pair
            if x["label"].startswith("//app:"):
                appout.update(x["outputs"])
                panel[key] = x
            engine[key] = x
        check(
            not expected
            and app_inputs == set(manifest) - {"BUILD.bazel"}
            and manifest["BUILD.bazel"]
            == "ed07d5e59cdcaa9d5a76f212ba8c0b5130338c75f50d60969cf77dea823c418a",
            ("source coverage", ph, sorted(app_inputs ^ set(manifest))),
        )
        check(
            (len(engine), len(panel))
            == ((60, 5) if ph == "cold" else (3, 3) if broken else (5, 5)),
            "coverage",
        )
        if ph == "cold":
            inherited = {k: v for k, v in full.items() if not k.startswith(APP)}
        leaves = {k.removeprefix(APP): v for k, v in appout.items() if ".cache/" not in k}
        cache = {k.removeprefix(APP): v for k, v in appout.items() if ".cache/" in k}
        check(
            not any(p.endswith((".axioms", "/fault")) for p in full),
            "reported axioms or cache fault",
        )
        check(
            set(leaves)
            == (
                {"hello.rtb", "hello.rtg"}
                if broken
                else {"hello", "hello.rtb", "hello.rtg"} | ROLES
            ),
            "app leaves",
        )
        bep_result(base / ph, leaves)
        claimed = j(base / ph / "verified.json")
        stderr = (base / ph / "stderr").read_text()
        markers = sorted(
            x.split("AnTT input ")[1].strip()
            for x in stderr.splitlines()
            if "observation-only: AnTT input " in x
        )
        want_markers = (
            []
            if ph in ("cold", "control")
            else sorted(ROLES - {"hello.verdict"} if broken else ROLES)
        )
        check(markers == want_markers, "relay activation")
        expected_failures = (
            [("RattleTheorem", "//app:hello"), ("RattleTheorem", "//app:hello.tests")]
            if broken
            else []
        )
        check(
            sorted((row["mnemonic"], row["label"]) for row in engine.values() if row["exit"])
            == expected_failures,
            "failure attribution",
        )
        if broken:
            check(
                stderr.count("error: this hole needs ") == 2
                and stderr.count("app/proofs/Lib.antt:9:41") == 2,
                "hole diagnostics",
            )
        else:
            check(
                leaves["hello"] == leaves["hello.verdict"] and leaves["hello"][1] > 0,
                "ELF mismatch",
            )
        expected_result = {k: v[0] for k, v in leaves.items() if k != "hello.rtg" and not broken}
        check(
            claimed
            == dict(
                actions=len(panel),
                failedTheorem=broken,
                outputs=expected_result,
                markers=markers,
                releaseCredit=False,
            ),
            "claim",
        )
        if ph in ("cold", "changed"):
            carried = {k: v[0] for k, v in cache.items()}
            check(j(base / (ph + "-transit.json")) == carried, "transfer membership")
            if i:
                omitted = {"hello.verdict.cache/judged"} if ph == "changed" else set()
                keep = {k: v for k, v in carried.items() if k not in omitted}
                check(
                    omitted <= set(carried) and j(base / (ph + "-authorized.json")) == keep,
                    "filtered transfer",
                )
            else:
                keep = carried
            measurements["nextTransfer"] = {
                "all": len(cache),
                "carried": len(keep),
                "excluded": sorted(set(carried) - set(keep)),
                "digest": h(keep),
            }
        cache_sets = Counter(key.split("/")[0] for key in cache)
        results[ph] = dict(
            measurements,
            appFileMap=file(base / (ph + "-files.json")),
            spawns=file(base / ph / "spawns.json"),
            actions=len(engine),
            native=len(issued),
            application=len(panel),
            failures=expected_failures,
            products=leaves,
            caches=dict(cache_sets),
            cacheDigest=h(cache),
            totalProducts=len(full),
            markers=markers,
            observedGraphKeys=h(chronology),
        )
        jobs[ph] = engine
        checked[ph] = cache
        pinbook[ph] = issued
    check(
        seen_inputs == set(range(len(roster["files"]))) and seen_cmds == set(roster["commands"]),
        "unreferenced dictionary item",
    )
    check(
        delta_files["repair"] == delta_files["control"] == delta_files["changed"],
        "source repair equality",
    )
    check([[k, [m, n]] for (k, m, n) in fresh_ids] == roster["files"], "rebuilt index")
    for ph, fields in (
        ("cold", {"specs/Lib.antt", "src/main.rt", "src/openapi.json", "src/witnesses.rt"}),
        ("broken", {"proofs/Lib.antt"}),
    ):
        check(
            {k for k in delta_files[ph] if delta_files[ph][k] != delta_files["changed"][k]}
            == fields,
            "source differences",
        )
    for ph in ("repair", "control"):
        check(results[ph]["products"] == results["changed"]["products"], "primary recovery")
    check(
        checked["changed"] == checked["repair"]
        and checked["control"].items() <= checked["repair"].items(),
        "cache identity",
    )
    return jobs, checked, pinbook, references, results


def compare(roots, driver, ticket):
    t = ticket / "source-01/roster"
    names = (driver / "pilot.json", t / "pilot.json")
    check(
        [file(n) for n in names] == ROSTERS and file(driver / "ticket/pilot.json") == ROSTERS[1],
        "measured rosters",
    )
    a, b = map(j, names)
    for path, trace in zip(names, (a, b), strict=True):
        check(
            path.read_bytes() == enc(trace)
            and set(trace) == {"commands", "compiler", "files", "format", "graph", "views"}
            and set(trace["views"]) == set(PHASES),
            "canonical roster",
        )
    seen = set()
    left, entries, lrecords, original, older = verify_one(roots[0], a, 0, seen)
    right, fresh, rrecords, measured, current = verify_one(roots[1], b, 1, seen)
    check(a["commands"] == b["commands"] and len(seen) == 20, "argv identity")
    changes = {}
    facts = {}
    for ph in PHASES:
        ref = left[ph]
        now = right[ph]
        check(
            set(ref) == set(now)
            and entries[ph] == fresh[ph]
            and older[ph]["appFileMap"] == current[ph]["appFileMap"],
            "common controls",
        )
        dv = {}
        inputs = {}
        for key in ref:
            x, y = ref[key], now[key]
            for field in set(x) - {"inputs", "outputs"}:
                check(x[field] == y[field], ("cross field", ph, key, field))
            for field, items in (("inputs", inputs), ("outputs", dv)):
                check(set(x[field]) == set(y[field]), "varied membership")
                for name, pair in x[field].items():
                    other = y[field][name]
                    if pair == other:
                        continue
                    check(
                        name.startswith(BIN)
                        and ".cache/" not in name
                        and not name.endswith(("hello.verdict", "/hello")),
                        "unexpected difference",
                    )
                    if field == "outputs":
                        check(x["action"], "shell delta")
                    items[name] = [pair, other]
        changes[ph] = sorted(dv)
        facts[ph] = {
            "outputsDiffering": len(dv),
            "namesDigest": h(changes[ph]),
            "differencePairsDigest": h(dv),
            "changedInputPaths": len(inputs),
            "sizeChanges": sorted(name for name, v in dv.items() if v[0][1] != v[1][1]),
        }
    check(
        j(t / "delta.json") == changes and (t / "delta.json").read_bytes() == enc(changes), "delta"
    )
    check(
        j(t / "sources.json") == measured and (t / "sources.json").read_bytes() == enc(measured),
        "sources",
    )
    ancillary = {
        "pins.json": enc(rrecords),
        "roster.sha256": ROSTERS[1].encode(),
        "worker.pin": ENGINE.encode(),
    }
    for key, value in ancillary.items():
        check(
            (t / "action/src" / key).read_bytes()
            == (driver / "action/ticket" / key).read_bytes()
            == value,
            "operator pin " + key,
        )
    pairs = {}
    for ph in ("cold", "broken", "repair", "control"):
        ref = fresh["changed"]
        now = fresh[ph]
        pairs[ph] = {
            "missing": len(set(ref) - set(now)),
            "extra": len(set(now) - set(ref)),
            "changed": sum(ref[q] != now[q] for q in set(now) & set(ref)),
        }
    return dict(
        graph=GRAPH,
        oldRoster=file(names[0]),
        newRoster=file(names[1]),
        before=older,
        after=current,
        comparison=facts,
        deltas=file(t / "delta.json"),
        origins=file(t / "sources.json"),
        identities={k: dig(v) for k, v in ancillary.items()},
        comparedWithWarmEdit=pairs,
        releaseCredit=False,
    )


def main():
    p, q, t, drivers = map(Path, sys.argv[1:])
    roots = (p / "receipt", q / "iteration-cost")
    result = compare(roots, drivers, t)
    captures = [identity(folder, profile) for folder, profile in zip((p, q, t), RUNS, strict=True)]
    print(
        json.dumps(
            {"captures": captures, "sdk": shell_and_sdk(*roots, t), **result},
            indent=2,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
