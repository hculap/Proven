"""Measure the genuine R9 Hello Bazel path. No verdict or release credit."""

import hashlib
import json
import shutil
import time
import uuid
from datetime import datetime
from functools import cache
from pathlib import Path

from probes import digest, local, native, parse, require, sha

BIN = "bazel-out/k8-fastbuild/bin/"
APP = BIN + "app/hello"
RUNTIME = BIN + "runtime/runtime"
COMPILER = BIN + "external/rattle+/rattle"
BAZEL = "7f775b54bbec487efaf0f49ccda1d2ed02cd34f582edfdd6aeeec76e39ef585c"
CONFIG = "060db1ce816a256d28a878df4c169a62aeaa4d8240ab5c5cf71e6a2c349378f2"
PROGRAM_SUFFIXES = (".rtb", ".tests.theorem", ".theorem", ".verdict", "")
PROGRAM = {APP + ext for ext in PROGRAM_SUFFIXES}
LIBRARY = {
    RUNTIME + ext
    for ext in (".rtb", ".rti", ".contracts", ".theorem", ".tests.theorem", ".typing")
}
# Canonical projections independently reproduced from R9 cost probes
# 50849092909 and 50851069298. The cold plan is checked anew in this experiment.
GRAPH = "46ed73894734f7a547da00d280936d64c0e9a5209162629ac9300aab283b7f19"
RUNTIME_SOURCES = "9c9b2a73f1534aebba4ce1c3d661a4a2d18c108d31feb8ed40e650a8f47041c9"
LIB = "e96270f3ce687648df545eea49abd5a3cc6dcebb9c35b6e5c520cf86ec6bd71c"
STARTER = (
    "94a2bc4be9cbf486fb28e727ed05cc77b77422ae1d030e008ad4f474ef88a104",
    "73bedb5274f964c012ea6fda68f582f6a13fa8c3b74fe5b22a11fea1608f7a67",
)
EDITED = (
    "8bf372fd47d91336beb0e8a0e1ceb3bd482b0f6c8252d96831fe303dbc71b9f1",
    "5e30b2a1a194c287538d921afea9da760e7cb870d0dce10aaba81cb67d187c93",
)
# Name, direct aquery output, default execution log sort. The disk action index
# is replaced before each edit with the signed upstream index alone.
SAMPLES = (
    ("direct", True, False),
    ("sorted", True, True),
    ("stdout", False, True),
    ("repeat", True, False),
)
now = time.monotonic_ns


def unique(items):
    if not isinstance(items, list):
        items = list(items)
    obj = dict(items)
    require(len(items) == len(obj), "duplicate evidence key")
    return obj


# Installed Admission rehearsal 50866382160. Same canonical action projection,
# a different registered graph, generated sources and program on each view.
ADMISSION_GRAPH = "0ebc8bcbf1a7d824ac58a895f64ce3e551ec9c2185f5b418ad951bf9ac8d3cb3"
ADMISSION = {
    "baseline": (
        "9815d67a509e05f17832ac7294af8de0839285b65aaf29bbba70ad820c4c0cd8",
        "ea0965a3b6b794093db4695d6187ae1b77efcacf6245b8e16b3bfa2f3573c55c",
    ),
    "edited": (
        "2857be119534e40002cf41ce191d15d4fbf996bd7bdb12a4cf401d4f64be0111",
        "0bb6b72279719b6a140956dad22f004b379dda4bdd40e8e0819f1370de39cef4",
    ),
    "broken": (
        "ba76edfd45f3f84791aa629bcc20b1356020eeb6593fc8bb2f3f3bb5410c3b18",
        "c07e8ef2a171fa5cc97460214d9ba891556815c923722d9ca23b3eafcce3f1cf",
    ),
    "repair": (
        "c94b0db545c3789ff831b6e96d74a82b13fc6d34b258f8cc02aac820c177e40e",
        "b946ad341ec3c3f2322dfba9c6844c4d39ad0face1bbef7c267ece242ef0c4ad",
    ),
}
ADMISSION_HOLE = "afa0a5060b12e02bb5c6074233680f1d4a14a8b90f56ec7ac6bc4e6b913de58e"


def app_path(project):
    require(project in ("hello", "admission"), "unregistered application")
    return BIN + "app/" + project


def registered(project, view):
    app_path(project)
    if project == "admission":
        return ADMISSION[view]
    return STARTER if view == "edited" else EDITED


def plan(data, *, project="hello"):
    app_path(project)
    graph = parse(data)

    def index(name):
        return unique((a["id"], a) for a in graph[name])

    parts, files = index("pathFragments"), index("artifacts")
    sets, targets, configs = (
        index("depSetOfFiles"),
        index("targets"),
        index("configuration"),
    )

    @cache
    def path(i):
        item = parts[i]
        prefix = path(item["parentId"]) + "/" if item.get("parentId") else ""
        return prefix + item["label"]

    def artifact(i):
        return path(files[i]["pathFragmentId"])

    @cache
    def inputs(i):
        group = sets[i]
        return frozenset(group.get("directArtifactIds", [])).union(
            *(inputs(k) for k in group.get("transitiveDepSetIds", []))
        )

    def names(ids):
        return unique((artifact(i), files[i].get("isTreeArtifact", False)) for i in ids)

    actions, params = {}, []
    for row in graph["actions"]:
        owner = targets[row["targetId"]]["label"]
        if row.get("paramFiles"):
            params.append([owner, row["mnemonic"], row["paramFiles"]])
        if not row["mnemonic"].startswith("Rattle"):
            continue
        key = artifact(row["primaryOutputId"])
        require(
            key not in actions
            and configs[row["configurationId"]]["checksum"] == CONFIG
            and not row.get("paramFiles"),
            "foreign or ambiguous proof plan",
        )
        sources = frozenset().union(*(inputs(i) for i in row.get("inputDepSetIds", [])))
        actions[key] = {
            "label": owner,
            "mnemonic": row["mnemonic"],
            "key": row["actionKey"],
            "args": row["arguments"],
            "env": row.get("environmentVariables", []),
            "platform": row["executionPlatform"],
            "properties": sorted(row.get("executionInfo", []), key=lambda x: x["key"]),
            "inputs": names(sources),
            "outputs": names(row["outputIds"]),
        }
    pin = digest([actions, sorted(params, key=digest)])
    info = {
        "actions": len(graph["actions"]),
        "proofPlans": len(actions),
        "paramFiles": len(params),
        "proofsAndParamsSha256": pin,
    }
    require(
        len(graph["actions"]) == 749 and len(params) == 3 and pin == (ADMISSION_GRAPH if project == "admission" else GRAPH),
        "changed action graph",
    )
    return actions, info


def spawns(path):
    data = path.read_text()
    reader = json.JSONDecoder(object_pairs_hook=unique)
    at = 0
    while at < len(data):
        if data[at].isspace():
            at += 1
            continue
        row, at = reader.raw_decode(data, at)
        yield row


def window(row):
    metrics = row["metrics"]
    start = datetime.fromisoformat(metrics["startTime"])
    require(start.tzinfo is not None, "missing timestamp zone")
    begin = round(start.timestamp() * 1000)
    duration = metrics["executionWallTime"]
    require(duration.endswith("s"), "wrong spawn timing unit")
    elapsed = round(float(duration[:-1]) * 1000)
    require(elapsed >= 0, "negative spawn time")
    return [begin, begin + elapsed]


def union(windows):
    used = end = 0
    for lo, hi in sorted(windows):
        used += max(0, hi - max(lo, end))
        end = max(hi, end)
    return used


def files(items):
    return unique(
        (f["path"], f["digest"]["hash"])
        for f in items
        if f["digest"]["hashFunctionName"] == "SHA-256"
        and not f.get("symlinkTargetPath")
    )


def check_actions(path, actions, expected, cold, compiler, *, project="hello"):
    app = app_path(project)
    program = {app + ext for ext in PROGRAM_SUFFIXES}
    remaining = program | LIBRARY if cold else program.copy()
    records, windows = {}, {}
    for row in spawns(path):
        if cold and row["targetLabel"].startswith("@@"):
            continue
        [key] = remaining.intersection(row["listedOutputs"])
        remaining.remove(key)
        node = actions[key]
        require(
            row["runner"] in ("processwrapper-sandbox", "linux-sandbox")
            and row["cacheHit"] is False
            and type(row["exitCode"]) is int
            and row["exitCode"] == 0
            and row["status"] == ""
            and row["targetLabel"] == node["label"]
            and row["mnemonic"] == node["mnemonic"]
            and row["commandArgs"] == node["args"]
            and sorted(row["listedOutputs"]) == sorted(node["outputs"])
            and sorted((e["name"], e["value"]) for e in row["environmentVariables"])
            == sorted((e["key"], e.get("value", "")) for e in node["env"]),
            "stale or substituted execution",
        )

        incoming, produced = files(row["inputs"]), files(row["actualOutputs"])
        require(
            len(incoming) == len(row["inputs"])
            and len(produced) == len(row["actualOutputs"])
            and (
                key == app
                or incoming[COMPILER] == compiler == incoming[node["args"][0]]
            ),
            "incorrect compiler or artifact digest",
        )
        records[key] = {
            "inputs": digest(incoming),
            "outputs": digest(produced),
            "primary": produced[key],
            "consumed": {
                k: v for k, v in incoming.items() if k.startswith((app, RUNTIME))
            },
            "products": {
                k: produced[k] for k, tree in node["outputs"].items() if not tree
            },
        }
        windows[key] = window(row)
    require(not remaining, "missing app or runtime execution")
    current = {k: records[k] for k in program}
    runtime = {k: records[k] for k in LIBRARY} if cold else {}
    require(
        digest(current) == expected and (not cold or digest(runtime) == LIB),
        "changed execution bytes",
    )
    return current, runtime, windows


def events(
    folder, mode, invocation, command, target, cold, sorted_log, *, transport=None
):
    rows = [parse(line) for line in (folder / "events.jsonl").read_bytes().splitlines()]
    [start] = [row["started"] for row in rows if "started" in row]
    [finish] = [row["finished"] for row in rows if "finished" in row]
    [canonical] = [
        row["structuredCommandLine"]
        for row in rows
        if row.get("structuredCommandLine", {}).get("commandLineLabel") == "canonical"
    ]
    sections = unique((s["sectionLabel"], s) for s in canonical["sections"])
    opts = {}
    for arg in sections["command options"]["optionList"]["option"]:
        opts.setdefault(arg["optionName"], []).append(arg.get("optionValue", ""))
    require(
        start["uuid"] == invocation
        and start["command"] == mode
        and start["buildToolVersion"] == "9.3.1"
        and start["workspaceDirectory"] == command["cwd"] == start["workingDirectory"]
        and sections["command"]["chunkList"]["chunk"] == [mode]
        and finish["exitCode"] == {"name": "SUCCESS"}
        and finish["overallSuccess"] is True
        and set(opts["define"]) == {"checked=off"}
        and opts["lockfile_mode"] == ["error"]
        and opts["repository_disable_download"] == ["1"]
        and opts["sandbox_default_allow_network"] == ["false"]
        and opts["incompatible_strict_action_env"] == ["1"]
        and opts["spawn_strategy"] == ["sandboxed"]
        and opts.get("disk_cache", []) == ["/work/cache"]
        and not {"remote_cache", "remote_executor", "output_groups"}.intersection(opts)
        and opts["invocation_id"] == [invocation]
        and opts["build_event_json_file"] == [str(folder / "events.jsonl")],
        "wrong Bazel identity, options or result",
    )
    if mode == "aquery":
        require(
            opts["output"] == [transport or "jsonproto"]
            and opts["include_commandline"] in (["true"], ["1"])
            and opts["include_param_files"] in (["true"], ["1"]),
            "incomplete graph request",
        )
        if transport is not None:
            filename = "program.pb" if transport == "proto" else "program.json"
            require(
                transport in ("jsonproto", "proto")
                and sections["residual"]["chunkList"]["chunk"] == [f"deps({target})"]
                and opts["output_file"] == [str(folder / filename)]
                and "skyframe_state" not in opts
                and not any("aquery_dump" in k for k in opts),
                "different graph target, output or scope",
            )
    else:
        [end] = [row for row in rows if "completed" in row]
        require(
            sections["residual"]["chunkList"]["chunk"] == [target]
            and end["id"]["targetCompleted"]
            == {"label": target, "configuration": {"id": CONFIG}}
            and end["completed"]["success"] is True
            and opts["execution_log_json_file"] == [str(folder / "spawns.json")]
            and (
                opts.get("execution_log_sort") is None
                if sorted_log
                else opts["execution_log_sort"] in (["false"], ["0"])
            ),
            "wrong build target or execution log",
        )
    begin, stop = int(start["startTimeMillis"]), int(finish["finishTimeMillis"])
    require(begin <= stop, "reversed BEP interval")
    return {
        "uuid": invocation,
        "pid": int(start["serverPid"]),
        "startMs": begin,
        "stopMs": stop,
        "elapsedNs": command["elapsedNs"],
        "externalMinusBepNs": command["elapsedNs"] - (stop - begin) * 1_000_000,
        "clientStartupMs": int(opts["startup_time"][0]),
        "commandWaitMs": int(opts["command_wait_time"][0]),
        "timing": [
            r["buildMetrics"].get("timingMetrics", {})
            for r in rows
            if "buildMetrics" in r
        ],
    }


def invoke(p, name, mode, cold, direct, sorted_log, *, transport=None):
    if transport is not None:
        require(
            mode == "aquery"
            and not cold
            and direct
            and not sorted_log
            and transport in ("proto", "jsonproto")
            and (p.INPUT / "experiment.txt").read_bytes() == b"graph-02\n",
            "transport control outside graph study",
        )
    folder = p.RESULT / name
    invocation = str(uuid.uuid4())
    argv = [
        "/sdk/bin/bazel",
        "--nosystem_rc",
        "--nohome_rc",
        mode,
        "--define",
        "checked=off",
        "--lockfile_mode=error",
        "--jobs=4",
        "--spawn_strategy=sandboxed",
        "--invocation_id=" + invocation,
        f"--build_event_json_file={folder}/events.jsonl",
    ]
    argv.append("--disk_cache=/work/cache")
    in_memory = (p.INPUT / "experiment.txt").read_text() == "08\n"
    if in_memory:
        argv.extend(
            ["--sandbox_base=/dev/shm/scratch", "--noremote_upload_local_results"]
        )
    if mode == "aquery":
        argv += [
            "--include_commandline",
            "--include_param_files",
            "--output=" + (transport or "jsonproto"),
        ]
        if direct:
            filename = "program.pb" if transport == "proto" else "program.json"
            argv.append(f"--output_file={folder}/{filename}")
        argv.append(f"deps({p.TARGET})")
    else:
        argv += [f"--execution_log_json_file={folder}/spawns.json"]
        if not sorted_log:
            argv.append("--noexecution_log_sort")
        if (p.INPUT / "experiment.txt").read_bytes() == b"graph-03\n":
            import graph_dump
            argv.extend(graph_dump.flags(folder))
        argv.append(p.TARGET)
    study = mode == "build" and (p.INPUT / "experiment.txt").read_bytes() == b"graph-03\n"
    failed = study and name == "broken"
    p.run(name, argv, p.MODULE, strict=not failed)
    command = parse((folder / "command.json").read_bytes())
    require(command["argv"] == argv and command["exit"] == int(failed), "wrong command")
    if study:
        observed = graph_dump.inspect(folder, invocation, command, failed)
        p.record(folder / "dump.json", observed)
        if failed:
            return observed
    if in_memory:
        [options] = [
            line["structuredCommandLine"]
            for line in map(parse, (folder / "events.jsonl").read_bytes().splitlines())
            if line.get("structuredCommandLine", {}).get("commandLineLabel")
            == "canonical"
        ]
        values = {
            entry["optionName"]: entry["optionValue"]
            for section in options["sections"]
            if section["sectionLabel"] == "command options"
            for entry in section["optionList"]["option"]
            if entry["optionName"] in ("remote_upload_local_results", "sandbox_base")
        }
        require(
            values["remote_upload_local_results"] in ("false", "0")
            and values["sandbox_base"] == "/dev/shm/scratch",
            "wrong sandbox or upload configuration",
        )
    return events(
        folder,
        mode,
        invocation,
        command,
        p.TARGET,
        cold,
        sorted_log,
        transport=transport,
    )


def root_of(p):
    root = (p.MODULE / "bazel-out").resolve(strict=True).parent
    require(
        root.name == "_main"
        and root.parent.name == "execroot"
        and root.is_relative_to(p.GUEST / "home")
        and (root / BIN).resolve(strict=True) == root / BIN,
        "unexpected execution root",
    )
    return root


def join(current, runtime, windows, cold, *, project="hello"):
    app = app_path(project)
    products = unique(
        (path, (key, value))
        for key, row in (runtime | current).items()
        for path, value in row["products"].items()
    )
    active = runtime | current if cold else current
    for key, record in active.items():
        for path, value in record["consumed"].items():
            parent, pin = products[path]
            require(
                pin == value
                and (
                    (parent in LIBRARY and not cold)
                    or windows[parent][1] <= windows[key][0] + 1
                ),
                "substituted or out-of-order local dependency",
            )
    require(
        current[app]["primary"] == current[app + ".verdict"]["primary"],
        "changed publication",
    )
    return products


def measure(p, name, generation, save, expected, direct, sorted_log, prior):
    cold = prior is None
    begin = now()
    app = p.MODULE / "app"

    def sources():
        require(
            digest(p.files(app)) == expected[0]
            and digest(p.files(p.MODULE / "runtime")) == RUNTIME_SOURCES,
            "changed generated app or runtime",
        )

    sources()
    if not cold:
        # Keep previous outputs separate even on a return to identical bytes.
        outputs = root_of(p) / BIN / "app"
        require(
            outputs.resolve(strict=True) == outputs and outputs.is_dir(),
            "unexpected output tree",
        )
        previous = p.GUEST / ("before-" + name)
        require(not previous.exists() and not previous.is_symlink(), "reused archive")
        outputs.rename(previous)
        # Removing the --disk_cache flag invalidates ordinary upstream actions
        # (50861891969). Keep the configuration fixed. Retire *all* disk action
        # mappings from the previous invocation and start from signed mappings.
        index = Path("/work/cache/ac")
        seed = Path("/sdk/lib/upstream-cache/ac")
        detached = p.GUEST / ("index-" + name)
        require(
            index.resolve(strict=True) == index
            and index.is_dir()
            and not detached.exists()
            and not detached.is_symlink(),
            "unexpected disk cache",
        )
        index.rename(detached)
        shutil.copytree(seed, index, copy_function=shutil.copyfile)
        for folder in [index, *index.iterdir()]:
            require(
                folder.is_dir() and not folder.is_symlink(), "invalid index directory"
            )
            folder.chmod(0o700)
        measured = p.files(index)
        require(measured and measured == p.files(seed), "foreign upstream action index")
        p.record(p.RESULT / (name + "-index.json"), measured)
    graph = name + "-graph"
    paired = None
    if not cold and (p.INPUT / "experiment.txt").read_bytes() == b"graph-02\n":
        from graph_wire import pair

        require(direct and not sorted_log, "wrong graph study settings")
        query, paired = pair(p, name, sources, outputs)
    else:
        query = invoke(p, graph, "aquery", cold, direct, sorted_log)
    folder = p.RESULT / graph
    source = folder / ("program.json" if direct else "stdout")
    require(
        source.resolve(strict=True) == source
        and (not direct or (folder / "stdout").stat().st_size == 0),
        "unexpected graph transport",
    )
    raw_graph = source.read_bytes()
    actions, info = plan(raw_graph)
    info["sha256"] = sha(source)
    if paired is not None:
        require(
            hashlib.sha256(raw_graph).hexdigest()
            == info["sha256"]
            == paired["sha256"]["jsonproto"],
            "graph changed after comparison",
        )
    if not cold:
        require(
            not outputs.is_symlink()
            and (not outputs.exists() or not list(outputs.iterdir())),
            "app outputs restored during analysis",
        )
    build = invoke(p, name, "build", cold, direct, sorted_log)
    path = p.RESULT / name
    root = root_of(p)
    pid = build["pid"]
    live = Path("/proc", str(pid))
    identity = {
        "pid": pid,
        "started": (live / "stat").read_text().rsplit(") ", 1)[1].split()[19],
        "exeSha256": sha(live / "exe"),
    }
    require(
        query["pid"] == pid and (cold or identity == prior["server"]), "server changed"
    )
    current, runtime, windows = check_actions(
        path / "spawns.json", actions, expected[1], cold, p.COMPILER
    )
    require(
        all(
            build["startMs"] <= lo <= hi <= build["stopMs"] + 1
            for lo, hi in windows.values()
        ),
        "action outside invocation",
    )
    if not cold:
        runtime = prior["runtime"]
    products = join(current, runtime, windows, cold)
    require(
        all(sha(root / key) == value for key, (_, value) in products.items())
        and native(root / APP) == current[APP]["primary"]
        and not (root / (APP + ".verdict.axioms")).exists()
        and sha(root / COMPILER) == p.COMPILER,
        "changed product, compiler or source",
    )
    sources()
    stop = now()
    # Subtract only the union of actual spawn intervals. Publication remains
    # inside the compiler-only residual. Preserve the unadjusted clock too.
    all_spawns = union(windows.values()) * 1_000_000
    compiler = union(w for k, w in windows.items() if k != APP) * 1_000_000
    process = query["elapsedNs"] + build["elapsedNs"]
    require(
        0 <= compiler <= all_spawns <= build["elapsedNs"],
        "inconsistent spawn intervals",
    )
    report = {
        "generation": generation,
        "sourcesSha256": expected[0],
        "observedSaveNs": save,
        "directQueryFile": direct,
        "sortedLog": sorted_log,
        "afterGenerateNs": begin,
        "stopNs": stop,
        "externalNs": stop - begin,
        "sinceSaveNs": stop - save if save is not None else None,
        "cold": cold,
        "runtimeOrigin": "cold",
        "runtimeSourcesSha256": RUNTIME_SOURCES,
        "server": identity,
        "graph": info,
        "query": query,
        "build": build,
        "windowsMs": windows,
        "program": current,
        "runtime": runtime if cold else None,
        "allSpawnUnionNs": all_spawns,
        "compilerSpawnUnionNs": compiler,
        "buildOutsideSpawnsNs": build["elapsedNs"] - all_spawns,
        "queryPlusBuildOutsideCompilerNs": process - compiler,
        "queryPlusBuildOutsideSpawnsNs": process - all_spawns,
        "preparationAndReviewNs": stop - begin - process,
        "afterGenerateOutsideCompilerNs": stop - begin - compiler,
        "sinceSaveOutsideCompilerNs": stop - save - compiler
        if save is not None
        else None,
        "releaseCredit": False,
    }
    if paired is not None:
        from graph_wire import confirm

        confirm(p, name, paired)
        report["transport"] = paired
        report["preparationAndReviewNs"] -= paired["query"]["elapsedNs"]
    p.record(path / "window.json", report)
    return report


def experiment(p):
    started = now()
    samples = {}
    phase = "starter"
    try:
        if (p.INPUT / "experiment.txt").read_text() == "08\n":
            Path("/dev/shm/scratch").mkdir()
        require(
            p.TARGET == "//app:hello" and native(Path("/sdk/bin/bazel")) == BAZEL,
            "wrong SDK",
        )
        changes = parse((p.INPUT / "edit.json").read_bytes())["edit"]
        p.generate("starter")
        reverse = {
            k: {
                "before": hashlib.sha256(change["text"].encode()).hexdigest(),
                "text": local(p.APP, k).read_bytes().decode(),
            }
            for k, change in changes.items()
        }
        phase = "cold"
        prior = measure(p, phase, "starter", None, STARTER, True, True, None)
        schedule = SAMPLES
        if (p.INPUT / "experiment.txt").read_bytes() == b"graph-02\n":
            import graph_wire

            schedule = graph_wire.SAMPLES
        if (p.INPUT / "experiment.txt").read_bytes() == b"graph-03\n":
            import graph_dump

            schedule = graph_dump.SAMPLES
        for label, direct, sorted_log in schedule:
            phase = label + "-starter"
            if samples:
                p.edit(p.APP, reverse)
                p.generate(phase)
                generation, phase = phase, label + "-baseline"
                measure(p, phase, generation, None, STARTER, direct, sorted_log, prior)
            phase = label + "-edited"
            p.edit(p.APP, changes)
            saved = now()
            p.generate(phase)
            generation, phase = phase, label
            report = measure(
                p, phase, generation, saved, EDITED, direct, sorted_log, prior
            )
            require(
                report["program"][APP]["primary"] != prior["program"][APP]["primary"],
                "unchanged edited result",
            )
            samples[label] = {
                key: report[key]
                for key in (
                    "externalNs",
                    "sinceSaveNs",
                    "buildOutsideSpawnsNs",
                    "queryPlusBuildOutsideCompilerNs",
                    "afterGenerateOutsideCompilerNs",
                    "queryPlusBuildOutsideSpawnsNs",
                    "sinceSaveOutsideCompilerNs",
                )
            }
        if (p.INPUT / "experiment.txt").read_bytes() == b"graph-03\n":
            phase = "refusal-and-repair"
            graph_dump.reject_then_repair(p, prior)
        require(native(Path("/sdk/bin/bazel")) == BAZEL, "Bazel image changed")
    except Exception as error:
        p.record(
            p.RESULT / "findings.json",
            {
                "failed": [phase],
                "type": type(error).__name__,
                "samples": samples,
                "startNs": started,
                "stopNs": now(),
                "releaseCredit": False,
            },
        )
        raise
    p.record(
        p.RESULT / "findings.json",
        {
            "failed": [],
            "samples": samples,
            "releaseCredit": False,
            "startNs": started,
            "stopNs": now(),
        },
    )
