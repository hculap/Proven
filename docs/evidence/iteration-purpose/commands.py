"""Independent command, Bazel event and post-build request checks for the pinned guest."""
import base64
import copy
import re
from datetime import datetime
from decimal import Decimal

from records import (BIN, COMPILER, CTRL, HEX, PREFIX, PROJECT, RUNS, canonical, digest, identity, keyed, lines,
                     need, one, raw, read, ref, relative, same, sha, stream, unique)
from launcher import FAST
from roster import RUN_NAMES

JAVA_WARNING = ("OpenJDK 64-Bit Server VM warning: Options -Xverify:none and -noverify were deprecated "
                "in JDK 13 and will likely be removed in a future release.\n")
FINISHED = "INFO: Build Event Protocol files produced successfully.\n"
PASS = b"hello passes its trial. Only a build checks the rest, and gives a verdict.\n"
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")
FLAGS = ["--define", "checked=off", "--lockfile_mode=error", "--jobs=4"]
UPSTREAM = ["@rattle//library/std", "@rattle//bazel:checked_linux_logic"]
UP_LABELS = {"@@rattle+//library/std:std", "@@rattle+//bazel:checked_linux_logic"}
PROFILE = "5d56230743abe3776adb3bde415852d05b9d37f8cd86f8661a3e6b78594aeb10"
ENVELOPE = ["started", "buildMetadata", "unstructuredCommandLine", "optionsParsed", "structuredCommandLine",
            "structuredCommandLine", "pattern", "workspace", "structuredCommandLine", "configuration",
            "workspaceStatus", "configuration", "targetConfigured", "namedSet", "targetCompleted",
            "convenienceSymlinksIdentified", "buildFinished", "buildToolLogs", "execRequest", "buildMetrics"]


def environment(worker):
    return dict(HOME=worker + "/home", LANG="C.UTF-8", LC_ALL="C.UTF-8", PATH="/sdk/bin:/usr/bin:/bin", TZ="UTC")


def parameters(link, lane, slot, uid):
    worker = lane["worker"]
    base = ["bazel", "--nosystem_rc", "--nohome_rc", "--batch"]
    cache = "--disk_cache=" + worker + "/upstream-cache"
    if slot == 0:
        folder, name = link, "program-graph"
        expected = base + ["aquery", *FLAGS, cache, "--include_commandline", "--include_param_files",
                           "--output=jsonproto", "deps(//app:hello)"]
        stdout = sha(link / "program.json")
    else:
        folder, name = (link / "upstream", "upstream") if slot == 1 else (link / "dev" / str(slot - 2), "launch")
        home = PROJECT + "/out/" + str(folder.relative_to(RUNS))
        outputs = ["--invocation_id=" + uid, "--execution_log_json_file=" + home + "/spawns.json",
                   "--build_event_json_file=" + home + "/events.jsonl"]
        if slot == 1:
            expected = base + ["build", *FLAGS, *outputs, cache, *UPSTREAM]
            stdout = None
        else:
            expected = base + ["run", *FLAGS, cache, *outputs, "--color=no", "--curses=no", "--noshow_progress",
                               "//app:" + RUN_NAMES[slot - 2]]
            stdout = sha(folder / "stdout")
    command = folder / (name + ".command.json")
    metrics = folder / (name + ".metrics.json")
    log = raw(folder / (name + ".log"))
    need(lane["argv"] == expected and lane["command"] == ref(command) and lane["metrics"] == ref(metrics)
         and lane["exit"] == 0 and not lane["timeout"] and raw(folder / (name + ".exit")) == b"0\n",
         "trial-command-path")
    same(read(command), dict(argv=expected, executable="/sdk/bin/bazel", cwd=worker + "/module",
         timeoutSeconds=300 if not slot else 5400, stdinSha256=None, environment=environment(worker)), "trial-command")
    metric = read(metrics)
    need(metric["exitCode"] == 0 and metric["timeout"] is False and metric["elapsedSeconds"] > 0
         and stdout == metric["stdoutSha256"] and digest(log) == metric["logSha256"], "trial-command-metrics")
    return log.decode()


def workspace(link, worker):
    home = link.parent
    need({p.name for p in home.iterdir()} == {"MODULE.bazel", "MODULE.bazel.lock", ".bazelrc", ".bazelversion",
         "incremental.json", "request.json", "after.json", "link"}, "unexpected-check-output")
    expected = {"development.json", "inputs.json", "program.json", "upstream/events.jsonl",
                "upstream/receipt.json", "upstream/spawns.json"}
    for stem in ("program-graph", "upstream/upstream", "dev/0/launch", "dev/1/launch"):
        expected.update(stem + suffix for suffix in (".samples", ".log", ".command.json", ".metrics.json", ".exit"))
    expected.update(f"dev/{i}/{f}" for i in range(2) for f in ("events.jsonl", "attempt.json", "stdout", "spawns.json"))
    need({str(p.relative_to(link)) for p in link.rglob("*") if p.is_file()} == expected,
         "unexpected-link-output")
    rc = (raw(CTRL / ".bazelrc").decode() + "common --repo_env=CC=/sdk/bin/cc\n"
          "common --repository_cache=/sdk/lib/repos\n" + f"common --repo_contents_cache={worker}/home/repos\n"
          "common --repository_disable_download\n")
    need(raw(home / ".bazelrc").decode() == rc and
         raw(home / "MODULE.bazel") == raw(CTRL / "MODULE.bazel").replace(b'"upstream/rattle"', b'"/sdk/lib/upstream/rattle"')
         and sha(home / "MODULE.bazel.lock") == sha(CTRL / "MODULE.bazel.lock") and
         raw(home / ".bazelversion") == raw(CTRL / ".bazelversion") == b"9.3.1\n", "workspace-rules")


def profile(events, worker, folder, execroot, uid, label):
    """Pin all option metadata and effective flags, allowing only known variable fields."""
    start = events[0]["started"]
    items = [start["optionsDescription"]]
    for event in events:
        if not {"structuredCommandLine", "optionsParsed", "buildMetadata", "unstructuredCommandLine"} & event.keys():
            continue
        item = copy.deepcopy(event)
        for section in item.get("structuredCommandLine", {}).get("sections", []):
            opts = section.get("optionList", {}).get("option", [])
            indices = [i for i, opt in enumerate(opts) if opt.get("optionName") == "default_override"]
            # Bazel enumerates distinct rc sections in either order. Preserve order inside each.
            groups = sorted((opts[i] for i in indices), key=lambda o: o["optionValue"].partition("=")[0])
            for i, opt in zip(indices, groups, strict=True):
                opts[i] = opt
            for opt in opts:
                key = opt.get("optionName")
                if key in ("startup_time", "command_wait_time"):
                    value = opt["optionValue"]
                    need(re.fullmatch("[0-9]{1,6}", value) and opt["combinedForm"] == f"--{key}={value}",
                         "invalid-startup-time")
                    opt.update(optionValue="<clock>", combinedForm=f"--{key}=<clock>")
        items.append(item)
    text = canonical(items).decode()
    for value, key in ((execroot.removesuffix("/execroot/_main"), "base"), (worker, "worker"),
                       (folder, "folder"), (uid, "invocation"), (label, "target")):
        token = "<review-" + key + ">"
        need(token not in text, "unexpected-command-token")
        text = text.replace(value, token)
    return digest(text.encode())


def singleton(events, field):
    return one((event[field] for event in events if field in event), "event-" + field)


def common(events, lane, root, kind, uid):
    worker = lane["worker"]
    need(UUID.fullmatch(uid) and events[0]["id"] == {"started": {}} and
         events[-1]["id"] == {"buildMetrics": {}} and events[-1]["lastMessage"] is True,
         "bep-start-end")
    keys = [one(v["id"], "bep-id") for v in events]
    need(all(not v.get("lastMessage") for v in events[:-1])
         and not any("aborted" in v for v in events), "bep-aborted")
    announced = {canonical({"started": {}})}
    seen = set()
    for event in events:
        token = canonical(event["id"])
        need(token in announced and token not in seen, "bep-reachability")
        seen.add(token)
        announced.update(canonical(child) for child in event.get("children", []))
    need(announced == seen, "bep-uncovered")
    start = singleton(events, "started")
    end = singleton(events, "finished")
    execroot = singleton(events, "workspaceInfo")["localExecRoot"]
    need(re.fullmatch(re.escape(worker + PREFIX) + "[a-f0-9]{32}/execroot/_main", execroot)
         and start["uuid"] == uid and start["command"] == kind and start["buildToolVersion"] == "9.3.1"
         and start["workspaceDirectory"] == start["workingDirectory"] == worker + "/module"
         and start["serverPid"] == str(root["pid"]) and start["user"] == "tester"
         and end["overallSuccess"] is True and end["exitCode"] == {"name": "SUCCESS"}, "bep-session")
    opened, closed = datetime.fromisoformat(start["startTime"]), datetime.fromisoformat(end["finishTime"])
    need(datetime.fromisoformat(lane["start"]) <= opened <= closed <= datetime.fromisoformat(lane["finish"])
         and round(opened.timestamp() * 1000) == int(start["startTimeMillis"])
         and round(closed.timestamp() * 1000) == int(end["finishTimeMillis"]), "bep-timing")
    progress = [v["progress"] for v in events if "progress" in v]
    need(all(not row.keys() - {"stderr"} for row in progress), "unexpected-build-output")
    return execroot, "".join(v.get("stderr", "") for v in progress), keys


def b64(value):
    return base64.b64encode(value.encode()).decode()


def request(worker, uid, root, script_path):
    env = dict(BUILD_EXECROOT=root, BUILD_ID=uid, BUILD_WORKING_DIRECTORY=worker + "/module",
               BUILD_WORKSPACE_DIRECTORY=worker + "/module", **environment(worker))
    cleared = ["JAVA_RUNFILES", "RUNFILES_DIR", "RUNFILES_MANIFEST_FILE", "RUNFILES_MANIFEST_ONLY", "TEST_SRCDIR"]
    return dict(workingDirectory=b64(script_path + ".runfiles/_main"), argv=list(map(b64, ["/bin/bash", "-c", script_path])),
                environmentVariable=[dict(name=b64(k), value=b64(v)) for k, v in env.items()],
                environmentVariableToClear=list(map(b64, cleared)), shouldExec=True)


def postbuild(events, names, lane, root, index, script, uid):
    label = "//app:" + RUN_NAMES[index]
    name = "app/" + RUN_NAMES[index]
    path = root + "/" + BIN + name
    need([v for v in names if v != "progress"] == ENVELOPE and
         names[-5:] == ["buildFinished", "buildToolLogs", "progress", "execRequest", "buildMetrics"],
         "post-build-order")
    by_key = dict(zip(names, events, strict=True))
    same(by_key["pattern"]["id"]["pattern"], dict(pattern=[label]), "target-pattern")
    same(by_key["targetConfigured"]["id"]["targetConfigured"], dict(label=label), "configured-target")
    same(singleton(events, "configured"), dict(targetKind="_dev rule", tag=["manual"]), "configured-rule")
    target = dict(label=label, configuration=dict(id=FAST))
    same(by_key["targetCompleted"]["id"]["targetCompleted"], target, "completed-target")
    same(by_key["targetConfigured"]["children"], [dict(targetCompleted=target)], "target-edge")
    same(singleton(events, "completed"), dict(success=True, outputGroup=[dict(name="default",
         fileSets=[dict(id="0")])], tag=["manual"]), "completed-output")
    cfg = one((v["configuration"] for v in events if v["id"] == {"configuration": {"id": FAST}}),
              "target-configuration")
    need(cfg["mnemonic"] == "k8-fastbuild" and cfg["makeVariable"]["checked"] == "off"
         and cfg["makeVariable"]["BINDIR"] == BIN[:-1], "configuration-flags")
    same(by_key["namedSet"]["id"], dict(namedSet=dict(id="0")), "launcher-output-group")
    same(singleton(events, "namedSetOfFiles"), dict(files=[dict(name=name, uri="file://" + path,
         pathPrefix=BIN[:-1].split("/"), digest=digest(script), length=str(len(script)))]), "launcher-bytes")
    same(singleton(events, "execRequest"), request(lane["worker"], uid, root, path), "post-build-exec-request")
    folder = f"{PROJECT}/out/{lane['runId']}/check/link/dev/{index}"
    need(profile(events, lane["worker"], folder, root, uid, label) == PROFILE, "command-profile")


def upstream(link, lane, events, lib, files):
    folder = link / "upstream"
    receipt = read(folder / "receipt.json")
    rows = lines(folder / "events.jsonl")
    uid = receipt["invocation"]["invocationId"]
    log = parameters(link, lane, 1, uid)
    root, progress, keys = common(rows, lane, events[lane["eventId"]], "build", uid)
    need("execRequest" not in keys and log == JAVA_WARNING + progress + FINISHED
         and receipt["invocation"] == dict(workspace=lane["worker"] + "/module", invocationId=uid,
             bazel="9.3.1", start=rows[0]["started"]["startTime"],
             finish=singleton(rows, "finished")["finishTime"], status="SUCCESS"), "restore-bep")
    need(one((r["id"]["pattern"]["pattern"] for r in rows if "pattern" in r["id"]), "restore-pattern") ==
         UPSTREAM and keys.count("targetCompleted") == 2, "restore-scope")
    complete = {r["id"]["targetCompleted"]["label"] for r in rows if "completed" in r
                and r["completed"]["success"] is True and r["id"]["targetCompleted"]["configuration"]["id"] == FAST}
    need(complete == UP_LABELS and receipt["executed"] == 0 and
         receipt["compilerSha256"] == lib["compilerSha256"] and receipt["cacheArchiveSha256"] == lib["cacheSha256"]
         and receipt["libraryLockSha256"] == files["share/locks/library.lock.json"], "restore-subject")
    logs = {"upstream/" + p.name: sha(p) for p in folder.iterdir() if p.name != "receipt.json"}
    same(receipt["logs"], logs, "restore-logs")
    actions, products = {}, {}
    for entry in stream(folder / "spawns.json"):
        incoming, outgoing = [], []
        for field, pairs in (("inputs", incoming), ("actualOutputs", outgoing)):
            for item in entry[field]:
                d = item["digest"]
                need(not item["symlinkTargetPath"] and d["hashFunctionName"] == "SHA-256" and
                     HEX.fullmatch(d["hash"]), "restore-file")
                pairs.append((relative(item["path"]), d["hash"]))
        deps, out = unique(incoming), unique(outgoing)
        label, mnemonic = entry["targetLabel"], entry["mnemonic"]
        keys = entry["listedOutputs"]
        need(label.startswith("@@rattle+//") and entry["exitCode"] == 0 and not entry["status"]
             and entry["cacheHit"] is True and entry["runner"] == "disk cache hit"
             and keys[0] not in actions and not products.keys() & out.keys()
             and (mnemonic in ("Action", "Genrule") or (mnemonic.startswith("Rattle")
             and deps[COMPILER] == lib["compilerSha256"])), "restore-running-or-unsupported")
        env = unique((v["name"], v["value"]) for v in entry["environmentVariables"])
        pin = identity([label, mnemonic, entry["commandArgs"], env, keys, deps, out])
        actions[keys[0]] = dict(target=label, mnemonic=mnemonic, runner=entry["runner"], cacheHit=True,
                                startTime=entry["metrics"]["startTime"], inputs=len(deps), outputs=len(out), sha256=pin)
        products.update(out)
    same(actions, receipt["actions"], "restore-actions")
    projection = identity({key: value["sha256"] for key, value in actions.items()})
    need(len(actions) == receipt["reused"] and products[COMPILER] == lib["compilerSha256"] and
         all(products[k] == v for k, v in lib["library"]["proof-products.json"].items()) and
         projection == receipt["projectionSha256"] ==
         "f408e5de5430c898e86f0a3a9bddf01bd1a41598228252a38edf58126ae1b8aa", "restore-projection")
    return root, uid, dict(projectionSha256=projection, reused=len(actions), executed=0)


def progress_log(events, index, uid, progress, log, stdout):
    name = RUN_NAMES[index]
    stats = singleton(events, "buildMetrics")["actionSummary"]
    actual = unique((r["mnemonic"], int(r["actionsExecuted"]))
                    for r in stats["actionData"] if r.get("actionsExecuted"))
    expected = dict(RepoMappingManifest=1, FileWrite=1, SymlinkTree=1, SourceSymlinkManifest=1,
                    BazelWorkspaceStatusAction=1, RunfilesTree=1)
    counts = [dict(name="total", count=6 if index else 19)]
    if not index:
        expected.update(RattleContracts=8, RattleInterface=2, Action=1, RattleLogic=1, Genrule=1)
        counts.append(dict(name="disk cache hit", count=11, execKind="Remote"))
    counts.append(dict(name="internal", count=6))
    if not index:
        counts.append(dict(name="processwrapper-sandbox", count=2, execKind="Local"))
    same(stats["runnerCount"], counts, "runner-counts")
    same(actual, expected, "action-counts")
    total = sum(expected.values())
    need(stats["actionsExecuted"] == str(total) and stats["actionCacheStatistics"]["hits"] ==
         (21 if index else 8), "build-totals")
    tools = keyed(singleton(events, "buildToolLogs")["log"], "name")
    elapsed_ms = int(singleton(events, "finished")["finishTimeMillis"]) - int(events[0]["started"]["startTimeMillis"])
    elapsed = Decimal(elapsed_ms) / 1000
    critical = base64.b64decode(tools["critical path"]["contents"], validate=True).decode().partition(",")[0]
    need(re.fullmatch(r"Critical Path: [0-9]+\.[0-9]{2}s", critical) and
         tools["elapsed time"]["contents"] == b64(f"{elapsed:.6f}"), "build-tool-timing")
    processes = ("6 processes: 21 action cache hit, 6 internal." if index else
                 "19 processes: 8 action cache hit, 11 disk cache hit, 6 internal, 2 processwrapper-sandbox.")
    need(tools["process stats"]["contents"] == b64(processes), "build-tool-counts")
    expected = (f"INFO: Invocation ID: {uid}\n"
                f"INFO: Analyzed target //app:{name} (175 packages loaded, 8316 targets configured).\n"
                f"INFO: Found 1 target...\nTarget //app:{name} up-to-date:\n  bazel-bin/app/{name}\n"
                f"INFO: Elapsed time: {elapsed:.3f}s, {critical}\nINFO: {processes}\n"
                f"INFO: Build completed successfully, {total} total actions\n")
    need(progress == expected and log == JAVA_WARNING + expected +
         f"INFO: Running command line: bazel-bin/app/{name}\n" + FINISHED, "launch-stderr")
    need(stdout == PASS, "trial-stdout")


def require_gap(data, summary):
    need(data == b"" and summary["compilerReferences"] == 0 and not summary["compilerHashes"] and
         not summary["mnemonics"], "gap-log")


def audit(link, check, events, scripts, units, cli, lib, files):
    workspace(link, check[0]["worker"])
    query = parameters(link, check[0], 0, None)
    uid = one(re.findall(r"^INFO: Invocation ID: ([a-f0-9-]+)$", query, re.M), "graph-uuid")
    need(UUID.fullmatch(uid) and query.startswith("Extracting Bazel installation...\n" + JAVA_WARNING)
         and query.endswith("INFO: 0 processes.\nINFO: Build completed successfully, 0 total actions\n")
         and "INFO: Analyzed target //app:hello " in query and "ERROR:" not in query
         and "INFO: Running command line:" not in query, "unexpected-analysis")
    root, restore_id, restore = upstream(link, check[1], events, lib, files)
    ids = {uid, restore_id}
    attempts = []
    for i, lane in enumerate(check[2:]):
        folder = link / "dev" / str(i)
        attempt = read(folder / "attempt.json")
        uid = attempt["invocationId"]
        ids.add(uid)
        same(attempt, dict(invocationId=uid, only=None, logRef=f"dev/{i}/launch.log", stdoutRef=f"dev/{i}/stdout",
             exitCode=0, timeout=False, reported=0, emitted=0, truncated=False, diagnostics=[]), "attempt-record")
        log = parameters(link, lane, i + 2, uid)
        rows = lines(folder / "events.jsonl")
        wx, progress, sequence = common(rows, lane, events[lane["eventId"]], "run", uid)
        need(wx == root, "execroot-switch")
        postbuild(rows, sequence, lane, root, i, scripts[i], uid)
        progress_log(rows, i, uid, progress, log, raw(folder / "stdout"))
        spawns = folder / "spawns.json"
        if i:
            require_gap(raw(spawns), lane["spawns"])
        units[i].update(commandSha256=lane["command"]["sha256"], metricsSha256=lane["metrics"]["sha256"],
                        bepSha256=sha(folder / "events.jsonl"), execRequestSha256=identity(singleton(rows, "execRequest")),
                        stderrSha256=digest(log.encode()), stdoutSha256=sha(folder / "stdout"),
                        progressSha256=digest(progress.encode()), spawnsSha256=sha(spawns),
                        spawnBytes=spawns.stat().st_size, compilerReferences=lane["spawns"]["compilerReferences"])
        attempts.append(attempt)
    need(len(ids) == 4, "repeated-invocation")
    dev = dict(status="PASSED", phase="trial", only=None, attempts=attempts[:1], validationAttempts=attempts[1:],
               diagnostics=[], recovered=0)
    same(read(link / "development.json"), dev, "development-report")
    same(cli["data"]["development"], dev, "cli-development-report")
    return root, restore

