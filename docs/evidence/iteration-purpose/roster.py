"""Recompute the original pending roster. A matching location makes no purpose decision."""
from collections import Counter
from datetime import datetime
from pathlib import PurePosixPath
import itertools
import re

from records import (APPTEST, BIN, COMPILER, E, GAP, HELPER, JAVA, PREFIX, PROJECT, RTTEST,
                     RUN, RUNS, SANDBOX, TOOLS, WRAPPER, need, one, read,
                     ref, same, sha, stream)

BAZEL_EXE = "/sdk/bin/bazel"
RUN_NAMES = ("hello.dev", "hello.tests.dev")
ALLOWED_TOOLS = {"/bin/bash", COMPILER, "external/bazel_tools/tools/test/test-setup.sh",
                 "external/bazel_tools/tools/test/generate-xml.sh"}


def summarize(log, compiler):
    mnemonics, programs, harness, publications = Counter(), Counter(), {}, {}
    hashes, uncached = [], 0
    for row in stream(log):
        mnemonic = row["mnemonic"]
        args = row["commandArgs"]
        need(args and args[0] in ALLOWED_TOOLS, "unexpected-spawn-program")
        mnemonics[mnemonic] += 1
        programs[args[0]] += 1
        inputs = set()
        for direction in ("inputs", "actualOutputs"):
            paths = set()
            for item in row[direction]:
                path = item["path"]
                if path == COMPILER:
                    need(path not in paths and item["digest"]["hashFunctionName"] == "SHA-256"
                         and item["digest"]["hash"] == compiler, "conflicting-compiler-reference")
                    hashes.append(compiler)
                if (path.startswith((BIN + "app/", BIN + "runtime/"))
                        and path.endswith(("_test_harness", "_test_io_harness")) and item.get("digest")):
                    pin = item["digest"]["hash"]
                    need(harness.setdefault(path, pin) == pin, "inconsistent-harness")
                    if direction == "actualOutputs" and path in (APPTEST, RTTEST) and mnemonic == "RattlePublish":
                        need(row["cacheHit"] is False and row["exitCode"] == 0, "cached-harness")
                        publications[path] = pin
                paths.add(path)
            if direction == "inputs":
                inputs = paths
        if args[0] == COMPILER:
            need(COMPILER in inputs, "unmeasured-compiler-spawn")
            if row["cacheHit"] is False:
                uncached += 1
    for name, value in harness.items():
        if ".runfiles/_main/" in name:
            need(harness[BIN + name.split(".runfiles/_main/")[1]] == value, "harness-runfiles")
    if publications:
        same(publications, {k: harness[k] for k in (APPTEST, RTTEST)}, "harness-publication")
    return dict(log=ref(log), mnemonics=dict(mnemonics), programs=dict(programs),
                harnessInputs=harness, compilerReferences=len(hashes), compilerHashes=sorted(set(hashes)),
                compilerConflicts=[]), uncached


def timeline(index, events):
    captures = []
    for path in RUNS.rglob("*.command.json"):
        doc = read(path)
        if not isinstance(doc, dict) or doc.get("executable") != BAZEL_EXE:
            continue
        envelope = path.with_name(path.name.removesuffix(".command.json") + ".metrics.json")
        metric = read(envelope)
        argv = doc["argv"]
        worker = doc["cwd"].removesuffix("/module")
        run = path.relative_to(RUNS).parts[0]
        need(RUN.fullmatch(run) and doc["cwd"] == worker + "/module"
             and re.fullmatch(r"/work/guest/cache/proven/[a-f0-9]{64}/p-[a-f0-9]{32}", worker)
             and doc["environment"]["HOME"] == worker + "/home"
             and argv[:4] == ["bazel", "--nosystem_rc", "--nohome_rc", "--batch"]
             and argv[4] in ("build", "aquery", "test", "run") and argv[5:7] == ["--define", "checked=off"]
             and metric["timeout"] is False and metric["exitCode"] in (0, 1)
             and datetime.fromisoformat(metric["start"]) < datetime.fromisoformat(metric["end"]), "bazel-capture")
        captures.append(dict(command=ref(path), metrics=ref(envelope), argv=argv, worker=worker,
                             runId=run, start=metric["start"], finish=metric["end"],
                             exit=metric["exitCode"], timeout=metric["timeout"]))
    captures.sort(key=lambda c: datetime.fromisoformat(c["start"]))
    need(all(datetime.fromisoformat(a["finish"]) <= datetime.fromisoformat(b["start"])
             for a, b in itertools.pairwise(captures)), "overlapping-bazel-commands")
    roots = sorted((v for v in events.values() if v["exe"] == BAZEL_EXE), key=lambda x: x["atNs"])
    need(len(roots) == len(captures) == len(index["launches"])
         and all(a["atNs"] < b["atNs"] for a, b in itertools.pairwise(roots)), "ambiguous-bazel-roots")
    commands, uncached = {}, Counter()
    for process, capture in zip(roots, captures, strict=True):
        eid = process["eventId"]
        need(process["kind"] == "native" and process["comm"] == "bazel"
             and process["sha256"] == index["source"]["expectedBazel"]["bazelSha256"], "bazel-executable")
        capture.update(eventId=eid, pendingEvents=[])
        logs = [x.partition("=")[2] for x in capture["argv"] if x.startswith("--execution_log_json_file=")]
        if logs:
            log = (E / capture["command"]["file"]).parent / "spawns.json"
            need(logs == [PROJECT + "/out/" + str(log.relative_to(RUNS))], "spawn-log-assignment")
            capture["spawns"], uncached[eid] = summarize(log, index["source"]["compilerSha256"])
        else:
            need(capture["argv"][4] == "aquery", "missing-spawn-log")
        commands[eid] = capture
    return commands, uncached


def http(event, parent):
    need(parent["comm"] == "proven" and parent["exe"] == "/sdk/bin/proven"
         and parent["eventId"] == "test/0", "unexpected-launch-outside-bazel")
    path = PurePosixPath(event["exe"]).relative_to(PROJECT + "/out")
    need(len(path.parts) == 3 and RUN.fullmatch(path.parts[0]) and path.parts[1:] == ("bin", "hello"),
         "published-path")
    run = RUNS / path.parts[0]
    receipt, exe = run / "bin/publication.json", run / "bin/hello"
    file = run / "tests/http/quickstart/observed.json"
    data = read(file)
    need(data["id"] == "quickstart" and data["runId"] == run.name and data["pid"] == event["pid"]
         and data["executedSha256"] == sha(exe) == read(receipt)["identity"]
         and read(receipt)["status"] == "PROVED" and data["passed"] is True
         and data["address"].startswith("127.0.0.1:"), "http-publication")
    return dict(member="published application", relation="matching HTTP test process and measured publication",
                observation=ref(file), publication=ref(receipt), elf=ref(exe))


def locate(event, parent, command, source):
    if not command:
        return http(event, parent)
    bazel = source["expectedBazel"]
    prefix = command["worker"] + PREFIX
    install = prefix + "install/" + bazel["installBaseKey"] + "/"
    exe = event["exe"]
    if exe.startswith(install):
        name = exe.removeprefix(install)
        precursor = {JAVA: "bazel", HELPER: "java", WRAPPER: "jspawnhelper", SANDBOX: "jspawnhelper"}
        need(name in TOOLS and event["comm"] == PurePosixPath(name).name
             and parent["comm"] == precursor[name] and (parent["pid"] == event["pid"]) == (name != HELPER),
             "bazel-helper-ancestry")
        return dict(member=name, archiveSha256=bazel["members"][name]["sha256"],
                    relation="expected Bazel install location")
    match = re.fullmatch(re.escape(prefix) + r"[a-f0-9]{32}/execroot/_main/(.+)", exe)
    need(match and parent["pid"] != event["pid"], "private-image-path")
    name = match[1]
    if name == COMPILER:
        need(event["comm"] == "rattle" and parent["comm"] in (WRAPPER, *RUN_NAMES), "compiler-parent")
        if parent["comm"] in RUN_NAMES:
            need(command["argv"][4] == "run" and command["argv"][-1] == "//app:" + parent["comm"],
                 "unexpected-post-build-compiler")
        return dict(member=name, buildSha256=source["compilerSha256"], relation="declared compiler output path")
    need(name in (APPTEST, RTTEST) and command["argv"][4] == "test" and parent["comm"] == "timeout"
         and event["comm"] == PurePosixPath(name).name[:15], "test-harness-parent")
    return dict(member=name, buildSha256=command["spawns"]["harnessInputs"][name],
                relation="declared Rattle test harness")


def reconcile(index, events, pending, parents, commands, uncached):
    members, wrapped = Counter(), Counter()
    gaps = []
    for key in pending:
        event, history = events[key], parents[key]
        need(history and history[0] == key.partition("/")[0] + "/0", "unexpected-command-root")
        roots = [eid for eid in history if eid in commands]
        command = commands[one(roots, "multiple-bazel-roots")] if roots else None
        if command:
            command["pendingEvents"].append(key)
        parent = events[history[-1]]
        candidate = locate(event, parent, command, index["source"])
        members[candidate["member"]] += 1
        item = dict(event=event, previousExecutables=history, observedBazelAncestors=roots, candidate=candidate)
        if candidate["member"] == COMPILER:
            spawns = command["spawns"]
            if parent["comm"] == WRAPPER:
                wrapped[command["eventId"]] += 1
            item.update(compilerPathReferences=spawns["compilerReferences"],
                        buildCompilerHashes=spawns["compilerHashes"])
            if index["source"]["compilerSha256"] not in spawns["compilerHashes"]:
                gaps.append(dict(eventId=key, reason=GAP))
        same(index["pending"][key], item, "pending-attribution")
    same(dict(members), index["pendingByExpectedLocation"], "pending-classes")
    same(list(commands.values()), index["launches"], "indexed-launches")
    same(gaps, index["gaps"], "gap-change")
    need(wrapped == uncached, "uncached-compiler-count")
    need(len(gaps) == 1 and gaps[0]["eventId"].startswith("check/"), "gap-scope")
    return gaps[0]["eventId"]

