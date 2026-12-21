"""Bind only the unfiltered cold two-unit starter check. No grant or proof is issued."""
from records import (CAP, COMPILER, HEX, PROJECT, RUN, RUNS, WRAPPER, below, digest, identity,
                     need, one, raw, read, relative, same, sha, tree)
from roster import RUN_NAMES


def select(commands, gap, pins):
    check = [row for key, row in commands.items() if key.startswith("check/")]
    need([v["argv"][4] for v in check] == ["aquery", "build", "run", "run"]
         and [v for v in commands.values() if v["argv"][4] == "run"] == check[-2:]
         and [v["argv"][-1] for v in check[-2:]] == ["//app:" + name for name in RUN_NAMES]
         and gap in check[-1]["pendingEvents"], "trial-bazel-scope")
    run_id = one({v["runId"] for v in check}, "trial-run-identity")
    worker = one({v["worker"] for v in check}, "trial-worker")
    key = identity([PROJECT, pins["sdkLockSha256"]])
    need(RUN.fullmatch(run_id) and worker.rpartition("/")[0] == "/work/guest/cache/proven/" + key
         and RUN.fullmatch(worker.rpartition("/")[2]) and
         all(v in check or (v["worker"] != worker and v["runId"] != run_id) for v in commands.values()),
         "trial-workspace")
    return check


def roles(name, wrappers):
    # Each entry specifies the parent exec's index and whether the PID must be preserved.
    chain = [("bazel", None, False), ("java", 0, True), ("jspawnhelper", 1, False), ("linux-sandbox", 2, True)]
    for _ in range(wrappers):
        start = len(chain)
        chain.extend([("jspawnhelper", 1, False), (WRAPPER, start, True), ("rattle", start + 1, False)])
    start = len(chain)
    chain.extend([("jspawnhelper", 1, False), ("bash", start, True), (name, start + 1, True)])
    chain.extend((kind, start + 2, False) for kind in ("mkdir", "flock", "cmp", "rm", "cat", "nproc", "rattle"))
    return chain


def same_file(events, members, path, gap):
    focus = events[gap]
    need(members[-1] == gap and len(members) == 4 and len(set(members)) == 4, "compiler-roster")
    for eid in members:
        event = events[eid]
        need(event["exe"] == path and event["key"] == focus["key"] and
             event["kind"] == "unclassified" and event["comm"] == "rattle" and
             (eid == gap or event["atNs"] < focus["atNs"]), "compiler-identity")
    aliases = [k for k, v in events.items() if v["exe"] == path or v["key"] == focus["key"]]
    need(aliases == members, "conflicting-compiler-alias")


def observed(events, parents, check, gap, root, files):
    group = [v for k, v in events.items() if k.startswith("check/")]
    need(group[3]["eventId"] == check[0]["eventId"] and
         all(v["exe"] == "/sdk/share/checker/program" and v["sha256"] == files["share/checker/program"]
             and parents[v["eventId"]] == ["check/0"] for v in group[1:3]), "trial-checker-ancestry")
    start = next(i for i, event in enumerate(group) if event["eventId"] == check[2]["eventId"])
    compiler_launches = []
    summaries = []
    for i, name in enumerate(RUN_NAMES):
        plan = roles(name, 2 if i == 0 else 0)
        scope = group[start:start + len(plan)]
        start += len(plan)
        key = check[i + 2]["eventId"]
        need(len(scope) == len(plan) and scope[0]["eventId"] == key, "development-process-count")
        for pos, (event, (role, parent, keep)) in enumerate(zip(scope, plan, strict=True)):
            eid = event["eventId"]
            prior = group[0] if parent is None else scope[parent]
            need(event["comm"] == role and (event["pid"] == prior["pid"]) == keep and
                 parents[eid] == parents[prior["eventId"]] + [prior["eventId"]] and
                 event["atNs"] > prior["atNs"] and event["rootPid"] == group[0]["pid"], "development-lineage")
            if role in ("bash", name, "mkdir", "flock", "cmp", "rm", "cat", "nproc"):
                image = "bash" if role == name else role
                need(event["kind"] == "native" and event["exe"] == "/usr/bin/" + image,
                     "unexpected-diagnostic-helper")
                if role == name:
                    need((event["key"], event["sha256"]) == (prior["key"], prior["sha256"]), "shell-identity")
            if role == "rattle":
                compiler_launches.append(eid)
        summaries.append(dict(bazel=key, launcher=scope[-8]["eventId"], child=scope[-1]["eventId"],
                              ancestry=parents[scope[-1]["eventId"]], executions=len(scope)))
    need(start == len(group), "uncovered-diagnostic-execution")
    same_file(events, compiler_launches, root + "/" + COMPILER, gap)
    return dict(launches=summaries, sameFileEarlier=compiler_launches[:-1],
                mappingSha256=identity([events[gap]["exe"], events[gap]["key"]]))


def preflight(run, state, files, pins):
    receipts = state["checkerReceipts"]
    need(len(receipts) == len(set(receipts)) == 2, "preflight-roster")
    world = read(run / "world.json")
    for item in receipts:
        path = run / relative(item)
        receipt, directory = read(path), path.parent
        session, invocation, process, final = (read(directory / (n + ".json"))
                                               for n in ("session", "invocation", "process", "final"))
        need(item == f"acceptance/{session['challenge']['request']}/receipt.json" and
             receipt["stage"] == session["stage"] == "authorize" and
             session["challenge"] == receipt["challenge"] == final["challenge"] and
             session["checker"]["binding"] == receipt["checker"] and
             session["checker"]["compiler"] == pins["compilerSha256"] and
             session["checker"]["elf"] == files["share/checker/program"] and
             final["status"] == "consumed" and final["failure"] is None and
             process["exit"] == 0 and process["signal"] is None and process["failure"] is None and
             receipt["record"] == sha(directory / "final.json") and
             receipt["invocation"] == sha(directory / "invocation.json"), "preflight-observation")
        expected = {k: sha(directory / k) for k in ("identities.json", "invocation.json", "process.json",
                                                    "session.json", "stderr", "stdin", "stdout")}
        same(final["files"], expected, "preflight-files")
        grant, proposal = invocation["authority"], invocation["proposal"]
        need(grant["active"] is True and grant["isolated"] is True and
             grant["stage"] == proposal["stage"] == "authorize" and
             grant["action"] == proposal["action"] and grant["rights"] == proposal["effects"]
             and grant["baseline"] == proposal["measured"] == world
             and grant["live"] == grant["reviewed"] == proposal["scope"]
             and invocation["trusted"] == invocation["observed"] == {"shape": "preflight"},
             "preflight-scope")


def trial_only(cli, state, incremental):
    need(cli["schemaVersion"] == state["schemaVersion"] == 1 and cli["command"] == "check"
         and cli["result"] == "CHECKED" and cli["exit"] == 0 and cli["freshness"] == "CURRENT"
         and cli["projectId"] == state["project"] == "hello" and state["profile"] == "general-v1"
         and cli["complete"] is False and cli["diagnostics"] == state["diagnostics"] == cli["contracts"] == []
         and all(cli[k] is None for k in ("proof", "elf", "decision", "sha256", "address", "port"))
         and state["proof"] is None and state["verifiedTests"] is False and state["verifiedMutations"] is False
         and state["tests"] == state["mutations"] == {} and state["subset"] is None, "trial-not-verdict")
    need(incremental["format"] == "proven.incremental.v1" and incremental["mode"] == "COLD"
         and incremental["missReason"] == "EMPTY" and incremental["strict"] is False
         and incremental["complete"] is False and incremental["originRunId"] is None
         and [u["target"] for u in incremental["units"]] == ["//app:" + n for n in RUN_NAMES],
         "trial-cache-scope")


def snapshot(check, session, pins, files, library):
    run_id, worker = check[0]["runId"], check[0]["worker"]
    run = RUNS / run_id
    cli = read(CAP / "check/stdout")
    state = read(run / "state.json")
    inc = read(run / "check/incremental.json")
    trial_only(cli, state, inc)
    need(cli["runId"] == state["runId"] == inc["runId"] == run_id and
         cli["data"]["runRecord"] == dict(path="state.json", sha256=sha(run / "state.json")) and
         raw(CAP / "check/stderr") == b"INFO: Running command line: bazel-bin/app/hello.dev\n" and
         state["revision"] == pins["revision"] and inc["cliSha256"] == pins["cliSha256"] and
         inc["compilerSha256"] == pins["compilerSha256"] and inc["sdkSha256"] == pins["sdkLockSha256"],
         "trial-subject")
    need({p.name for p in run.iterdir()} == {"state.json", "check", "source", "generated", "commands",
         "acceptance", "world.json", "bindings.json", "ir.json", "instance.json", "sources.json",
         "openapi.json", "binding-audit.json", "diagnostics.jsonl"}, "unexpected-trial-product")
    preflight(run, state, files, pins)
    generated = tree(run / "generated")
    sources = tree(run / "source")
    main = one((v for v in session["steps"] if v["name"] == "check"), "check-session")
    starter = below(files, "share/templates/hello/")
    need(sources == starter == main["inputs"] and
         all(session["starter"][name][1] == value for name, value in sources.items()), "starter-inputs")
    authority = below(files, "share/")
    measured = state["inputs"]
    need(measured == state["after"] and identity(measured) == pins["checkWorldSha256"] and
         below(measured, "project/") == sources and below(measured, "authority/") == authority and
         below(measured, "generated/") == generated == state["generated"], "current-world")
    tools = below(measured, "toolchain/")
    need(len(measured) == len(sources) + len(authority) + len(generated) + 5 and len(tools) == 5
         and tools["cli"] == pins["cliSha256"] and tools["sdk.lock.json"] == pins["sdkLockSha256"]
         and HEX.fullmatch(tools["settings"]) and all(tools[k] == files["share/locks/" + k]
         for k in ("library.lock.json", "acceptance.lock.json")), "world-locks")
    source = identity(["hello", "general-v1", sources, authority, pins["revision"], pins["cliSha256"]])
    need(state["sourceId"] == cli["snapshot"] == inc["sourceSha256"] == source, "current-source")
    invocation = cli["invocationId"]
    need(RUN.fullmatch(invocation), "cli-invocation")
    command = one((run / "commands").iterdir(), "trial-command")
    record = read(command)
    need(command.name == invocation + ".json" and record["command"] == "check"
         and record["invocation"] == invocation and record["exit"] == 0 and record["source"] == source
         and record["inputs"] == identity(measured) and record["runId"] == run_id, "command-record")
    outputs = {"diagnostics.jsonl": digest(b"")} | {k: v for k, v in generated.items() if "/" not in k}
    need(len(cli["artifacts"]) == len(outputs) and {a["path"]: a["sha256"] for a in cli["artifacts"]} ==
         outputs and all(sha(run / k) == v for k, v in outputs.items()), "diagnostic-artifacts")
    inputs = read(run / "check/link/inputs.json")
    same(inputs, dict(app=below(generated, "app/"), runtime=below(files, "share/runtime/")), "build-inputs")
    need(pins["trialInputsSha256"] == identity(inputs), "trial-input-pin")
    app = inputs["app"]
    private = identity([PROJECT, "hello", "general-v1", authority, pins["revision"]])
    layout = identity([inc["format"], private, ["/sdk", inc["sdkSha256"]], inc["cliSha256"], "hello",
                       inputs["runtime"], app["BUILD.bazel"], sorted(app)])
    need(inc["cacheKey"] == layout, "cache-key")
    expected = dict(before=identity(measured), cache=library["cacheSha256"], compiler=pins["compilerSha256"],
                    generated=identity(generated), link=f"{PROJECT}/out/{run_id}/check/link", name="hello",
                    profile="general-v1", project="hello", revision=pins["revision"], root=worker + "/module",
                    runId=run_id, source=identity(inputs))
    same(read(run / "check/request.json"), expected, "trial-request")
    same(read(run / "check/after.json"), dict(inputs=identity(measured), runId=run_id, source=identity(inputs)),
         "trial-remeasurement")
    details = dict(sourceSha256=source, sourceFiles=len(sources), generatedFiles=len(generated),
                   generatedSha256=identity(generated), worldFiles=len(measured), authorityFiles=len(authority),
                   runtimeFiles=len(inputs["runtime"]), incrementalSha256=sha(run / "check/incremental.json"),
                   checkStdoutSha256=sha(CAP / "check/stdout"), checkStderrSha256=sha(CAP / "check/stderr"))
    return inputs, inc, cli, details

