"""Read-only replay of one authenticated unsigned Admission guest. No captured code is run."""

import sys

from common import checksum, read, require, sha, tree, unique
from toolchain.iteration.loopback import admission_profile as profile
from toolchain.iteration.loopback import prepare
from toolchain.iteration.loopback import reload_review as q
from toolchain.iteration.loopback import rust_review as core

# These are the controller's original, independent clock and policy readers.
# The observation and all retained files are inert data.
SEARCH = sys.path.copy()
try:
    sys.path[:0] = [str(x) for x in (
        q.SDK_TESTS / "iteration", q.SDK_TESTS / "developer", q.SDK_TESTS, q.SDK_TESTS.parent,
        prepare.REPO / "toolchain/install-checks",
    )]
    import action_review
    import admission_review
    import ledger
    import policies
    import proofs
    from authorizations import once
    from limits import outcome
    from observe import Clock
    from scenarios import Exercise
    from subjects import direct, files, identity, token
    from tests.sdk.iteration import audit
    from worker_review import records
finally:
    sys.path[:] = SEARCH

from toolchain.iteration.loopback.reload_review import (
    exact,
    fields,
    h,
    members,
    positive,
    raw,
)

VIEWS = core.VIEWS
NAME = profile.PROJECT
REPO = prepare.REPO


def enrollment(out, pin, plan):
    controls = out / "controls"
    marker = raw(controls / "experiment.txt")
    exact(read(controls / "plan.json", checksum(pin)), plan, "different controller plan")
    mode = profile.enrolled(plan, marker)
    expected = {**plan["inputs"], "plan.json": pin}
    exact(tree(controls), expected, "different Admission control scope")
    exact(read(out / "controls.json"), expected, "different archived controls")
    require(sha(REPO / "docs/reviews/iteration-intent.md") == profile.INTENT
            and sha(REPO / "docs/POC-ITERATION-SCOPE.md") == audit.REQUIREMENTS
            and all(sha(REPO / k) == expected[k] for k in profile.BUILD), "intent or rule drift")
    paths = [*prepare.NATIVE_TOOLS, *profile.additions(prepare.HERE)]
    if mode == "dev":
        paths.append(prepare.HERE / "rust_reload.py")
    exact(plan["loopbackProbe"]["tools"], unique([(p.name, sha(p)) for p in paths]),
          "controller and measured tools differ")
    fields(read(out / "worker.json"), {"controller": plan["controller"], "runId": plan["session"],
                                       "suite": "loopback", "job": "observe"}, "unrelated controller")
    build = read(out / "build.json")
    fields(build, {"signed": False, "mode": "preflight", "compilerSha256": q.COMPILER,
                   "cliSha256": plan["cliSha256"], "sdkLockSha256": plan["sdkLockSha256"]},
           "unrelated build receipt")
    require(build["identity"]["revision"] == plan["revision"], "wrong SDK source")
    documents = out / "result/timing/documents"
    subject = profile.subject(controls, pin, out / "sdk.lock.json", documents, q.COMPILER, h.BAZEL)
    require(subject.environment(None) == core.ENV and files(documents) == subject.documents,
            "changed environment or approved documents")
    exact(ledger.share(read(out / "sdk.lock.json", subject.lock)), subject.bundle, "foreign SDK bundle")
    return subject


def projection(run, subject, view, invocation, published):
    """Check all executed app rows against the fresh graph and original installed calibration.

    The native replay checks current runtime edges against the one cold execution.
    No runtime row is synthesized for a warm view.
    """
    folder = run / "build/link"
    nodes = proofs.graph(read(folder / "graph/program.json"), NAME)
    inputs = read(folder / "inputs.json")
    sources = {d + "/" + k: v for d, group in inputs.items() for k, v in group.items()
               if k != "BUILD.bazel"}
    proofs.linked(nodes, NAME, sources)
    expected = set(nodes)
    app = h.app_path(NAME)
    failed = view == "broken"
    if failed:
        expected -= {app, app + ".verdict"}
    if view != "baseline":
        expected -= h.LIBRARY
    observed, projection = {}, {}
    for row in proofs.logs(direct(folder, "program/spawns.json")):
        [key] = expected.intersection(row["listedOutputs"])
        expected.remove(key)
        node = nodes[key]
        instant = proofs.timestamp(row["metrics"]["startTime"])
        require(proofs.timestamp(invocation["start"]) <= instant <= proofs.timestamp(invocation["finish"])
                and row["cacheHit"] is False and row["runner"] == "processwrapper-sandbox"
                and row["targetLabel"] == node["owner"] and row["mnemonic"] == node["phase"]
                and row["commandArgs"] == node["args"]
                and sorted(row["listedOutputs"]) == sorted(node["outputs"]), "unrelated execution")
        proofs.grammar.check_environment(row["environmentVariables"], node["phase"])
        incoming = proofs.files(row["inputs"], node["inputs"])
        rejected = failed and key != app + ".rtb"
        outputs = {k: v for k, v in node["outputs"].items() if v or not rejected}
        produced = proofs.files(row["actualOutputs"], outputs)
        require(type(row["exitCode"]) is int and row["exitCode"] == int(rejected)
                and row["status"] == ("NON_ZERO_EXIT" if rejected else "")
                and all(incoming[k] == v for k, v in sources.items() if k in incoming)
                and all(incoming[k] == v for k, v in proofs.EXTERNAL.items() if k in incoming),
                "different program, compiler, sources or outcome")
        for path in proofs.grammar.flags(node["args"], "--checked-logic"):
            require(proofs.grammar.tree_digest(row["inputs"], path) == proofs.LIB["logic.json"][path]
                    and proofs.grammar.logic_sources(row["inputs"]) == proofs.LIB["logic-sources.json"][path],
                    "substituted proof library or raw logic")
        observed[key] = {"target": node["owner"], "mnemonic": node["phase"], "actionKey": node["key"],
                         "exitCode": row["exitCode"], "runner": row["runner"], "inputsSha256": identity(incoming)}
        if key.startswith(app):
            projection[key] = {
                "inputs": h.digest(incoming), "outputs": h.digest(produced), "primary": produced.get(key),
                "consumed": {k: v for k, v in incoming.items() if k.startswith((app, h.RUNTIME))},
                "products": {k: produced[k] for k, tree in outputs.items() if not tree},
            }
    require(not expected and (h.digest(inputs["app"]), h.digest(projection)) == h.ADMISSION[view],
            "missing action, different generated source or execution projection")
    if failed:
        require(published is None and not (run / "bin").exists()
                and inputs["app"][q.PROOF] == h.ADMISSION_HOLE, "unexpected failed publication or proof")
    else:
        require(projection[app]["primary"] == projection[app + ".verdict"]["primary"] == published,
                "different publication and verdict bytes")
    return {"invocation": {"id": invocation["invocationId"], "elfSha256": published}, "actions": observed}


def authorization(run, subject, view, state, item, physical, invocation, seen):
    """Rebuild the caller, authority, protected operation and every checked proof log."""
    once(seen, token(run.name))
    once(seen, invocation["invocationId"])
    admission_review.generated(run / "generated/app", view)
    sources = action_review.generated_sources(run, subject, view)
    release = {**subject.release, "source": {"revision": subject.revision}}
    scope = ledger.compare_world(state, run.name, release, subject.bundle, subject.sources[view], sources)
    require(scope["inputs"] == item["inputsSha256"] and scope["project"] == NAME
            and scope["profile"] == "general-v1", "different operation or input scope")
    policy = policies.Installed(subject, view)
    if view != "broken":
        ledger.receipt(run, state["proof"]["receipt"], scope, item["elfSha256"], seen, "prove")
    gates = policies.approvals(run, policy, scope, state, item, seen)
    command = action_review.command(run, item, scope, seen)
    require(physical["wallStartNs"] // 1_000_000 <= state["started"]
            and state["started"] * 1000 <= gates[0]["timeMicros"] <= gates[-1]["timeMicros"]
            <= item["receivedUtcNs"] // 1000
            and command["record"]["elapsedMs"] * 1_000_000 <= physical["elapsedNs"],
            "checker or proof outside the current command")
    report = projection(run, subject, view, invocation, item["elfSha256"])
    logs = {} if view == "broken" else action_review.prove_logs(run, scope, state, subject, report)
    return {"gates": gates, "command": command, "scope": scope, "obligations": logs,
            "actions": report["actions"]}


def timeline(raw_root, app, subject, plan, pin, admission, drain):
    """Run the original closed-clock replay over the operator's capture in its original order."""
    root = raw_root / "timing"
    host = read(raw_root / "host.json")
    fields(host, {"clock": "CLOCK_MONOTONIC", "tracerPid": 0, "interfaces": [[1, "lo"]]},
           "different clock or guest")
    require(host["machine"][0] == "Linux" and host["machine"][4] == "x86_64"
            and profile.CPU <= set(host["flags"].split()), "different architecture")
    session = read(root / "session.json")
    clock = Clock(root, subject)
    measured = Exercise(clock, app, subject.suite).measure()
    exact(read(root / "measured.json"), measured, "recorded windows differ from the raw replay")
    start, stop, wall, end = [positive(session[k]) for k in
                              ("startedNs", "finishedNs", "startedUtcNs", "finishedUtcNs")]
    exact(session, {
        "format": profile.FORMAT, "planSha256": pin, "signed": False, "releaseCredit": False,
        "startedNs": start, "finishedNs": stop, "startedUtcNs": wall, "finishedUtcNs": end,
        "suite": subject.suite, "documents": subject.documents,
        "operatorFiles": plan["loopbackProbe"]["tools"], "initial": {},
        "eventsSha256": measured["eventsSha256"], "measuredSha256": sha(root / "measured.json"),
    }, "wrong enrolled observation or initial state")
    require(admission["atNs"] < start < stop < drain["atNs"] and wall < end
            and not measured["jobs"] and measured["suite"] == subject.suite, "wrong measurement interval")
    audit.raw_records(clock, session)
    return session, clock, measured


def index(clock, kind, key):
    return unique([(row["action"][key], row["observation"]) for row in clock.records
                   if row["action"]["kind"] == kind])


def clients(clock, subject, owner, pids):
    launches = index(clock, "spawn", "name")
    ends = index(clock, "exit", "name")
    dev = subject.mode == "dev"
    names = {"watch"} if dev else set(VIEWS)
    require(launches.keys() == ends.keys() == names, "foreign or missing CLI launches")
    for name in names:
        task = launches[name]["task"]
        pid = q.task(task, owner)
        once(pids, pid)
        launch, end = launches[name], ends[name]
        require(positive(launch["pid"]) == pid and positive(launch["startNs"]) < launch["atNs"] < end["atNs"]
                and positive(launch["utcNs"]) < positive(end["utcEndNs"])
                and type(end["exit"]) is int and end["exit"] in ((-2, 0, 130) if dev else
                    (4,) if name == "broken" else (0,))
                and not raw(clock.root / name / "stderr"), "different CLI launch, exit or diagnostics")
    return launches, ends


def first_request(clock, view, reply, launch, owner, processes, sockets, dev, window, observed):
    wire = index(clock, "http", "folder")
    if view == "broken":
        require(not any(k.startswith("wire-broken/") for k in wire)
                and "servicePid" not in reply["data"], "service on refusal")
        return None, []
    sample = wire[f"wire-{view}/0"]
    pid = positive(sample["before"]["pid"])
    once(processes, pid)
    actor = sample["service"]
    task, listener = actor["task"], actor["listener"]
    parent = launch["pid"] if dev else 1
    exact(task, {**owner, "ids": [pid], "start": positive(task["start"]),
                 "parent": parent, "stdin": None}, "foreign active service")
    inode = positive(listener["inode"])
    once(sockets, inode)
    exact(listener, {"address": "127.0.0.1:8080", "inode": inode, "family": "tcp"},
          "wrong service listener")
    require(pid > 1 and task["start"] >= launch["task"]["start"], "unrelated service task")
    if dev:
        require(pid == reply["data"]["servicePid"] == window["servicePid"]
                and observed["physical"]["receivedNs"] < sample["completedNs"]
                <= sample["atNs"] <= window["stopNs"], "wrong timed development response")
    else:
        started = index(clock, "listen", "name")["listener-" + view]
        require(pid == started["pid"] and window["servicePid"] is None
                and window["stopNs"] <= observed["observerDoneNs"] <= started["startNs"]
                < started["atNs"] < sample["completedNs"], "strict service ran before publication checks")
    return pid, [listener] if dev else []


def frame(clock, subject, row, window, launch, end, observed, last_ms):
    view = window["view"]
    n = VIEWS.index(view) + 1
    dev = subject.mode == "dev"
    if dev and n > 1:
        change = read(clock.root / "watch" / f"reload-{n}.output")
        q.changing(change, n)
        require(change["elapsedMs"] >= last_ms, "reversed transition")
        last_ms = change["elapsedMs"]
    reply = read(direct(clock.root, row["file"]))
    failed = view == "broken"
    fields(reply, {
        "command": subject.mode, "projectId": NAME, "schemaVersion": 1,
        "snapshot": subject.source_id(view), "result": outcome(subject.suite, view),
        "runId": window["runId"], "invocationId": row["invocation"], "freshness": "CURRENT",
        "exit": 4 if failed else 0, "complete": False if failed and dev else None,
        "decision": None, "description": None, "contracts": [],
        "address": "127.0.0.1:8080" if dev and not failed else None,
        "port": 8080 if dev and not failed else None,
    }, "foreign generation or stale reply")
    if dev:
        data = {"generation": n, "inputSha256": row["inputsSha256"]}
        if not failed:
            data["servicePid"] = window["servicePid"]
        exact(reply["data"], data, "misattributed service or generation")
    else:
        exact(reply["data"], {}, "unexpected strict data")
    elapsed = positive(reply["elapsedMs"])
    require(not dev or elapsed >= last_ms, "reversed development clock")
    [step] = [step for step in clock.steps if step["file"] == row["file"]]
    save = index(clock, "save", "to")[view]
    wall = max(launch["utcNs"], save["utcNs"])
    require(launch["atNs"] <= step["receivedNs"] <= end["atNs"]
            and launch["utcNs"] <= step["receivedUtcNs"] <= end["utcEndNs"]
            and (dev or end["atNs"] <= window["stopNs"])
            and elapsed * 1_000_000 <= step["sinceLaunchNs"] + 1_000_000,
            "CLI frame outside actual lifetime")
    physical = {
        "startNs": window["startNs"], "stopNs": window["stopNs"], "elapsedNs": window["elapsedNs"],
        "receivedNs": step["receivedNs"], "wallStartNs": wall, "wallStopNs": step["receivedUtcNs"],
        "task": launch["task"],
    }
    exact(observed["physical"], physical, "different save, response or caller")
    q.timebox(physical)
    fields(observed, {key: reply[key] for key in ("runId", "invocationId", "sha256", "snapshot", "result")},
           "different response or publication")
    require(observed.keys() == {"physical", "runId", "invocationId", "sha256", "snapshot", "result",
                                "graph", "server", "commands", "chronicleSha256", "observerDoneNs"},
            "unexpected observation fields")
    return reply, physical, elapsed


def review(out, pin, plan, retained, log):
    subject = enrollment(out, pin, plan)
    actual, native = out / "result", out / "native"
    app = out.parent / "state/guest/my-api"
    exact(read(out / "native-inventory.json"), retained, "different native inventory")
    fields(retained, {"unexpected": [], "releaseCredit": False, "signed": False},
           "unsafe retained native state")
    exact(tree(native), retained["files"], "different retained bytes")
    members(actual, {"host.json", "admission.json", "drain.json", "peer.stderr", "timing",
                     "findings.json", *VIEWS, *(v + ".inputs.json" for v in VIEWS)})
    admission, drain, lease = q.admitted(out, log, plan, pin)
    session, clock, measured = timeline(actual, app, subject, plan, pin, admission, drain)
    base = core.private(subject.lock)
    processes = {1, positive(admission["peer"]["ids"][0])}
    sockets, used, seen = set(), set(), set()
    launches, exits = clients(clock, subject, admission["observer"], processes)
    broker, replay = q.Broker(native, plan, admission, lease, processes), q.Replay()
    runs, latest, history, links, services, elapsed = {}, {}, {}, {}, {}, {}
    last, wall, last_ms = session["startedNs"], session["startedUtcNs"], 0
    dev = subject.mode == "dev"
    server = None
    for view, window in zip(VIEWS, measured["windows"], strict=True):
        folder = actual / view
        members(folder, ("observed.json", "transport.json"))
        observed = history[view] = read(folder / "observed.json")
        key = runs[view] = token(window["runId"])
        item = measured["runs"][key]
        name = "watch" if dev else view
        launch = launches[name]
        reply, physical, last_ms = frame(
            clock, subject, item, window, launch, exits[name], observed, last_ms,
        )
        services[view], listeners = first_request(
            clock, view, reply, launch, admission["observer"], processes, sockets, dev, window, observed,
        )
        live = read(folder / "transport.json")
        current = q.transport(live, admission, observed, listeners, physical)
        require(window["view"] == view and last <= window["startNs"] < window["stopNs"]
                <= live["atNs"] <= positive(observed["observerDoneNs"]) <= session["finishedNs"]
                and wall <= physical["wallStartNs"] < physical["wallStopNs"] <= session["finishedUtcNs"],
                "different transport, generation or command timeline")
        if server is None:
            server = current
            once(processes, server["pid"])
            once(sockets, server["listener"]["inode"])
        exact(current, server, "replaced JVM process or listener")
        elapsed[view] = window["elapsedNs"]
        last, wall = observed["observerDoneNs"], physical["wallStopNs"]
        if view != "broken":
            latest[subject.source_id(view) + ".json"] = key
        path = app / "out" / key
        anchor = read(native / base / "records" / (key + ".json"))
        state, logs = q.run_state(path, anchor, plan, subject.bundle, subject.sources[view],
                                  reply, physical, used, command=subject.mode)
        inputs = read(actual / (view + ".inputs.json"))
        invocation = broker.capture(view, physical, server, observed, inputs, logs)
        replay.check(view, path, observed, inputs, state, logs, broker, invocation)
        links[key] = authorization(path, subject, view, state, item, physical, invocation, seen)
    checker = records(measured, app, clock.root, subject, links, seen)
    require(checker["count"] == len(used), "unrelated private checker roster")
    broker.close({"stopNs": session["finishedNs"], "wallStopNs": session["finishedUtcNs"]}, drain, last)
    q.native_scope(native, retained, broker, replay.journal, runs, latest, base)
    exact(read(actual / "findings.json"), {
        "format": profile.FORMAT, "planSha256": pin, "signed": False, "releaseCredit": False,
        "sessionSha256": sha(clock.root / "session.json"), "history": history,
        "requests": broker.requests, "chronicle": replay.journal,
    }, "unexpected results, requests or journal")
    return {
        "format": profile.FORMAT, "signed": False, "releaseCredit": False, "planSha256": pin,
        "criterion": measured["windows"][0]["criterion"], "mode": subject.mode, "project": NAME,
        "runs": runs, "elapsedNs": elapsed, "windows": measured["windows"],
        "brackets": measured["brackets"], "overBudget": measured["overBudget"],
        "ambiguous": measured["ambiguous"], "servicePids": services, "requests": broker.requests,
        "checkerRecords": checker, "links": links, "inventorySha256": sha(out / "native-inventory.json"),
        "eventsSha256": measured["eventsSha256"], "measuredSha256": session["measuredSha256"],
    }
